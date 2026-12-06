from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
from dataclasses import asdict, replace
from hashlib import sha256
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from multiprocessing import get_context
import os
from pathlib import Path
from secrets import token_hex
import shutil
from signal import SIGCONT, SIGSTOP
import socket
from threading import Thread
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from mona_subnet import neurons
from mona_subnet.build_runner import FIXTURE_SOURCE_EPOCH, RECIPE, BuildSpec, SourceFile, isolated_build, toolchain_id
from mona_subnet.experiment import Case, Design, Study, Trial, compare
from mona_subnet.protocol import (BuildEvidence, CandidateOpening, ReferenceResult, ReleaseCore, ReleaseIntent,
                                  SubnetInstance, WheelTarget, WitnessSeat, candidate_commitment)
from mona_subnet.scoring import verify_report
from mona_subnet.trust import PinnedRoundTrust, Roster, decode_roster
from mona_subnet.verdict import Outcome, PlanBinding, PolicyAssessment, RevocationView, decide
from mona_subnet.wire import Envelope, canonical, decode_record, framed_hash, require, sign

from accept_neurons import _wheel_hash


DESIGN_ID = "caed53c89c205a149d54c8059c808bd3dd1f11c3294d84b7ae6d016fca5d4dc3"
PATHS = ("mona_release_fixture/__init__.py", "pyproject.toml")
ARMS = ("network", "centralized")
ALTERNATE = "0648097325c3d5bfdc97f3984b8e6e24e17cd1d4462f365246bf9f0d94c61710"


def _spec(source: Path) -> BuildSpec:
    return BuildSpec(tuple(SourceFile(name, sha256((source / name).read_bytes()).hexdigest()) for name in PATHS),
                     FIXTURE_SOURCE_EPOCH)


def _copy_source(source: Path, destination: Path) -> None:
    for name in PATHS:
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, path)


def _mirror_outage() -> int:
    class Mirror(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response_only(503)
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), Mirror) as server:
        server.timeout = 2
        thread = Thread(target=server.handle_request)
        thread.start()
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            connection.request("GET", "/approved-source")
            return connection.getresponse().status
        finally:
            connection.close()
            thread.join(timeout=3)


def _affected(case: Case, groups: tuple[str, ...]) -> tuple[str, str, int]:
    repetition = int(case.id.rsplit("-", 1)[1]) - 1
    index = repetition % len(groups)
    return groups[index], groups[(index + 1) % len(groups)], repetition


def run_arm(arm: str, directory: Path, source: Path, design: Design) -> None:
    directory.mkdir(mode=0o700)
    alternate = directory / "alternate-source"
    _copy_source(source, alternate)
    (alternate / PATHS[0]).write_text('RELEASE_MESSAGE = "Mona alternate benign fixture"\n', encoding="utf-8")
    baseline, other = _spec(source), _spec(alternate)
    roles = ("validator", *design.groups)
    roster = Roster(1, tuple(WitnessSeat(seat, seat, f"{seat}-participant", f"{seat}-workflow")
                             for seat in design.groups), "reference", "reference-workflow", "validator")
    keys = {issuer: Ed25519PrivateKey.generate() for issuer in roster.keys | {"publisher"}}
    public = {issuer: key.public_key() for issuer, key in keys.items()}
    core = ReleaseCore("fault-study", SubnetInstance(framed_hash("study-genesis", arm), 1,
                       framed_hash("study-registration", arm)), "publisher", 1, framed_hash("study-policy", design.id),
                       "owned-study-source", baseline.source_bundle, RECIPE, baseline.build_inputs, toolchain_id(),
                       WheelTarget("mona-release-fixture", "0.1.0", "mona_release_fixture-0.1.0-py3-none-any.whl",
                                   "linux-x86_64"), roster.id, 1, 2, 3, 4)
    cases = {case.id: case for case in design.cases}
    shared = {"roster": canonical(asdict(roster)), "keys": canonical({
        issuer: key.public_bytes_raw().hex() for issuer, key in public.items()})}
    for name, payload in shared.items():
        (directory / f"{name}.json").write_bytes(payload)
    context = get_context("fork")
    offsets = {seat: context.Value("i", 0) for seat in design.groups}
    processes = {}
    for role in roles:
        (directory / role / "inbox").mkdir(parents=True)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = str(listener.getsockname()[1])

    def child(role):
        neurons.external_signer = lambda issuer, trust: keys[issuer].sign
        root = directory / role
        paths = ["--inbox", str(root / "inbox"), "--state", str(root / "state")]
        if role == "validator":
            raise SystemExit(neurons.validator_main([*paths, "--port", port]))

        def compromised_build(spec, approved, source_root, workspace, *, timeout):
            case = cases[approved.round_id]
            selected, second, _ = _affected(case, design.groups)
            if ((case.fault == "compromised-builder" and role == selected)
                    or (case.fault == "two-colluders" and role in (selected, second))):
                return isolated_build(other, replace(approved, source_bundle=other.source_bundle),
                                      alternate, workspace, timeout=timeout)
            return isolated_build(spec, approved, source_root, workspace, timeout=timeout)

        neurons.epoch_seconds = lambda: int(time.time()) + offsets[role].value
        neurons.isolated_build = compromised_build
        raise SystemExit(neurons.witness_main([*paths, "--seat", role, "--endpoint", f"http://127.0.0.1:{port}"]))

    def start(role):
        process = context.Process(target=child, args=(role,), name=f"{arm}-{role}")
        process.start()
        processes[role] = process

    def publish(role, intent, documents):
        inbox = directory / role / "inbox"
        stage = inbox / ".staging"
        stage.mkdir()
        for name, payload in documents.items():
            (stage / f"{name}.json").write_bytes(payload)
        if role != "validator":
            _copy_source(source, stage / "source")
        stage.rename(inbox / intent.id)

    def one_case(case):
        selected, second, repetition = _affected(case, design.groups)
        require(case.inputs == framed_hash("fault-study-inputs", [baseline.source_bundle, case.fault, repetition, selected]),
                "STUDY_SOURCE_CHANGED")
        reference = _wheel_hash(baseline, core, source, directory / f"reference-{case.id}")
        require(not case.allowed_digest or case.allowed_digest == reference, "STUDY_FIXTURE_DRIFT")
        candidate = alternate_digest if case.fault == "tampered-candidate" else reference
        injection = {"selected": selected}
        if case.fault == "mirror-outage":
            injection["mirror_status"] = _mirror_outage()
            require(injection["mirror_status"] == 503, "OUTAGE_NOT_INJECTED")
        if case.fault == "two-colluders":
            injection["second"] = second
        if case.fault in {"compromised-builder", "two-colluders"}:
            injection["alternate_digest"] = alternate_digest
        if case.fault == "clock-skew":
            injection["clock_offset"] = 10
            offsets[selected].value = 10
        stopped = case.fault == "builder-outage"
        if stopped:
            os.kill(processes[selected].pid, SIGSTOP)
            injection["signal"] = "SIGSTOP"
        try:
            now = time.time()
            opened = int(now) + 1
            start_ns = time.monotonic_ns() + int((opened - now) * 1_000_000_000)
            current = replace(core, round_id=case.id, frozen_at=opened, commit_close=opened + 5,
                              reveal_close=opened + 8, expires_at=opened + 90)
            trust = PinnedRoundTrust(current, roster, public, True)

            def issue(message, issuer):
                return sign(message, issuer, keys[issuer].sign)

            nonce = token_hex(32)
            intent = issue(ReleaseIntent(current, candidate_commitment(current, candidate, nonce)), "publisher")
            opening = issue(CandidateOpening(intent.id, candidate, nonce), "publisher")
            proof = issue(BuildEvidence(intent.id, roster.reference, baseline.source_bundle, RECIPE, baseline.build_inputs,
                                        current.toolchain, current.target, reference, current.expires_at), roster.reference_workflow)
            rebuilt = issue(ReferenceResult(intent.id, reference, proof.id, False, current.expires_at), roster.reference)
            docs = {**shared, "core": canonical(asdict(current))}
            witness = {**docs, "build": canonical(asdict(baseline))}
            for seat in design.groups:
                if case.fault != "slow-builder" or seat != selected:
                    publish(seat, intent, witness)
            publish("validator", intent, {**docs, "intent": intent.to_bytes(), "candidate": opening.to_bytes(),
                                          "reference": rebuilt.to_bytes(), "reference-evidence": proof.to_bytes()})
            if case.fault == "slow-builder":
                time.sleep(max(0, current.commit_close + 0.1 - time.time()))
                publish(selected, intent, witness)
                injection["published_after_commit_close"] = time.time() >= current.commit_close
            if case.fault == "validator-restart":
                committed = directory / selected / "state" / intent.id / "committed"
                while time.time() < current.commit_close and not committed.is_file():
                    time.sleep(0.02)
                require(committed.is_file() and time.time() < current.commit_close, "RESTART_WINDOW_MISSED")
                processes["validator"].kill()
                processes["validator"].join(timeout=3)
                require(processes["validator"].exitcode == -9, "VALIDATOR_KILL_FAILED")
                start("validator")
                injection["signal"] = "SIGKILL"

            report_path = directory / "validator" / "state" / intent.id / "report.json"
            while not report_path.is_file() and time.time() < current.reveal_close + 3:
                time.sleep(0.01)
            elapsed = max(1, (time.monotonic_ns() - start_ns) // 1_000_000)
            signed = Envelope.from_bytes(report_path.read_bytes()) if report_path.is_file() else None
            report = verify_report(trust, intent, signed) if signed else None
            plan = PlanBinding(framed_hash("study-install-plan", [arm, case.id]), intent.id, core.target, candidate)
            decision = decide(plan, PolicyAssessment(plan, core.policy_digest, current.expires_at, Outcome.ALLOW),
                              RevocationView(1, current.expires_at, frozenset()), trust, intent, signed, now=int(time.time()))
            matched = tuple(item.group for item in report.credits) if report else ()
            evidence = {"arm": arm, "case_id": case.id, "design_id": design.id, "elapsed_ms": elapsed,
                        "injection": injection, "intent": asdict(intent), "report": asdict(signed) if signed else None,
                        "decision": asdict(decision), "matched": matched}
            trial = Trial(case.id, case.inputs, arm, design.groups, matched, True,
                          elapsed if len(matched) >= design.quorum else 0,
                          candidate if decision.outcome == Outcome.ALLOW else "", 3, 1, 1, 0,
                          framed_hash("fault-study-observation", evidence))
            with (directory / "trials.jsonl").open("ab") as log:
                log.write(canonical(asdict(trial)) + b"\n")
            with (directory / "observations.jsonl").open("ab") as log:
                log.write(canonical(evidence) + b"\n")
            print(canonical({"arm": arm, "case": case.id, "signal": decision.outcome, "matched": matched,
                             "elapsed_ms": elapsed}).decode("ascii"), flush=True)
        finally:
            if stopped:
                os.kill(processes[selected].pid, SIGCONT)
            offsets[selected].value = 0

    try:
        alternate_digest = _wheel_hash(other, replace(core, source_bundle=other.source_bundle),
                                       alternate, directory / "alternate-build")
        require(alternate_digest == ALTERNATE, "STUDY_FIXTURE_DRIFT")
        for role in roles:
            start(role)
        for case in design.cases:
            one_case(case)
    finally:
        for process in processes.values():
            process.terminate()
            process.join(timeout=3)
            if process.is_alive():
                process.kill()
                process.join()


def audit(study: Study, observations: Path, context: Path) -> dict:
    design = study.design
    require(design.id == DESIGN_ID, "FOREIGN_STUDY_DESIGN")
    summary = compare(study)
    contexts = json.loads(neurons.read_document(context))
    require(set(contexts) == set(ARMS), "MISSING_STUDY_CONTEXT")
    cases = {case.id: case for case in design.cases}
    trials = {(trial.case_id, trial.arm): trial for trial in study.trials}
    row_results = {}
    for raw in neurons.read_document(observations).splitlines():
        captured = json.loads(raw)
        identity = (captured["case_id"], captured["arm"])
        require(canonical(captured) == raw and captured["design_id"] == design.id and identity in trials
                and identity not in row_results, "INVALID_STUDY_OBSERVATION")
        trial, case = trials[identity], cases[identity[0]]
        require(framed_hash("fault-study-observation", captured) == trial.evidence_id, "STUDY_OBSERVATION_DIGEST_MISMATCH")
        arm = contexts[identity[1]]
        roster = decode_roster(canonical(arm["roster"]))
        keys = {issuer: Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)) for issuer, key in arm["keys"].items()}
        intent = Envelope.from_bytes(canonical(captured["intent"]))
        core = decode_record(ReleaseCore, canonical(json.loads(intent.payload)["body"]["core"]))
        require(core.round_id == case.id and core.policy_digest == framed_hash("study-policy", design.id),
                "FOREIGN_STUDY_ROUND")
        trust = PinnedRoundTrust(core, roster, keys, True)
        signed = Envelope.from_bytes(canonical(captured["report"])) if captured["report"] is not None else None
        matched = tuple(item.group for item in verify_report(trust, intent, signed).credits) if signed else ()
        candidate = ALTERNATE if case.fault == "tampered-candidate" else case.allowed_digest
        plan = PlanBinding(framed_hash("study-install-plan", [trial.arm, case.id]), intent.id, core.target, candidate)
        decision = decide(plan, PolicyAssessment(plan, core.policy_digest, core.expires_at, Outcome.ALLOW),
                          RevocationView(1, core.expires_at, frozenset()), trust, intent, signed,
                          now=captured["decision"]["evaluated_at"])
        require(asdict(decision) == captured["decision"] and tuple(captured["matched"]) == matched == trial.matched
                and trial.quorum_ms == (captured["elapsed_ms"] if len(matched) >= design.quorum else 0)
                and trial.approved_digest == (candidate if decision.outcome == Outcome.ALLOW else ""),
                "STUDY_VERDICT_MISMATCH")
        row_results[identity] = 0 < trial.quorum_ms <= design.deadline_ms and trial.approved_digest == case.allowed_digest
    require(set(row_results) == set(trials), "INCOMPLETE_STUDY_OBSERVATIONS")
    comparisons = {}
    for case in design.cases:
        network, centralized = (row_results[case.id, arm] for arm in ARMS)
        comparisons[case.id] = ("tie" if network == centralized else "win" if network else "loss")
    return {"summary": summary, "paired_outcomes": comparisons, "verified_observations": len(row_results)}


def main():
    parser = ArgumentParser(description="Run the pre-registered matched comparison using real Mona neurons")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--out", type=Path)
    action.add_argument("--audit", type=Path, help="directory containing study.json, observations.jsonl, and context.json")
    args = parser.parse_args()
    if args.audit is not None:
        study = decode_record(Study, neurons.read_document(args.audit / "study.json"))
        print(json.dumps(audit(study, args.audit / "observations.jsonl", args.audit / "context.json"), sort_keys=True))
        return
    root = Path(__file__).resolve().parents[1]
    design = decode_record(Design, (root / "evidence/fault-study-design.json").read_bytes().rstrip(b"\n"))
    require(design.id == DESIGN_ID and all(count >= design.minimum_cases for count in
            Counter(case.fault for case in design.cases).values()), "FOREIGN_STUDY_DESIGN")
    args.out.mkdir(mode=0o700)
    context = get_context("fork")
    processes = [context.Process(target=run_arm, args=(arm, args.out / arm, root / "examples/rebuild-proof", design),
                                 name=arm) for arm in ARMS]
    for process in processes:
        process.start()
    for process in processes:
        process.join()
    require(all(process.exitcode == 0 for process in processes), "STUDY_ARM_FAILED")
    trials = tuple(decode_record(Trial, raw) for arm in ARMS
                   for raw in (args.out / arm / "trials.jsonl").read_bytes().splitlines())
    study = Study(design, trials)
    result = compare(study)
    (args.out / "study.json").write_bytes(canonical(asdict(study)))
    (args.out / "comparison.json").write_bytes(canonical(result))
    (args.out / "observations.jsonl").write_bytes(b"".join((args.out / arm / "observations.jsonl").read_bytes() for arm in ARMS))
    (args.out / "context.json").write_bytes(canonical({arm: {
        name: json.loads((args.out / arm / f"{name}.json").read_bytes()) for name in ("keys", "roster")
    } for arm in ARMS}))
    print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
