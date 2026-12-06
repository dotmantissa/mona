from argparse import ArgumentParser
from dataclasses import asdict, replace
from hashlib import file_digest, sha256
import json
import multiprocessing
from pathlib import Path
import secrets
import shutil
import socket
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mona_subnet import neurons
from mona_subnet.build_runner import BuildSpec, RECIPE, SourceFile, isolated_build, toolchain_id
from mona_subnet.neuron_chain import ChainEnrollment, GENESIS
from mona_subnet.protocol import (BuildEvidence, CandidateOpening, ReferenceResult, ReleaseCore, ReleaseIntent,
                                  SubnetInstance, WheelTarget, WitnessSeat, candidate_commitment)
from mona_subnet.scoring import QuorumReport
from mona_subnet.trust import PinnedRoundTrust, Roster
from mona_subnet.verdict import Outcome, PlanBinding, PolicyAssessment, RevocationView, decide
from mona_subnet.wire import Envelope, canonical, framed_hash, sign


CASES = {"honest": "ALLOW", "tampered": "HOLD", "missing": "UNKNOWN", "late": "UNKNOWN", "clone": "UNKNOWN"}
SEATS = ("alpha", "alpha-clone", "bravo")


def _hash(label):
    return sha256(label.encode()).hexdigest()


def _wheel_hash(spec, core, source, work):
    work.mkdir()
    with isolated_build(spec, core, source, work, timeout=10).open("rb") as wheel:
        return file_digest(wheel, "sha256").hexdigest()


def _wait(predicate, deadline):
    while time.time() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise RuntimeError("LOCAL_ACCEPTANCE_TIMEOUT")


def main():
    parser = ArgumentParser(description="Run real, same-host Mona neuron processes without broadcasting")
    parser.add_argument("--out", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--rounds", type=int, default=20, choices=range(1, 101), metavar="1..100")
    parser.add_argument("--testnet", action="store_true", help="send the first honest round to owned testnet NetUID 677")
    parser.add_argument("--chain-timeout", type=int, default=9000, help="maximum wait for finalized testnet application")
    args = parser.parse_args()
    if args.testnet and (args.rounds != 1 or args.chain_timeout <= 0):
        parser.error("--testnet requires --rounds 1 and a positive --chain-timeout")
    out = args.out.resolve()
    out.mkdir(mode=0o700)
    source = Path(__file__).resolve().parents[1] / "examples/rebuild-proof"
    if args.testnet:
        owned = json.loads((source.parents[1] / "evidence/testnet-677-round.json").read_bytes())["round"]
        enrollment = ChainEnrollment(owned["proposal"]["validator_hotkey"], tuple(sorted(owned["seats"].items())))
    alt_source = out / "alternate-source"
    alt_source.mkdir()
    relative_paths = ("mona_release_fixture/__init__.py", "pyproject.toml")
    for name in relative_paths:
        destination = alt_source / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        data = (source / name).read_bytes()
        destination.write_bytes(data + b"\n# Different fixture bytes.\n" if name.endswith(".py") else data)

    def build_spec(root):
        return BuildSpec(tuple(SourceFile(name, sha256((root / name).read_bytes()).hexdigest())
                               for name in relative_paths), 1767225600)

    spec, alt_spec = build_spec(source), build_spec(alt_source)
    roster = Roster(1, tuple(WitnessSeat(seat, "group-a" if seat.startswith("alpha") else f"group-{seat}",
                                       f"{seat}-participant", f"{seat}-workflow") for seat in (*SEATS, "charlie")),
                    "reference", "reference-workflow", "validator")
    keys = {issuer: Ed25519PrivateKey.generate() for issuer in roster.keys | {"publisher"}}
    public = {issuer: key.public_key() for issuer, key in keys.items()}
    neurons.external_signer = lambda issuer, trust: keys[issuer].sign
    core = ReleaseCore("acceptance", SubnetInstance(GENESIS, 677, framed_hash("subnet-registration", [GENESIS, 677, 8600175])),
                       "publisher", 1, _hash("owned fixture policy"), "repo-wheel-fixture", spec.source_bundle,
                       RECIPE, spec.build_inputs, toolchain_id(),
                       WheelTarget("mona-release-fixture", "0.1.0", "mona_release_fixture-0.1.0-py3-none-any.whl", "linux-x86_64"),
                       roster.id, 1, 2, 3, 4)
    reference_digest = _wheel_hash(spec, core, source, out / "reference-build")
    alternate_digest = _wheel_hash(alt_spec, replace(core, source_bundle=alt_spec.source_bundle),
                                  alt_source, out / "alternate-build")
    assert alternate_digest != reference_digest
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = str(listener.getsockname()[1])
    context = multiprocessing.get_context("fork")
    roles = ("validator", *SEATS)
    for role in roles:
        (out / role / "inbox").mkdir(parents=True)
    processes = {}

    def start(role):
        state = out / role
        common = ["--inbox", str(state / "inbox"), "--state", str(state / "state")]
        if role == "validator":
            target, arguments = neurons.validator_main, [*common, "--port", port]
            if args.testnet:
                arguments.append("--submit-testnet")
        else:
            target, arguments = neurons.witness_main, [*common, "--endpoint", f"http://127.0.0.1:{port}", "--seat", role]
        process = context.Process(name=f"mona-{role}", target=lambda: raise_exit(target(arguments)))
        process.start()
        processes[role] = process

    def raise_exit(code):
        raise SystemExit(code)

    def restart(role):
        processes[role].kill()
        processes[role].join(timeout=5)
        assert processes[role].exitcode == -9
        start(role)

    def publish(role, intent, documents):
        inbox = out / role / "inbox"
        stage = inbox / ".staging"
        stage.mkdir()
        for name, data in documents.items():
            (stage / f"{name}.json").write_bytes(data)
        if role != "validator":
            for name in relative_paths:
                to = stage / "source" / name
                to.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source / name, to)
        stage.rename(inbox / intent.id)

    summary = []
    try:
        for role in roles:
            start(role)
        for number in range(args.rounds):
            case = tuple(CASES)[number % len(CASES)]
            now = neurons.epoch_seconds()
            current = replace(core, round_id=f"owned-{number + 1}", frozen_at=now + 1, commit_close=now + 7,
                              reveal_close=now + 11, expires_at=now + (900 if args.testnet else 180))
            trust = PinnedRoundTrust(current, roster, public, True)
            candidate = alternate_digest if case == "tampered" else reference_digest
            nonce = secrets.token_hex(32)
            intent = sign(ReleaseIntent(current, candidate_commitment(current, candidate, nonce)), "publisher", keys["publisher"].sign)
            opening = sign(CandidateOpening(intent.id, candidate, nonce), "publisher", keys["publisher"].sign)
            workflow = sign(BuildEvidence(intent.id, roster.reference, spec.source_bundle, RECIPE, spec.build_inputs,
                                          current.toolchain, current.target, reference_digest, current.expires_at),
                            roster.reference_workflow, keys[roster.reference_workflow].sign)
            reference = sign(ReferenceResult(intent.id, reference_digest, workflow.id, False, current.expires_at),
                             roster.reference, keys[roster.reference].sign)
            docs = {"core": canonical(asdict(current)), "roster": canonical(asdict(roster)),
                    "keys": canonical({issuer: key.public_bytes_raw().hex() for issuer, key in public.items()})}
            witness_docs = {**docs, "build": canonical(asdict(spec))}
            publish("alpha", intent, witness_docs)
            if case == "clone":
                publish("alpha-clone", intent, witness_docs)
            if case not in {"missing", "late"}:
                publish("bravo", intent, witness_docs)
            validator_docs = {**docs, "intent": intent.to_bytes(), "candidate": opening.to_bytes(),
                              "reference": reference.to_bytes(), "reference-evidence": workflow.to_bytes()}
            if args.testnet:
                validator_docs["chain"] = canonical(asdict(enrollment))
            publish("validator", intent, validator_docs)
            restarted = []
            if number in {0, 10}:
                _wait(lambda: (out / "alpha" / "state" / intent.id / "committed").exists(), current.commit_close)
                for role in ("alpha", "validator"):
                    restart(role)
                    restarted.append(role)
            if case == "late":
                time.sleep(max(0, current.commit_close - time.time() + 0.2))
                publish("bravo", intent, witness_docs)
            validator = out / "validator" / "state" / intent.id
            _wait(lambda: (validator / "completed").exists(), current.reveal_close + 5)
            signed = Envelope.from_bytes((validator / "report.json").read_bytes())
            report = trust.verify(signed, QuorumReport, issuer=roster.validator)
            plan = PlanBinding(_hash(f"install plan {number}"), intent.id, current.target, candidate)
            decision = decide(plan, PolicyAssessment(plan, current.policy_digest, current.expires_at, Outcome.ALLOW),
                              RevocationView(1, current.expires_at, frozenset()), trust, intent, signed,
                              now=neurons.epoch_seconds())
            assert decision.outcome == CASES[case], (number, case, decision.reason)
            if case == "clone":
                assert sum(entry.reason == "GROUP_COMMIT_CONFLICT" for entry in report.rejected) == 2
            assert all(process.is_alive() for process in processes.values())
            summary.append({"round": number + 1, "case": case, "intent": intent.id, "report": signed.id,
                            "result": decision.outcome, "reason": decision.reason, "groups": report.quorum_count,
                            "kill_9_and_restart": restarted})
            with (out / "rounds.jsonl").open("ab") as log:
                log.write(canonical(summary[-1]) + b"\n")
            if args.testnet:
                _wait(lambda: any((validator / name).exists() for name in ("application.json", "rejected.json")),
                      time.time() + args.chain_timeout)
                assert (validator / "application.json").exists(), "TESTNET_SUBMISSION_REJECTED"
    finally:
        for process in processes.values():
            if process.is_alive():
                process.terminate()
            process.join(timeout=5)
    scope = "single-host neurons, public testnet submission" if args.testnet else "single-host, no chain writes"
    (out / "summary.json").write_bytes(canonical({"scope": scope, "rounds": summary,
                                                  "reference_wheel": reference_digest, "alternate_wheel": alternate_digest}))


if __name__ == "__main__":
    main()
