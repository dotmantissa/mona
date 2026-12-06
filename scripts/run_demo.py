from __future__ import annotations

from argparse import ArgumentParser
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
from secrets import token_hex
import shlex
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mona.config import Profile
from mona.deployment import Deployment
from mona.models import Artifact, InstallPlan, PublisherPolicy, ReleasePassport
from mona.recall import snapshot
from mona.revocations import Revocation, RevocationBundle
from mona.state import Status
from mona_subnet.build_runner import FIXTURE_SOURCE_EPOCH, RECIPE, BuildSpec, SourceFile, isolated_build, toolchain_id
from mona_subnet.incentives import incentive_points
from mona_subnet.journal import Channel, RoundJournal
from mona_subnet.protocol import (BuildEvidence, CandidateOpening, IncentiveIntent, ReferenceResult, ReleaseCore,
                                  SubnetInstance, WheelTarget, WitnessSeat, candidate_commitment)
from mona_subnet.round_runtime import RoundVerifier, WitnessRound
from mona_subnet.scoring import verify_report
from mona_subnet.shared_receipts import (KeyPin, SharedIntent, SharedPolicy, SharedRoundTrust, attest_transcript,
                                        build_key, canonical_transcript)
from mona_subnet.shared_status import CertifiedStatus, StatusCheckpoint
from mona_subnet.trust import AdjudicatedRoster, PinnedRoundTrust
from mona_subnet.wire import canonical, framed_hash, require, sign


REPO = Path(__file__).resolve().parents[1]
APP = "mona_release_fixture"
SCOPE = "mona-demo"
CLI = (sys.executable, "-m", "mona.cli")
SERVICE = '''import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import os

class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/health" else 404)
        self.end_headers()
        self.wfile.write(json.dumps({"release": os.environ["MONA_RELEASE_ID"], "pid": os.getpid()}).encode())

HTTPServer(("127.0.0.1", int(os.environ["MONA_DEMO_PORT"])), Health).serve_forever()
'''


class Demo:
    def __init__(self, root, output, pm2):
        self.root, self.output, self.pm2 = root, output, pm2
        self.now = int(time.time())
        self.env = {**os.environ, "PM2_HOME": str(root / "pm2")}
        self.commands = {}
        seats = tuple(WitnessSeat(seat, "group-a" if seat.startswith("alpha") else f"group-{seat}",
                                  f"{seat}-participant", f"{seat}-workflow")
                      for seat in ("alpha", "alpha-clone", "bravo", "charlie"))
        self.roster = AdjudicatedRoster(1, seats, "reference", "reference-workflow", "validator", "arbiter", "arbiter-workflow")
        self.keys = {name: Ed25519PrivateKey.generate() for name in self.roster.keys | {"publisher", "operator", "validator-a",
                                                                                     "validator-b", "validator-c"}}
        self.public = {name: key.public_key() for name, key in self.keys.items()}
        self.document(self.root / "revocations.json", self.issue(RevocationBundle(SCOPE, 1, self.now, self.now + 600, (), ()),
                                                               "operator").to_bytes())

    @staticmethod
    def document(path, payload):
        path.write_bytes(payload)
        return path.name

    def issue(self, payload, issuer):
        return sign(payload, issuer, self.keys[issuer].sign)

    def record(self, name, payload, command, status=0):
        self.document(self.output / name, payload)
        self.commands[name] = {"argv": [str(value).replace(str(self.root), "$DEMO_STATE").replace(str(REPO), "$REPO")
                                        for value in command],
                               "exit_code": status, "sha256": sha256(payload).hexdigest()}

    def capture(self, name, command, expected=0):
        result = subprocess.run(command, cwd=REPO, env=self.env, capture_output=True, timeout=120)
        require(result.returncode == expected, f"DEMO_COMMAND_FAILED {name}: {result.returncode} {result.stdout[:500]!r}")
        self.record(name, result.stdout, command, result.returncode)
        return json.loads(result.stdout)

    def pm2_command(self, *args, env=None, check=True):
        return subprocess.run([str(self.pm2), *args], env=env or self.env, capture_output=True, timeout=20, check=check)

    def service(self, name):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        deployment = Deployment(name, "validator", str(self.root / name), str(self.pm2), name, port)
        launcher = self.root / f"launch-{name}"
        launcher.write_text("#!/bin/sh\nexec " + shlex.join([*CLI, "launch", "--root", deployment.root]) + "\n")
        launcher.chmod(0o700)
        self.pm2_command("start", str(launcher), "--name", name, "--interpreter", "none", "--no-autorestart",
                         env={**self.env, "MONA_DEMO_PORT": str(port)})
        return deployment

    def release(self, label, deployment, release_version, seats, *, tampered=False, import_trap=False):
        directory = self.root / label
        directory.mkdir()
        source = directory / "source"
        package = source / APP
        package.mkdir(parents=True)
        (package / "__init__.py").write_text('raise RuntimeError("witness imported candidate code")\n' if import_trap
                                             else 'RELEASE_MESSAGE = "Mona demo"\n')
        (package / "__main__.py").write_text(SERVICE)
        (source / "pyproject.toml").write_text((REPO / "examples/rebuild-proof/pyproject.toml").read_text()
                                              .replace('"0.1.0"', f'"{release_version}"'))

        def spec_of(path):
            files = tuple(SourceFile(item.relative_to(path).as_posix(), sha256(item.read_bytes()).hexdigest())
                          for item in sorted(path.rglob("*")) if item.is_file())
            return BuildSpec(files, FIXTURE_SOURCE_EPOCH)

        spec = spec_of(source)
        target = WheelTarget("mona-release-fixture", release_version, f"{APP}-{release_version}-py3-none-any.whl", "linux-x86_64")
        expires = self.now + 600
        core = ReleaseCore(label, SubnetInstance(framed_hash("demo-genesis", SCOPE), 1,
                           framed_hash("demo-registration", SCOPE)), "publisher", 1, "0" * 64, "demo-source",
                           spec.source_bundle, RECIPE, spec.build_inputs, toolchain_id(), target, self.roster.id,
                           self.now - 20, self.now - 10, self.now - 1, expires)

        def build(role, spec=spec, source=source):
            work = directory / role
            work.mkdir()
            artifact = isolated_build(spec, replace(core, source_bundle=spec.source_bundle), source, work, timeout=10)
            return artifact, sha256(artifact.read_bytes()).hexdigest()

        if tampered:
            alternate = directory / "alternate"
            shutil.copytree(source, alternate)
            (alternate / APP / "__init__.py").write_text('RELEASE_MESSAGE = "Different staged contents"\n')
            wheel, candidate = build("publisher", spec_of(alternate), alternate)
        else:
            wheel, candidate = build("publisher")
        plan = InstallPlan(1, target.package, (Artifact("staged", target, candidate),), APP, deployment.id)
        policy = self.issue(PublisherPolicy(SCOPE, 1, "publisher", "staged", plan.application, deployment.id, (), expires), "operator")
        core = replace(core, policy_digest=policy.id)
        trust = PinnedRoundTrust(core, self.roster, {name: self.public[name] for name in self.roster.keys | {"publisher"}}, True)
        nonce = token_hex(32)
        intent_data = IncentiveIntent(core, candidate_commitment(core, candidate, nonce), 1)
        intent = self.issue(intent_data, "publisher")
        current = core.frozen_at

        def clock():
            return current

        journal = RoundJournal(directory / "journal.sqlite3", intent, trust, clock)
        verifier = RoundVerifier(trust, intent, journal, clock)

        def build_evidence(role, signer, rebuilt):
            return self.issue(BuildEvidence(intent.id, role, core.source_bundle, core.recipe, core.build_inputs,
                                           core.toolchain, target, rebuilt, expires), signer)

        witnesses = []
        for seat_id in seats:
            seat = self.roster.seat(seat_id)
            witness = WitnessRound(trust, intent, seat_id, directory / f"{seat_id}.opening", clock)
            artifact, rebuilt = build(seat_id)
            commit = witness.commit(lambda: (artifact, build_evidence(seat_id, seat.workflow, rebuilt)), self.keys[seat.participant].sign)
            verifier.receive(Channel.COMMIT, commit)
            witnesses.append(witness)
            current += 1
        current = core.commit_close
        verifier.advance()
        verifier.receive(Channel.CANDIDATE, self.issue(CandidateOpening(intent.id, candidate, nonce), "publisher"))
        _, reference = build("reference")
        evidence = build_evidence(self.roster.reference, self.roster.reference_workflow, reference)
        verifier.receive(Channel.REFERENCE, self.issue(ReferenceResult(intent.id, reference, evidence.id, False, expires),
                                                       self.roster.reference), evidence)
        for witness in witnesses:
            verifier.receive(Channel.REVEAL, *witness.reveal())
        current = core.reveal_close
        report = verifier.finalize(directory / "report.json", self.keys["validator"].sign)
        verified = verify_report(trust, intent, report)
        lock = directory / "lock.json"
        self.document(lock, canonical(asdict(plan)))
        passport = self.issue(ReleasePassport(intent.id, policy.id, plan.id, candidate, expires), "publisher")
        documents = {name: self.document(directory / f"{name}.json", envelope.to_bytes())
                     for name, envelope in {"intent": intent, "policy": policy, "passport": passport}.items()}
        sections = {"deployment": asdict(deployment), "authority": {"issuer": "operator", "key": self.key("operator")},
                    "round": {"core": self.document(directory / "core.json", canonical(asdict(core))),
                              "roster": self.document(directory / "roster.json", canonical(asdict(self.roster))),
                              "candidate_embargoed": True},
                    "keys": {name: self.key(name) for name in trust.keys},
                    "documents": {**documents, "report": "report.json", "revocations": str(self.root / "revocations.json")}}
        sections.update({f"fleet.{alias}": {"issuer": alias, "key": self.key(alias)}
                         for alias in ("validator-a", "validator-b", "validator-c")})
        lines = [f'id = "{SCOPE}"', f"state = {json.dumps(str(self.root / (deployment.alias + '.sqlite3')))}",
                 f"wheelhouse = {json.dumps(str(wheel.parent))}"]
        for section, fields in sections.items():
            lines += [f"[{section}]", *(f"{name} = {json.dumps(value)}" for name, value in fields.items())]
        profile = directory / "ops.toml"
        profile.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return profile, lock, candidate, trust, intent_data, verified, report.id

    def key(self, issuer):
        return self.public[issuer].public_bytes_raw().hex()

    def shared(self):
        first, second = self.service("validator-a"), self.service("validator-b")
        profile, lock, candidate, legacy, *_ = self.release("left", first, "0.1.0", ("alpha", "bravo"))
        peer, peer_lock, peer_candidate, *_ = self.release("right", second, "0.1.0", ("alpha", "bravo"))
        require(candidate == peer_candidate, "DEMO_SHARED_ARTIFACTS_DIFFER")
        notaries = tuple(f"notary-{role}" for role in ("alpha", "bravo", "charlie", "delta"))
        seats = tuple(WitnessSeat(f"seat-{role}", f"group-{role}", f"builder-{role}", f"workflow-{role}")
                      for role in ("alpha", "bravo", "charlie", "delta", "echo"))
        roles = (*notaries, *(seat.participant for seat in seats), *(seat.workflow for seat in seats))
        self.keys.update({role: Ed25519PrivateKey.generate() for role in roles})
        self.public.update({role: self.keys[role].public_key() for role in roles})
        pins = tuple(KeyPin(issuer, self.key(issuer)) for issuer in sorted((*roles, "publisher")))
        policy = SharedPolicy(legacy.core.subnet, 1, "publisher", seats, notaries, pins, 600)
        core = replace(legacy.core, round_id="shared-demo", roster_id=policy.roster_id, policy_digest=policy.id)
        trust = SharedRoundTrust(core, policy)
        nonce = token_hex(32)
        intent = SharedIntent(core, candidate_commitment(core, candidate, nonce))
        signed = self.issue(intent, "publisher")
        opening = self.issue(CandidateOpening(signed.id, candidate, nonce), "publisher")
        current = core.frozen_at

        def clock():
            return current

        verifiers = tuple(RoundVerifier(trust, signed, RoundJournal(self.root / f"{notary}.sqlite3", signed, trust, clock), clock)
                          for notary in notaries[:3])
        source = self.root / "left" / "source"
        manifest = tuple(SourceFile(path.relative_to(source).as_posix(), sha256(path.read_bytes()).hexdigest())
                         for path in sorted(source.rglob("*")) if path.is_file())
        spec = BuildSpec(manifest, FIXTURE_SOURCE_EPOCH)
        witnesses = []
        for seat in seats[:3]:
            work = self.root / seat.seat_id
            work.mkdir()
            artifact = isolated_build(spec, core, source, work, timeout=10)
            rebuilt = sha256(artifact.read_bytes()).hexdigest()
            require(rebuilt == candidate, "DEMO_SHARED_BUILD_MISMATCH")
            evidence = self.issue(BuildEvidence(signed.id, seat.seat_id, core.source_bundle, core.recipe,
                                               core.build_inputs, core.toolchain, core.target, rebuilt, core.expires_at),
                                  seat.workflow)
            witness = WitnessRound(trust, signed, seat.seat_id, work / "opening", clock)
            commit = witness.commit(lambda: (artifact, evidence), self.keys[seat.participant].sign)
            for verifier in verifiers:
                verifier.receive(Channel.COMMIT, commit)
            witnesses.append(witness)
            current += 1
        current = core.commit_close
        for verifier in verifiers:
            verifier.advance()
            verifier.receive(Channel.CANDIDATE, opening)
        for witness in witnesses:
            reveal, evidence = witness.reveal()
            for verifier in verifiers:
                verifier.receive(Channel.REVEAL, reveal, evidence)
        current = core.reveal_close
        snapshots = tuple(verifier.journal.snapshot() for verifier in verifiers)
        transcript = canonical_transcript(policy, signed, snapshots[0])
        policy_file, transcript_file = self.root / "shared-policy.json", self.root / "shared-transcript.json"
        for path, value in ((policy_file, policy), (transcript_file, transcript)):
            self.document(path, canonical(asdict(value)))
        key = build_key(policy, intent)
        assembly = [*CLI, "receipt", "--policy", str(policy_file), "assemble", "--transcript", str(transcript_file), "--build-key", key]
        for notary, snapshot_data in zip(notaries, snapshots):
            token = attest_transcript(policy, transcript, snapshot_data, notary, self.keys[notary].sign, now=current)
            path = self.root / f"{notary}.json"
            self.document(path, token.to_bytes())
            assembly.extend(("--attestation", str(path)))
        self.capture("portable-receipt.json", assembly)
        receipt_file = self.output / "portable-receipt.json"
        first_status = StatusCheckpoint(policy.id, 1, "", self.now, core.expires_at, ())
        revoked = StatusCheckpoint(policy.id, 2, first_status.id, self.now, core.expires_at, (candidate,))

        def certified(*checkpoints):
            return canonical(tuple(asdict(CertifiedStatus(tuple(self.issue(item, role) for role in notaries[:3])))
                                   for item in checkpoints))

        status_file = self.root / "shared-status.json"
        self.document(status_file, certified(first_status))
        inventories = self.root / "inventory"
        inventories.mkdir()
        for fleet, deploy, lock_path in (("east", profile, lock), ("west", peer, peer_lock)):
            config = {"policy": policy_file, "receipt": receipt_file, "status": status_file, "build_key": key}
            with deploy.open("a", encoding="utf-8") as handle:
                handle.write("\n[shared_release]\n" + "".join(f"{name} = {json.dumps(str(value))}\n" for name, value in config.items()))
            result = self.capture(f"{fleet}-active.json", (*CLI, "upgrade", "--profile", str(deploy), "--lock", str(lock_path), "--promote"))
            require(result["observation"]["status"] == Status.ACTIVE, "SHARED_DEMO_NOT_ACTIVE")
            operator = Profile.read(deploy).operator()
            alias = operator.deployment.alias
            self.document(inventories / f"{alias}.json", self.issue(snapshot(operator), alias).to_bytes())
        self.document(status_file, certified(first_status, revoked))
        check = (*CLI, "upgrade", "--profile", str(profile), "--lock", str(lock), "--promote")
        blocked = self.capture("shared-revoked.json", check, 10)
        require(blocked["decision"]["reason"] == "SHARED_ARTIFACT_REVOKED", "SHARED_DEMO_REVOCATION_NOT_ENFORCED")
        findings = self.capture("shared-recall.json", (*CLI, "recall", "--profile", str(profile), "--inventory", str(inventories)))
        require([(item["status"], item["position"]) for item in findings["findings"]] ==
                [("OBSERVED_AFFECTED", "CURRENT"), ("OBSERVED_AFFECTED", "CURRENT"), ("UNKNOWN", "")], "SHARED_DEMO_RECALL_FAILED")
        self.document(status_file, certified(first_status))
        rollback = self.capture("shared-rollback-refused.json", check, 11)
        require(rollback["decision"]["reason"] == "SHARED_STATUS_ROLLBACK", "SHARED_DEMO_ROLLBACK_NOT_ENFORCED")

    def run(self):
        self.capture("doctor.json", (*CLI, "doctor", "--pm2", str(self.pm2)))
        self.capture("rebuild.json", (sys.executable, str(REPO / "examples/rebuild-proof/prove.py"), "--zip-fingerprint"))
        first, second = self.service("validator-a"), self.service("validator-b")
        profile, lock, candidate, trust, intent, report, report_id = self.release("benign", first, "0.1.0", ("alpha", "bravo"))

        def check(name, profile, lock, expected, *, promote=False):
            args = (*CLI, "upgrade" if promote else "check", "--profile", str(profile), "--lock", str(lock))
            return self.capture(name, (*args, "--promote") if promote else args, expected)

        allowed = check("allow.json", profile, lock, 0, promote=True)
        require(allowed["observation"]["status"] == Status.ACTIVE, "DEMO_PM2_NOT_ACTIVE")
        peer, peer_lock, *_ = self.release("peer", second, "0.0.9", ("alpha", "bravo"))
        require(check("peer.json", peer, peer_lock, 0, promote=True)["observation"]["status"] == Status.ACTIVE,
                "DEMO_PEER_NOT_ACTIVE")
        for name, seats, tampered, status, reason in (
            ("tampered", ("alpha", "bravo"), True, 10, "REFERENCE_DIGEST_MISMATCH"),
            ("missing", ("alpha",), False, 11, "QUORUM_MISSING"),
            ("clone", ("alpha", "alpha-clone", "bravo"), False, 11, "QUORUM_MISSING"),
        ):
            blocked, blocked_lock, _, _, _, negative, _ = self.release(name, first, "0.1.0", seats, tampered=tampered)
            result = check(f"{name}.json", blocked, blocked_lock, status)
            require(result["reason"] == reason, "DEMO_UNEXPECTED_DECISION")
            if name == "clone":
                require(sum(entry.reason == "GROUP_COMMIT_CONFLICT" for entry in negative.rejected) == 2, "DEMO_CLONE_ACCEPTED")
                self.record("clone-report.json", canonical(asdict(negative)), ("make", "demo"))
        points = incentive_points(trust, intent, report, ())
        peak = max(points.values())
        self.record("weights-preview.json", canonical({"scope": "local preview, not submitted", "report_id": report_id,
                    "group_points": points, "normalized": {group: (score * 65535 + peak // 2) // peak
                                                            for group, score in points.items()}}), ("make", "demo"))
        *_, trap, trap_id = self.release("import-trap", first, "0.1.0", ("alpha", "bravo"), import_trap=True)
        require(trap.quorum_count == 2 and trap.candidate_digest == trap.reference_digest, "DEMO_IMPORT_TRAP_FAILED")
        self.record("witness-import-trap.json", canonical({"report_id": trap_id, "quorum_count": trap.quorum_count,
                    "source": "__init__.py raises immediately on import", "promoted": False}), ("make", "demo"))
        revoke = Revocation("demo-revocation", candidate, "", "", "", "", "demo-recall", framed_hash("demo-cause", candidate))
        feed = self.issue(RevocationBundle(SCOPE, 2, self.now, self.now + 600, (revoke,), ()), "operator")
        feed_path = self.root / "revocations.json"
        feed_path.write_bytes(feed.to_bytes())
        self.capture("revocation-import.json", (*CLI, "revocations", "--profile", str(profile), "import", "--feed", str(feed_path)))
        require(check("revoked.json", profile, lock, 10)["reason"] == "ACTIVE_REVOCATION", "DEMO_REVOCATION_NOT_ENFORCED")
        inventories = self.root / "inventory"
        inventories.mkdir()
        for document in (profile, peer):
            operator = Profile.read(document).operator()
            alias = operator.deployment.alias
            inventory = snapshot(operator)
            require(bool(inventory.current_id), "DEMO_LIVE_INVENTORY_UNCONFIRMED")
            self.document(inventories / f"{alias}.json", self.issue(inventory, alias).to_bytes())
        findings = self.capture("recall.json", (*CLI, "recall", "--profile", str(profile), "--inventory", str(inventories)))
        require([(row["deployment"], row["status"], row["position"]) for row in findings["findings"]] == [
            ("validator-a", "OBSERVED_AFFECTED", "CURRENT"), ("validator-b", "NO_MATCH_IN_OBSERVATIONS", ""),
            ("validator-c", "UNKNOWN", "")], "DEMO_UNEXPECTED_RECALL")
        self.capture("simulation.json", (*CLI, "simulate", "--seed", "677", "--rounds", "50"))


def main():
    parser = ArgumentParser(description="Run and capture the offline Mona release-admission and PM2 demo")
    parser.add_argument("--pm2", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--shared", action="store_true")
    args = parser.parse_args()
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    (output / "manifest.json").unlink(missing_ok=True)
    with TemporaryDirectory(prefix="mona-demo-") as directory:
        demo = Demo(Path(directory), output, args.pm2.absolute())
        os.environ["PM2_HOME"] = demo.env["PM2_HOME"]
        try:
            demo.shared() if args.shared else demo.run()
        finally:
            demo.pm2_command("kill", check=False)
        command = "make demo-shared" if args.shared else "make demo"
        (output / "manifest.json").write_text(json.dumps({"reproduce": command, "artifacts": demo.commands},
                                                         indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Captured {len(demo.commands)} verified demo outputs in {output}")


if __name__ == "__main__":
    main()
