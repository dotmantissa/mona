from dataclasses import asdict, replace
from pathlib import Path
import json
import os
import runpy
import shlex
import socket
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from mona import operator as operator_module
from mona import cli, config
from mona.cli import main
from mona.deployment import Deployment, PM2Adapter, await_health, release_pointer
from mona.gate import Authority, Evidence, Gate
from mona.models import Artifact, InstallPlan, PublisherPolicy, ReleasePassport
from mona.operator import Operator
from mona.recall import recall, snapshot
from mona.revocations import Revocation, RevocationBundle
from mona.state import State, Status
from mona_subnet.journal import Channel
from mona_subnet.protocol import WheelTarget
from mona_subnet.scoring import score
from mona_subnet.verdict import Outcome
from mona_subnet.wire import ProtocolError, canonical, sign

from conftest import Clock, hashed


class LocalProcess:
    def __init__(self, root):
        self.root = root
        self.process = None
        self.restarts = 0

    def stop(self):
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=5)

    def restart(self):
        self.stop()
        self.restarts += 1
        self.process = subprocess.Popen([sys.executable, "-m", "mona.cli", "launch", "--root", str(self.root)],
                                        env={**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")},
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def healthy(self, release):
        if self.process is None or self.process.poll() is not None:
            return False
        try:
            ready = (self.root / "releases" / release / "ready").read_text()
            return json.loads(ready) == {"pid": self.process.pid, "release": release}
        except (FileNotFoundError, ValueError):
            return False


@pytest.fixture
def owned_services(tmp_path, actors):
    authority = Ed25519PrivateKey.generate()
    pinned = Authority("operator", authority.public_key())
    service = tmp_path / "fixture"
    service.mkdir()
    package = service / "mona_release_fixture"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "__main__.py").write_text(
        'import json, os, time\nfrom pathlib import Path\n'
        'Path("ready").write_text(json.dumps({"pid": os.getpid(), "release": os.environ["MONA_RELEASE_ID"]}))\n'
        'if os.getenv("MONA_TEST_PORT"):\n'
        '    from http.server import BaseHTTPRequestHandler, HTTPServer\n'
        '    class Handler(BaseHTTPRequestHandler):\n'
        '        def do_GET(self):\n'
        '            self.send_response(200 if self.path == "/health" else 404)\n'
        '            self.end_headers()\n'
        '            self.wfile.write(Path("ready").read_bytes())\n'
        '    HTTPServer(("127.0.0.1", int(os.environ["MONA_TEST_PORT"])), Handler).serve_forever()\n'
        'while True: time.sleep(1)\n', encoding="utf-8")
    fixture = Path(__file__).parents[1] / "examples/rebuild-proof/prove.py"
    build = runpy.run_path(str(fixture))["build_wheel"]
    adapters = {}

    def sign_bundle(version, additions=(), reversals=(), expiry=600):
        return sign(RevocationBundle("fleet", version, 100, expiry, additions, reversals), pinned.issuer, authority.sign)

    feed = [sign_bundle(1)]

    def setup(alias, version, revision, *, alternate=False, reference=None, policy_version=1,
              pm2="/usr/bin/false", port=8000):
        source_config = (fixture.parent / "pyproject.toml").read_text().replace('"0.1.0"', f'"{version}"')
        (service / "pyproject.toml").write_text(source_config, encoding="utf-8")
        workspace = tmp_path / revision
        artifact = build(service, workspace, seed=19, alternate=alternate)
        rebuilt = build(service, workspace / "reference", seed=37)
        assert rebuilt == (reference or artifact)
        filename = next((workspace / "dist").glob("*.whl")).name
        root = tmp_path / alias
        adapter = adapters.setdefault(alias, LocalProcess(root))
        deployment = Deployment(alias, "validator", str(root), pm2, alias, port)
        target = WheelTarget("mona-release-fixture", version, filename, "linux-x86_64")
        plan = InstallPlan(1, target.package, (Artifact("staged", target, artifact),), "mona_release_fixture", deployment.id)
        policy = sign(PublisherPolicy("fleet", policy_version, "publisher", "staged", plan.application,
                                      deployment.id, (), 490), pinned.issuer, authority.sign)
        core = replace(actors.trust.core, policy_digest=policy.id, policy_version=policy_version, target=target,
                       round_id=revision)
        trust = replace(actors.trust, core=core)
        local = replace(actors, trust=trust, path=workspace / "round.sqlite", clock=Clock())
        intent, opening, journal = local.round(artifact)
        for seat in ("alpha", "bravo"):
            witnessed = build(service, workspace / seat, seed=59 if seat == "alpha" else 73)
            assert witnessed == rebuilt
            journal.submit(Channel.COMMIT, local.commit(intent, seat, artifact=witnessed))
        local.clock.now = 200
        journal.freeze_commits()
        journal.submit(Channel.CANDIDATE, opening)
        for seat in ("alpha", "bravo"):
            journal.submit(Channel.REVEAL, *local.reveal(intent, seat, artifact=rebuilt))
        journal.submit(Channel.REFERENCE, *local.reference(intent, artifact=rebuilt))
        local.clock.now = 300
        report = local.sign(score(trust, intent, journal.snapshot()), "validator")
        passport = local.sign(ReleasePassport(intent.id, policy.id, plan.id, plan.app.sha256, 480), "publisher")
        evidence = [Evidence(intent, policy, passport, report)]
        operator = Operator(Gate("fleet", pinned, trust), State(tmp_path / f"{alias}.sqlite"), deployment, adapter,
                            lambda: evidence[0], lambda: feed[0], local.clock)
        return operator, plan, workspace / "dist", evidence

    yield setup, feed, sign_bundle
    for adapter in adapters.values():
        adapter.stop()


def test_two_services_hold_and_recall_without_restart(owned_services):
    setup, feed, sign_bundle = owned_services
    primary, good, incoming, _ = setup("validator-a", "0.1.0", "canonical")
    peer, old, peer_incoming, _ = setup("validator-b", "0.0.9", "previous")
    assert primary.check(good, incoming).outcome == Outcome.ALLOW
    assert not Path(primary.deployment.root).exists() and not primary.state.path.exists()
    first = primary.upgrade(good, incoming, health_wait=5)
    assert first.observation.status == Status.ACTIVE
    assert primary.upgrade(good, incoming).observation == first.observation
    assert primary.adapter.restarts == 1
    assert peer.upgrade(old, peer_incoming, health_wait=5).observation.status == Status.ACTIVE
    old_pid = peer.adapter.process.pid
    pointer = release_pointer(Path(peer.deployment.root))
    held, alternate, alternate_incoming, _ = setup("validator-b", "0.1.0", "alternate", alternate=True,
                                                   reference=good.app.sha256, policy_version=2)
    assert alternate.app.sha256 != good.app.sha256
    denied = held.upgrade(alternate, alternate_incoming)
    assert denied.decision.reason == "REFERENCE_DIGEST_MISMATCH"
    assert release_pointer(Path(peer.deployment.root)) == pointer
    assert peer.adapter.process.pid == old_pid and peer.adapter.restarts == 1
    assert all(entry.observation.plan_id != alternate.id for entry in peer.state.entries("fleet", "validator-b"))
    assert not peer.state.entries("unrelated", "validator-b")

    exact = Revocation("exercise", good.app.sha256, "", "", "", "", "fixture-recall", hashed("exercise"))
    feed[0] = sign_bundle(2, (exact,))
    revocations = primary.refresh(persist=True)
    roster, signed_inventory = {}, {}
    for current in (primary, peer):
        alias = current.deployment.alias
        key = Ed25519PrivateKey.generate()
        roster[alias] = Authority(alias, key.public_key())
        signed_inventory[alias] = sign(snapshot(current), alias, key.sign)
        assert str(Path(current.deployment.root)) not in signed_inventory[alias].payload
    roster["validator-unknown"] = Authority("missing", Ed25519PrivateKey.generate().public_key())
    findings = recall("fleet", revocations, roster, signed_inventory, now=305, max_age=60)
    assert [(item.deployment, item.status, item.position) for item in findings] == [
        ("validator-a", "OBSERVED_AFFECTED", "CURRENT"), ("validator-b", "NO_MATCH_IN_OBSERVATIONS", ""),
        ("validator-unknown", "UNKNOWN", ""),
    ]
    stale = recall("fleet", replace(revocations, expires_at=305), roster, signed_inventory, now=305, max_age=60)
    assert stale[0].status == "OBSERVED_AFFECTED" and stale[1].reason == "REVOCATION_FEED_STALE"
    notification = findings[0].notification_id
    assert primary.state.claim_alert("fleet", notification)
    assert not primary.state.claim_alert("fleet", notification)
    assert primary.upgrade(good, incoming).decision.reason == "ACTIVE_REVOCATION"
    assert primary.adapter.restarts == peer.adapter.restarts == 1
    feed[0] = sign_bundle(1)
    assert primary.check(good, incoming).reason == "ACTIVE_REVOCATION"
    feed[0] = sign_bundle(3, reversals=(exact.id,), expiry=250)
    assert primary.check(good, incoming).reason == "ACTIVE_REVOCATION"
    feed[0] = sign_bundle(3, reversals=(exact.id,))
    assert primary.refresh(persist=True).active == ()
    assert primary.check(good, incoming).outcome == Outcome.ALLOW


def test_revocation_arriving_during_staging_prevents_pointer_switch(owned_services, monkeypatch):
    setup, feed, sign_bundle = owned_services
    operator, plan, incoming, _ = setup("validator-a", "0.1.0", "staging")
    original = operator_module.prepare_release

    def recall_when_staged(release, entrypoint):
        original(release, entrypoint)
        exact = Revocation("during-stage", plan.app.sha256, "", "", "", "", "fixture-recall", hashed("exercise"))
        feed[0] = sign_bundle(2, (exact,))

    monkeypatch.setattr(operator_module, "prepare_release", recall_when_staged)
    result = operator.upgrade(plan, incoming)
    assert result.decision.reason == "ACTIVE_REVOCATION"
    assert operator.adapter.restarts == 0 and release_pointer(Path(operator.deployment.root)) is None
    assert [entry.observation.status for entry in operator.state.entries("fleet", "validator-a")] == [Status.STAGED, Status.FAILED]


def test_interrupted_promotion_is_reconciled_only_with_health(owned_services, monkeypatch):
    setup, _, _ = owned_services
    operator, plan, incoming, _ = setup("validator-a", "0.1.0", "interrupted")
    restart = operator.adapter.restart

    def interrupt():
        restart()
        raise KeyboardInterrupt

    monkeypatch.setattr(operator.adapter, "restart", interrupt)
    with pytest.raises(KeyboardInterrupt):
        operator.upgrade(plan, incoming)
    assert operator.state.entries("fleet", "validator-a")[-1].observation.status == Status.PROMOTING
    assert operator.upgrade(plan, incoming).decision.reason == "RECONCILIATION_REQUIRED"
    release = release_pointer(Path(operator.deployment.root))
    assert await_health(operator.adapter, release, wait=5)
    assert operator.reconcile().status == Status.ACTIVE
    assert operator.adapter.restarts == 1


def test_passport_binds_exact_plan_and_rollbacks_stay_blocked(owned_services):
    setup, _, _ = owned_services
    operator, plan, incoming, evidence = setup("validator-a", "0.1.0", "passport")
    assert operator.check(replace(plan, entrypoint="different.module"), incoming).reason == "PASSPORT_BINDING_MISMATCH"
    operator.state.floor_policy("fleet", 2, hashed("new policy"), persist=True)
    assert operator.check(plan, incoming).reason == "POLICY_ROLLBACK_OR_FORK"
    with pytest.raises(ProtocolError, match="POLICY_ROLLBACK_OR_FORK"):
        operator.state.floor_policy("fleet", 2, hashed("conflicting policy"), persist=True)
    evidence[0] = replace(evidence[0], passport=None)
    assert not Path(operator.deployment.root).exists()


def test_running_service_is_unchanged_when_replacement_evidence_is_unusable(owned_services):
    setup, feed, sign_bundle = owned_services
    primary, known, source, _ = setup("validator-a", "0.0.9", "active")
    assert primary.upgrade(known, source, health_wait=5).observation.status == Status.ACTIVE
    candidate, plan, incoming, evidence = setup("validator-a", "0.1.0", "replacement", policy_version=2)
    original = evidence[0]
    root = Path(candidate.deployment.root)
    pointer = release_pointer(root)
    pid = primary.adapter.process.pid
    history = primary.state.entries("fleet", "validator-a")
    for altered, outcome, reason in (
        (replace(original, report=None), Outcome.UNKNOWN, "REPORT_MISSING"),
        (replace(original, passport=None), Outcome.UNKNOWN, "PASSPORT_MISSING"),
    ):
        evidence[0] = altered
        decision = candidate.upgrade(plan, incoming).decision
        assert (decision.outcome, decision.reason) == (outcome, reason)
    evidence[0] = original
    feed[0] = sign_bundle(2, expiry=300)
    assert candidate.upgrade(plan, incoming).decision.outcome == Outcome.UNKNOWN
    assert release_pointer(root) == pointer and primary.adapter.process.pid == pid
    assert primary.adapter.restarts == 1 and primary.adapter.healthy(pointer)
    assert primary.state.entries("fleet", "validator-a") == history


def test_cli_release_check_exits_fail_closed_without_writes(owned_services, tmp_path, monkeypatch, capsys):
    setup, feed, sign_bundle = owned_services
    operator, plan, incoming, evidence = setup("validator-a", "0.1.0", "release-check")
    monkeypatch.setattr(config.time, "time", operator.clock)
    trust = operator.gate.trust
    authority = operator.gate.authority
    profile = tmp_path / "ops.toml"
    lock = tmp_path / "mona.lock.json"
    lock.write_bytes(canonical(asdict(plan)))
    for name, document in (("core", trust.core), ("roster", trust.roster)):
        (tmp_path / f"{name}.json").write_bytes(canonical(asdict(document)))
    documents = {name: getattr(evidence[0], name) for name in ("intent", "policy", "passport", "report")}
    documents["revocations"] = feed[0]
    for name, document in documents.items():
        (tmp_path / f"{name}.json").write_bytes(document.to_bytes())
    sections = {
        "deployment": asdict(operator.deployment),
        "authority": {"issuer": authority.issuer, "key": authority.key.public_bytes_raw().hex()},
        "round": {"core": "core.json", "roster": "roster.json", "candidate_embargoed": True},
        "keys": {name: key.public_bytes_raw().hex() for name, key in trust.keys.items()},
        "documents": {name: f"{name}.json" for name in documents},
    }
    lines = [f'id = {json.dumps(operator.gate.profile)}', f'state = {json.dumps(str(operator.state.path))}',
             f'wheelhouse = {json.dumps(str(incoming))}']
    for section, values in sections.items():
        lines.extend([f"[{section}]", *(f"{name} = {json.dumps(value)}" for name, value in values.items())])
    profile.write_text("\n".join(lines), encoding="utf-8")

    def check(command, *options):
        code = main([command, "--profile", str(profile), "--lock", str(lock), *options])
        return code, json.loads(capsys.readouterr().out)

    code, allowed = check("check")
    assert code == 0 and allowed["outcome"] == Outcome.ALLOW
    assert check("upgrade", "--dry-run") == (0, allowed)
    second = Ed25519PrivateKey.generate()
    third = Ed25519PrivateKey.generate()
    profile.write_text("\n".join((*lines, "[report_authorization]", 'mode = "endorsements"', "threshold = 2",
                                'proofs = ["second.json", "third.json"]', "[report_authorization.validators]",
                                f'second = "{second.public_key().public_bytes_raw().hex()}"',
                                f'third = "{third.public_key().public_bytes_raw().hex()}"')), encoding="utf-8")
    code, unknown = check("check")
    assert (code, unknown["reason"]) == (11, "INSUFFICIENT_VALIDATOR_SIGNATURES")
    monkeypatch.setattr(cli, "_signing_key", lambda _: second)
    assert main(["endorse", "--profile", str(profile), "--journal", str(incoming.parent / "round.sqlite"),
                 "--issuer", "second", "--key", "unused-test-key"]) == 0
    (tmp_path / "second.json").write_bytes(capsys.readouterr().out.encode("ascii"))
    code, authorized = check("check")
    assert (code, authorized["authority_mode"]) == (0, "VALIDATOR_QUORUM")
    endorse = ["endorse", "--profile", str(profile), "--journal", str(incoming.parent / "round.sqlite"),
               "--key", "unused-test-key"]
    assert main([*endorse, "--issuer", "second", "--issue-at", "300"]) == 0
    (tmp_path / "report.json").write_bytes(capsys.readouterr().out.encode("ascii"))
    (tmp_path / "second.json").unlink()
    assert check("check")[0] == 11
    monkeypatch.setattr(cli, "_signing_key", lambda _: third)
    assert main([*endorse, "--issuer", "third"]) == 0
    (tmp_path / "third.json").write_bytes(capsys.readouterr().out.encode("ascii"))
    code, authorized = check("check")
    assert (code, authorized["authority_mode"]) == (0, "VALIDATOR_QUORUM")
    (tmp_path / "third.json").unlink()
    (tmp_path / "report.json").unlink()
    code, unknown = check("check")
    assert (code, unknown["outcome"], unknown["reason"]) == (11, Outcome.UNKNOWN, "REPORT_MISSING")
    (tmp_path / "report.json").write_bytes(documents["report"].to_bytes())
    revoked = Revocation("cli-recall", plan.app.sha256, "", "", "", "", "fixture-recall", hashed("cli evidence"))
    (tmp_path / "revocations.json").write_bytes(sign_bundle(1, (revoked,)).to_bytes())
    code, held = check("check")
    assert (code, held["outcome"], held["reason"]) == (10, Outcome.HOLD, "ACTIVE_REVOCATION")
    lock.write_bytes(b"not a lock")
    assert check("check")[0] == 2
    assert not Path(operator.deployment.root).exists() and not operator.state.path.exists()


@pytest.mark.skipif(not os.getenv("MONA_TEST_PM2"), reason="requires an explicitly installed PM2 executable")
def test_pm2_launcher_and_health_against_owned_service(owned_services, tmp_path, monkeypatch):
    setup, _, _ = owned_services
    executable = str(Path(os.environ["MONA_TEST_PM2"]).absolute())
    monkeypatch.setenv("PM2_HOME", str(tmp_path / "pm2"))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    operator, plan, incoming, evidence = setup("validator-a", "0.1.0", "pm2", pm2=executable, port=port)
    monkeypatch.setenv("MONA_TEST_PORT", str(port))
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).parents[1] / "src"))
    operator.adapter = PM2Adapter(operator.deployment)
    script = tmp_path / "launch"
    launcher = [sys.executable, "-m", "mona.cli", "launch", "--root", operator.deployment.root]
    script.write_text("#!/bin/sh\nexec " + shlex.join(launcher) + "\n", encoding="utf-8")
    script.chmod(0o700)

    def pm2(*args, check=True):
        return subprocess.run([executable, *args], capture_output=True, text=True, check=check, timeout=20)

    try:
        pm2("start", str(script), "--name", operator.deployment.process, "--interpreter", "none", "--no-autorestart")
        result = operator.upgrade(plan, incoming, health_wait=10)
        assert result.observation.status == Status.ACTIVE, result
        root = Path(operator.deployment.root)
        release = release_pointer(root)
        ready = root / "releases" / release / "ready"
        active = json.loads(ready.read_text())
        evidence[0] = replace(evidence[0], report=None)
        assert operator.upgrade(plan, incoming).decision.reason == "REPORT_MISSING"
        assert release_pointer(root) == release and json.loads(ready.read_text()) == active
        assert operator.adapter.healthy(release)
    finally:
        pm2("kill", check=False)
