from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from threading import Thread

import pytest

from mona_subnet.journal import Channel, RoundJournal
from mona_subnet.build_runner import RECIPE, BuildSpec, SourceFile, isolated_build, toolchain_id
from mona_subnet.protocol import WitnessCommit
from mona_subnet.round_runtime import RoundVerifier, WitnessRound
from mona_subnet.round_transport import RoundClient, RoundServer
from mona_subnet.scoring import QuorumReport
from mona_subnet.wire import ProtocolError

from conftest import hashed


def test_runtime_recovers_commits_and_report_without_a_second_build(actors, tmp_path):
    payload = b"owned workflow artifact"
    digest = sha256(payload).hexdigest()
    intent, opening, journal = actors.round(digest)
    verifier = RoundVerifier(actors.trust, intent, journal, actors.clock)
    wheel = tmp_path / actors.trust.core.target.filename
    wheel.write_bytes(payload)

    def fail_build():
        pytest.fail("recovery must not start a second build")

    for seat in ("alpha", "bravo"):
        assignment = actors.trust.roster.seat(seat)
        evidence = actors.build(intent, seat, assignment.workflow, digest)
        witness = WitnessRound(actors.trust, intent, seat, tmp_path / f"{seat}.json", actors.clock)
        commit = witness.commit(lambda: (wheel, evidence), actors.private[assignment.participant].sign)
        recovered = replace(witness).commit(fail_build, actors.private[assignment.participant].sign)
        assert recovered == commit
        receipt = verifier.receive(Channel.COMMIT, commit)
        assert verifier.receive(Channel.COMMIT, recovered) == receipt

    def restart():
        return RoundVerifier(actors.trust, intent, RoundJournal(actors.path, intent, actors.trust, actors.clock), actors.clock)

    actors.clock.now = actors.trust.core.commit_close
    verifier = restart()
    verifier.advance()
    verifier.receive(Channel.CANDIDATE, opening)
    for seat in ("alpha", "bravo"):
        recovered = WitnessRound(actors.trust, intent, seat, tmp_path / f"{seat}.json", actors.clock)
        verifier.receive(Channel.REVEAL, *recovered.reveal())
    verifier.receive(Channel.REFERENCE, *actors.reference(intent, artifact=digest))
    actors.clock.now = actors.trust.core.reveal_close
    report_path = tmp_path / "report.json"
    signer = actors.private[actors.trust.roster.validator].sign
    signed = restart().finalize(report_path, signer)
    report = actors.trust.verify(signed, QuorumReport)
    assert (report.reason, report.quorum_count, report.candidate_digest) == ("QUORUM_PRESENT", 2, digest)
    actors.clock.now += 10
    assert restart().finalize(report_path, lambda _: pytest.fail("must reuse persisted report")) == signed


def test_runtime_rejects_foreign_or_unauthenticated_receipts_and_missed_freeze(actors, tmp_path):
    intent, _, journal = actors.round()
    verifier = RoundVerifier(actors.trust, intent, journal, actors.clock)
    commit = actors.commit(intent)
    with pytest.raises(ProtocolError, match="BAD_SIGNATURE"):
        verifier.receive(Channel.COMMIT, replace(commit, signature="00" * 64))
    foreign = replace(actors.trust.verify(commit, WitnessCommit), intent_id=hashed("different round"))
    with pytest.raises(ProtocolError, match="FOREIGN_INTENT"):
        verifier.receive(Channel.COMMIT, actors.sign(foreign, commit.issuer))
    actors.clock.now = actors.trust.core.reveal_close
    report_path = tmp_path / "report.json"
    with pytest.raises(ProtocolError, match="COMMITS_NOT_FROZEN"):
        verifier.finalize(report_path, actors.private[actors.trust.roster.validator].sign)
    assert not report_path.exists()


def test_signed_http_transport_uses_a_fresh_local_connection(actors):
    intent, _, journal = actors.round()
    verifier = RoundVerifier(actors.trust, intent, journal, actors.clock)
    commit = actors.commit(intent)
    with RoundServer(verifier, 0) as server:
        client = RoundClient(f"http://127.0.0.1:{server.server_port}")
        serving = Thread(target=server.serve_forever)
        serving.start()
        try:
            assert client.intent() == intent
            client.send(Channel.COMMIT, commit)
            client.send(Channel.COMMIT, commit)
            with pytest.raises(ProtocolError, match="ROUND_ENDPOINT_REJECTED"):
                client.send(Channel.COMMIT, replace(commit, signature="00" * 64))
            with pytest.raises(ProtocolError, match="UNKNOWN_ROUTE"):
                client.send(Channel.CANDIDATE, commit)
        finally:
            server.shutdown()
            serving.join(timeout=2)
    with pytest.raises(ProtocolError, match="INVALID_ROUND_ENDPOINT"):
        RoundClient("http://validator.example")


def test_isolated_recipe_rejects_drift_before_launching_any_process(actors, tmp_path):
    spec = BuildSpec((SourceFile("pyproject.toml", hashed("approved fixture")),), 1767225600)
    core = replace(actors.trust.core, source_bundle=spec.source_bundle, recipe=RECIPE, build_inputs=spec.build_inputs)
    with pytest.raises(ProtocolError, match="TOOLCHAIN_MISMATCH"):
        isolated_build(spec, core, tmp_path, tmp_path, timeout=10, bubblewrap=Path("/does-not-exist"))
    with pytest.raises(ProtocolError, match="UNSAFE_SOURCE_PATH"):
        SourceFile("../escape", hashed("unsafe"))
    assert toolchain_id() == toolchain_id()


def test_isolated_recipe_refuses_nonstatic_hatch_configuration(actors, tmp_path, monkeypatch):
    source = tmp_path / "source"
    workspace = tmp_path / "workspace"
    source.mkdir()
    workspace.mkdir()
    config = Path("examples/rebuild-proof/pyproject.toml").read_bytes() + b"\n[tool.hatch.build.hooks.custom]\n"
    (source / "pyproject.toml").write_bytes(config)
    spec = BuildSpec((SourceFile("pyproject.toml", sha256(config).hexdigest()),), 1767225600)
    core = replace(actors.trust.core, source_bundle=spec.source_bundle, recipe=RECIPE, build_inputs=spec.build_inputs,
                   toolchain=toolchain_id())
    monkeypatch.setattr("mona_subnet.build_runner.subprocess.run", lambda *args, **kwargs: pytest.fail("sandbox launched"))
    with pytest.raises(ProtocolError, match="UNSUPPORTED_BUILD_CONFIGURATION"):
        isolated_build(spec, core, source, workspace, timeout=10)
