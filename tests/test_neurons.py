from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
import socket
import time

import pytest

from mona_subnet.build_runner import RECIPE, BuildSpec, SourceFile, toolchain_id
from mona_subnet.neurons import RoundPlan, release_signal, validator_round, witness_round
from mona_subnet.round_transport import RoundClient, TransportUnavailable
from mona_subnet.scoring import QuorumReport
from mona_subnet.wire import canonical

from conftest import ALTERNATE, ORIGINAL, hashed


def wait_for_intent(client):
    for _attempt in range(50):
        try:
            return client.intent()
        except TransportUnavailable:
            time.sleep(0.02)
    pytest.fail("round server did not open")


@pytest.mark.parametrize(("scenario", "seats", "digest", "signal", "groups"), [
    ("honest", ("alpha", "bravo"), ORIGINAL, "ALLOW_EVIDENCE", 2),
    ("different", ("alpha", "bravo"), ALTERNATE, "HOLD_EVIDENCE", 2),
    ("missing", ("alpha",), ORIGINAL, "UNKNOWN_EVIDENCE", 1),
    ("cloned", ("alpha", "alpha-clone", "bravo"), ORIGINAL, "UNKNOWN_EVIDENCE", 1),
    ("late", ("alpha", "bravo"), ORIGINAL, "UNKNOWN_EVIDENCE", 1),
])
def test_neuron_round_over_real_http(actors, tmp_path, monkeypatch, scenario, seats, digest, signal, groups):
    payload = b"verified builder output fixture"
    wheel_digest = sha256(payload).hexdigest()
    actual_candidate = wheel_digest if digest == ORIGINAL else digest
    spec = BuildSpec((SourceFile("pyproject.toml", hashed("fixture")),), 1767225600)
    core = replace(actors.trust.core, source_bundle=spec.source_bundle, build_inputs=spec.build_inputs,
                   recipe=RECIPE, toolchain=toolchain_id())
    actors.trust = replace(actors.trust, core=core)
    intent, opening, _journal = actors.round(actual_candidate)
    reference, evidence = actors.reference(intent, artifact=wheel_digest)
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    for name, record in {"core": core, "roster": actors.trust.roster, "build": spec}.items():
        (plan_dir / f"{name}.json").write_bytes(canonical(asdict(record)))
    (plan_dir / "keys.json").write_bytes(canonical({issuer: key.public_bytes_raw().hex()
                                                  for issuer, key in actors.trust.keys.items()}))
    for name, envelope in {"candidate": opening, "reference": reference, "reference-evidence": evidence}.items():
        (plan_dir / f"{name}.json").write_bytes(envelope.to_bytes())
    plan = RoundPlan.read(plan_dir)

    def signer(issuer, trust):
        assert trust.keys[issuer] == actors.private[issuer].public_key()
        return actors.private[issuer].sign

    def build(spec, core, source, workspace, *, timeout):
        wheel = workspace / core.target.filename
        wheel.write_bytes(payload)
        return wheel

    monkeypatch.setattr("mona_subnet.neurons.isolated_build", build)
    state = tmp_path / "validator"
    state.mkdir()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    client = RoundClient(f"http://127.0.0.1:{port}")

    def tick(seat):
        witness_round(client, plan, intent, seat, tmp_path / seat, clock=actors.clock,
                      signer=signer, build_timeout=10)

    with ThreadPoolExecutor(max_workers=1) as threads:
        future = threads.submit(validator_round, plan, intent, state, port=port, clock=actors.clock, signer=signer)
        try:
            assert wait_for_intent(client) == intent
            for seat in seats:
                if scenario != "late" or seat != "bravo":
                    tick(seat)
            actors.clock.now = core.commit_close
            time.sleep(0.35)
            for seat in seats:
                tick(seat)
        finally:
            actors.clock.now = core.reveal_close
        signed = future.result(timeout=3)
    report = plan.trust.verify(signed, QuorumReport)
    assert (release_signal(report), report.quorum_count) == (signal, groups)
    if scenario == "cloned":
        assert sum(item.reason == "GROUP_COMMIT_CONFLICT" for item in report.rejected) == 2
    restarted = validator_round(plan, intent, state, port=port, clock=actors.clock, signer=signer)
    assert restarted == signed
