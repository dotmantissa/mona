from dataclasses import replace
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from mona_subnet.shared_receipts import KeyPin
from mona_subnet.shared_study import ARMS, DESIGN_ID, STRATA, WINDOWS, SharedTrial, compare_shared
from mona_subnet.wire import ProtocolError, framed_hash, sign


def test_three_arm_replay_retains_ties_and_losses(tmp_path):
    artifact = b"synthetic evaluator fixture; not a measured study"
    artifact_id = sha256(artifact).hexdigest()
    (tmp_path / artifact_id).write_bytes(artifact)
    keys = {arm: Ed25519PrivateKey.generate() for arm in ARMS}
    pins = tuple(KeyPin(arm, key.public_key().public_bytes_raw().hex()) for arm, key in keys.items())
    rows = []
    for stratum in STRATA:
        for window in range(1, WINDOWS + 1):
            for arm in ARMS:
                outcome = "HOLD" if stratum == "digest-mismatch" else "ALLOW"
                if stratum == "administrator-outage" and arm == "centralized" and window <= 30:
                    outcome = "UNKNOWN"
                elif stratum == "normal" and arm == "mona" and window == 1:
                    outcome = "UNKNOWN"
                cost = 150_000 if stratum == "turnover" and arm == "mona" else 200_000
                body = SharedTrial(DESIGN_ID, stratum, window, arm, framed_hash("study-test", [stratum, window]),
                                   2, outcome, 1000, cost, artifact_id)
                rows.append((body, sign(body, arm, keys[arm].sign)))
    signed = tuple(envelope for _, envelope in rows)
    summary = compare_shared(pins, signed, tmp_path)
    assert summary["thresholds_met"] is True
    assert summary["windows"] == WINDOWS * len(STRATA)
    assert any("LOSS" in row["versus"].values() for row in summary["paired"])
    assert any("TIE" in row["versus"].values() for row in summary["paired"])
    with pytest.raises(ProtocolError, match="INCOMPLETE_SHARED_STUDY"):
        compare_shared(pins, signed[:-1], tmp_path)
    trial, _ = rows[0]
    invalid = sign(replace(trial, request_id="00" * 32), trial.arm, keys[trial.arm].sign)
    with pytest.raises(ProtocolError, match="UNMATCHED_SHARED_TRIAL"):
        compare_shared(pins, (invalid, *signed[1:]), tmp_path)
