from copy import deepcopy
from types import SimpleNamespace

import pytest

from mona_subnet.protocol import SubnetInstance
from mona_subnet.wire import ProtocolError
from scripts import audit_testnet


BLOCK = "bb" * 32
NOW = 1_796_599_308
SUBNET = SubnetInstance(audit_testnet.GENESIS, 677, "cc" * 32)


@pytest.mark.parametrize("permits,version,replacement,agreement_only,expected_codes", [
    ([True, False, False], 4, False, False, ["INSUFFICIENT_VALIDATOR_PERMITS", "INSUFFICIENT_NONVALIDATOR_UIDS"]),
    ([True] * 3 + [False] * 5, 4, False, False, []),
    ([True] * 3 + [False] * 5, 5, False, False, ["UNSUPPORTED_COMMIT_REVEAL_CONFIGURATION"]),
    ([True] * 3 + [False] * 5, 4, True, False, ["INSUFFICIENT_NONVALIDATOR_UIDS"]),
    ([True] * 3 + [False] * 6, 4, True, False, []),
    ([True] * 2 + [False] * 6, 4, True, False, ["INSUFFICIENT_VALIDATOR_PERMITS"]),
    ([True] * 2 + [False] * 6, 4, True, True, []),
    ([True] + [False] * 6, 4, True, True, ["INSUFFICIENT_VALIDATOR_PERMITS"]),
])
def test_preflight_reads_one_block_and_never_claims_acceptance(monkeypatch, permits, version, replacement,
                                                              agreement_only, expected_codes):
    def finalized(reader, subnet, now, max_age):
        assert subnet == SUBNET and now == NOW and max_age == 180
        return SimpleNamespace(block=BLOCK, height=8604751, observed_at=now)

    class Reader:
        rpc = None

        def __init__(self):
            self.rpc = self

        def value(self, module, setting, keys, block):
            assert module == "SubtensorModule" and block == BLOCK
            assert keys == (() if setting == "CommitRevealWeightsVersion" else (677,))
            values = {"SubnetworkN": len(permits), "ValidatorPermit": permits,
                      "CommitRevealWeightsEnabled": True, "CommitRevealWeightsVersion": version}
            return values.get(setting, 1)

        def query(self, module, setting, keys, *, block_hash):
            assert (module, setting, keys, block_hash) == ("SubtensorModule", "StakeThreshold", [], f"0x{BLOCK}")
            return SimpleNamespace(value=0)

        def rpc_request(self, method, params):
            assert method == "state_getRuntimeVersion" and params == [f"0x{BLOCK}"]
            return {"result": {"specVersion": 499}}

    monkeypatch.setattr(audit_testnet, "finalized_subnet", finalized)
    receipt = audit_testnet.preflight(Reader(), SUBNET, now=NOW, replacement=replacement, agreement_only=agreement_only)
    assert receipt["required_witness_slots"] == (6 if replacement else 5)
    assert receipt["required_validator_permits"] == (2 if agreement_only else 3)
    assert [entry["code"] for entry in receipt["blockers"]] == expected_codes
    assert receipt["topology_and_settings_present"] is (not expected_codes)
    assert receipt["acceptance_verified"] is False
    assert receipt["settings"]["StakeThreshold"] == 0


def test_preflight_rejects_other_subnets_without_connecting():
    with pytest.raises(ProtocolError, match="WRONG_TESTNET_SUBNET"):
        audit_testnet.preflight(None, SubnetInstance(SUBNET.genesis, 1, SUBNET.registration), now=NOW)


def test_epoch_contrast_checks_unchanged_honest_rows_and_active_stake():
    vectors = {"ValidatorPermit": [True, True, True, False, False], "Active": [True] * 5,
               "StakeWeight": [25300, 25300, 14935, 0, 0], "Consensus": [0, 0, 0, 32767, 32767],
               "ValidatorTrust": [65535, 65535, 65535, 0, 0], "Incentive": [0, 0, 0, 32767, 32767]}
    baseline = {"netuid": 677, "runtime_spec_version": 499, "hotkeys": list("abcde"), "kappa": 32767,
                "height": 99, "vectors": vectors, "validator_weight_rows": {uid: [(3, 65535), (4, 65535)] for uid in range(3)}}
    deviation = deepcopy(baseline)
    deviation["height"] = 120
    deviation["validator_weight_rows"][2] = [(3, 65535), (4, 10000)]
    deviation["vectors"]["ValidatorTrust"][2] = 45000
    result = audit_testnet.contrast_epochs(baseline, deviation, 2, 3)
    assert result["observed_consistent_with_clipping"] is True and result["acceptance_verified"] is False
    deviation["validator_weight_rows"][0] = [(3, 65535), (4, 10000)]
    with pytest.raises(ProtocolError, match="HONEST_VALIDATOR_ROW_CHANGED"):
        audit_testnet.contrast_epochs(baseline, deviation, 2, 3)
