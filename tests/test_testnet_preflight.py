from types import SimpleNamespace

import pytest

from mona_subnet.protocol import SubnetInstance
from mona_subnet.wire import ProtocolError
from scripts import audit_testnet


BLOCK = "bb" * 32
NOW = 1_796_599_308
SUBNET = SubnetInstance(audit_testnet.GENESIS, 677, "cc" * 32)


@pytest.mark.parametrize("permits,version,expected_codes", [
    ([True, False, False], 4, ["INSUFFICIENT_VALIDATOR_PERMITS", "INSUFFICIENT_NONVALIDATOR_UIDS"]),
    ([True] * 3 + [False] * 5, 4, []),
    ([True] * 3 + [False] * 5, 5, ["UNSUPPORTED_COMMIT_REVEAL_CONFIGURATION"]),
])
def test_preflight_reads_one_block_and_never_claims_acceptance(monkeypatch, permits, version, expected_codes):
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
    receipt = audit_testnet.preflight(Reader(), SUBNET, now=NOW)
    assert [entry["code"] for entry in receipt["blockers"]] == expected_codes
    assert receipt["topology_and_settings_present"] is (not expected_codes)
    assert receipt["acceptance_verified"] is False
    assert receipt["settings"]["StakeThreshold"] == 0


def test_preflight_rejects_other_subnets_without_connecting():
    with pytest.raises(ProtocolError, match="WRONG_TESTNET_SUBNET"):
        audit_testnet.preflight(None, SubnetInstance(SUBNET.genesis, 1, SUBNET.registration), now=NOW)
