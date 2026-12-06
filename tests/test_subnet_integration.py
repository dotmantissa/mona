from dataclasses import asdict, replace

import pytest

from mona_subnet.chain import (
    ChainUnavailable, OwnerPolicy, RuntimeEvent, SignedOwnerPolicy, finalized_subnet, observe_weights, propose_weights,
    verify_binding,
)
from mona_subnet.experiment import Case, Design, Study, Trial, compare
from mona_subnet.protocol import WitnessCommit, WitnessReveal
from mona_subnet.scoring import score
from mona_subnet.wire import ProtocolError, canonical, decode_record, framed_hash
from mona_subnet.worker import commit_build, reveal_build

from conftest import ALTERNATE, ORIGINAL, hashed
from test_scoring import close, complete


class Reader:
    genesis_hash = hashed("testnet")
    block = hashed("finalized head")
    height = 90

    def __init__(self):
        self.cells = {("Timestamp", "Now", ()): 300_000}
        self.block_events = ()
        for name, key, value in (
            ("NetworkRegisteredAt", (), 10), ("SubnetOwner", (), "owner"), ("NetworksAdded", (), True),
            ("Uids", ("validator-hotkey",), 0), ("Uids", ("witness-1",), 1), ("Uids", ("witness-2",), 2),
            ("Keys", (0,), "validator-hotkey"), ("Keys", (1,), "witness-1"), ("Keys", (2,), "witness-2"),
            ("ValidatorPermit", (), [True, False, False]), ("MinAllowedWeights", (), 2),
            ("MaxWeightsLimit", (), 65535), ("WeightsVersionKey", (), 33), ("CommitRevealWeightsEnabled", (), True),
        ):
            self.set(name, value, *key)

    def set(self, item, value, *keys):
        self.cells["SubtensorModule", item, (1, *keys)] = value

    def genesis(self):
        return self.genesis_hash

    def finalized(self):
        return self.block

    def block_number(self, block):
        assert block == self.block
        return self.height

    def block_hash(self, height):
        assert height == self.height
        return self.block

    def events(self, block):
        assert block == self.block
        return self.block_events

    def value(self, pallet, item, keys, block):
        assert block == self.block
        return self.cells.get((pallet, item, keys))

    def verify_owner(self, account, payload, signature):
        return account == "owner" and b"mona/subnet-owner-policy" in payload and signature == "00" * 64


def instance(reader, subnet):
    return replace(subnet, genesis=reader.genesis_hash,
                   registration=framed_hash("subnet-registration", [reader.genesis_hash, subnet.netuid, 10]))


def test_chain_binding_requires_present_fresh_storage_owner_and_exact_statement(actors):
    reader = Reader()
    subnet = instance(reader, actors.trust.core.subnet)
    statement = OwnerPolicy(subnet, "owner", hashed("policy"), 250, 330)
    proof = SignedOwnerPolicy(statement, "00" * 64)
    binding = verify_binding(reader, proof, subnet, "owner", statement.policy_id, 301, 15)
    assert binding.expires_at == 315 and binding.head.block == reader.block
    with pytest.raises(ChainUnavailable, match="CHAIN_HEAD_NOT_FRESH"):
        finalized_subnet(reader, subnet, 315, 15)
    with pytest.raises(ProtocolError, match="WRONG_CHAIN_GENESIS"):
        finalized_subnet(reader, replace(subnet, genesis=hashed("wrong")), 301, 15)
    with pytest.raises(ProtocolError, match="OWNER_POLICY_BINDING_MISMATCH"):
        verify_binding(reader, proof, subnet, "owner", hashed("another policy"), 301, 15)
    reader.set("SubnetOwner", "new-owner")
    with pytest.raises(ProtocolError, match="SUBNET_OWNER_CHANGED"):
        verify_binding(reader, proof, subnet, "owner", statement.policy_id, 301, 15)
    reader.set("NetworkRegisteredAt", 11)
    with pytest.raises(ProtocolError, match="SUBNET_REGISTRATION_CHANGED"):
        finalized_subnet(reader, subnet, 301, 15)
    reader.set("NetworkRegisteredAt", None)
    with pytest.raises(ChainUnavailable, match="CHAIN_STORAGE_MISSING"):
        finalized_subnet(reader, subnet, 301, 15)


def test_equal_credit_weights_are_bound_to_roster_and_finalized_state(actors):
    reader = Reader()
    core = replace(actors.trust.core, subnet=instance(reader, actors.trust.core.subnet))
    actors.trust = replace(actors.trust, core=core)
    intent, journal = complete(actors, ALTERNATE)
    report = actors.sign(score(actors.trust, intent, close(actors, journal)), "validator")

    def proposal():
        return propose_weights(reader, actors.trust, intent, report, "validator-hotkey", {"alpha": "witness-1", "bravo": "witness-2"},
                               now=300, max_age=15)

    prepared = proposal()
    assert decode_record(type(prepared), canonical(asdict(prepared))) == prepared
    assert (prepared.uids, prepared.weights, prepared.commit_reveal, prepared.report_id) == ((1, 2), (65535, 65535), True, report.id)
    reader.set("MinAllowedWeights", 3)
    with pytest.raises(ProtocolError, match="CHAIN_WEIGHT_LIMITS_NOT_MET"):
        proposal()
    reader.set("ValidatorPermit", [False])
    with pytest.raises(ProtocolError, match="VALIDATOR_NOT_PERMITTED"):
        proposal()
    reader.height += 1
    reader.block = hashed("next head")
    reader.set("Weights", [(1, 65535), (2, 65535)], 0)
    reader.set("LastUpdate", [reader.height, 0, 0])
    commit = RuntimeEvent("SubtensorModule", "TimelockedWeightsCommitted", ("validator-hotkey", 1), 5)
    applied = RuntimeEvent("SubtensorModule", "WeightsSet", (1, 0), None)
    revealed = RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (1, "validator-hotkey"), None)
    for events in ((commit,), (applied, commit), (applied, replace(revealed, attributes=(1, "other-hotkey")))):
        reader.block_events = events
        with pytest.raises(ProtocolError, match="WEIGHTS_APPLICATION_UNCONFIRMED"):
            observe_weights(reader, prepared, now=305, max_age=15)
    reader.block_events = (commit, applied, revealed)
    observed = observe_weights(reader, prepared, now=305, max_age=15, block=f"0x{reader.block}")
    assert observed.weights == ((1, 65535), (2, 65535)) and observed.report_id == report.id
    assert (observed.weights_set_event, observed.confirmation_event) == (1, 2)
    reader.block_events = (replace(applied, extrinsic=4), RuntimeEvent("System", "ExtrinsicSuccess", (), 4))
    direct = observe_weights(reader, replace(prepared, commit_reveal=False), now=305, max_age=15)
    assert (direct.weights_set_event, direct.confirmation_event) == (0, 1)
    reader.block_events = (applied, revealed)
    reader.set("Keys", "replacement", 2)
    with pytest.raises(ProtocolError, match="UID_MAPPING_CHANGED"):
        observe_weights(reader, prepared, now=305, max_age=15)


def test_worker_spools_secret_opening_before_commit_and_waits_for_cutoff(actors, tmp_path):
    intent, _, _ = actors.round()
    wheel = tmp_path / actors.trust.core.target.filename
    wheel.write_bytes(b"owned workflow output fixture")
    result = hashed("owned workflow output fixture")
    evidence = actors.build(intent, "alpha", "workflow-a", result)
    spool = tmp_path / "sealed.json"
    commitment = commit_build(actors.trust, intent, "alpha", wheel, evidence, spool,
                              actors.private["participant-a"].sign, now=199)
    assert actors.trust.verify(commitment, WitnessCommit).intent_id == intent.id
    assert result not in commitment.payload and spool.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ProtocolError, match="REVEAL_NOT_OPEN"):
        reveal_build(actors.trust, intent, spool, now=199)
    opening, attached = reveal_build(actors.trust, intent, spool, now=200)
    assert attached == evidence and actors.trust.verify(opening, WitnessReveal).rebuild_digest == result


def test_matched_control_uses_same_groups_budget_and_candidate_truth():
    case = Case("first", hashed("same inputs"), "normal", ORIGINAL)
    design = Design(("a", "b", "c"), 3, 2, 50, 100, 1, 100, (case,))
    trial = Trial(case.id, case.inputs, "network", ("a", "b"), ("a", "b"), True, 20, ORIGINAL, 12, 13, 14, 30, hashed("evidence"))
    control = replace(trial, arm="centralized")
    assert compare(Study(design, (trial, control)))["threshold_met"] is False
    failure = replace(control, approved_digest=ALTERNATE)
    result = compare(Study(design, (trial, failure)))
    assert result["arms"]["centralized"]["false_approvals"] == 1
    with pytest.raises(ProtocolError, match="UNMATCHED_ASSIGNMENT_BUDGET"):
        compare(Study(design, (trial, replace(control, assignments=("other",)))))
