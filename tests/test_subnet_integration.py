from dataclasses import asdict, replace
from hashlib import blake2b

import pytest

from mona_subnet.chain import (
    ChainUnavailable, OwnerPolicy, RuntimeEvent, SignedOwnerPolicy, finalized_subnet, observe_report_weights,
    observe_weights, propose_weights, verify_binding,
)
from mona_subnet.experiment import Case, Design, Study, Trial, compare
from mona_subnet.neuron_chain import ChainEnrollment, Submission, begin_submission, reconcile_submission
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
        self.history = {}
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

    def advance(self, millis=312_000):
        self.history[self.block] = (self.height, self.cells.copy(), self.block_events)
        self.height += 1
        self.block = hashed(f"finalized head {self.height}")
        self.cells["Timestamp", "Now", ()] = millis
        self.block_events = ()

    def genesis(self):
        return self.genesis_hash

    def finalized(self):
        return self.block

    def block_number(self, block):
        return self.height if block == self.block else self.history[block][0]

    def block_hash(self, height):
        return self.block if height == self.height else next(
            block for block, previous in self.history.items() if previous[0] == height
        )

    def events(self, block):
        return self.block_events if block == self.block else self.history[block][2]

    def value(self, pallet, item, keys, block):
        cells = self.cells if block == self.block else self.history[block][1]
        return cells.get((pallet, item, keys))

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


@pytest.fixture
def weight_round(actors):
    reader = Reader()
    core = replace(actors.trust.core, subnet=instance(reader, actors.trust.core.subnet))
    actors.trust = replace(actors.trust, core=core)
    intent, journal = complete(actors, ALTERNATE)
    report = score(actors.trust, intent, close(actors, journal))
    return reader, actors, intent, report, {"alpha": "witness-1", "bravo": "witness-2"}


def test_neuron_reconciliation_waits_for_exact_finalized_application(weight_round, tmp_path, monkeypatch):
    reader, actors, intent, report, seats = weight_round
    monkeypatch.setattr("mona_subnet.neuron_chain.GENESIS", reader.genesis_hash)
    signed = actors.sign(report, "validator")
    enrollment = ChainEnrollment("validator-hotkey", tuple(seats.items()))
    reader.set("LastUpdate", [0, 0, 0])
    reader.set("WeightsSetRateLimit", 100)
    reader.set("LastEpochBlock", 0)
    reader.set("Tempo", 360)
    reader.set("RevealPeriodEpochs", 1)
    reader.cells["SubtensorModule", "CommitRevealWeightsVersion", ()] = 4
    payload = b"fixture signed extrinsic"
    extrinsic = blake2b(payload, digest_size=32).hexdigest()
    ciphertext = hashed("fixture ciphertext")

    async def interrupted(proposal, path, reveal_version, clock):
        assert (proposal.uids, proposal.weights, reveal_version) == ((1, 2), (65535, 65535), 4)
        path.write_bytes(canonical(asdict(Submission(proposal, extrinsic, ciphertext, 34581971))))
        raise TimeoutError

    monkeypatch.setattr("mona_subnet.neuron_chain._submit", interrupted)
    with pytest.raises(TimeoutError):
        begin_submission(reader, actors.trust, intent, signed, enrollment, tmp_path, actors.clock)
    assert begin_submission(reader, actors.trust, intent, signed, enrollment, tmp_path, actors.clock) == "ALREADY_ATTEMPTED"

    def reconcile():
        return reconcile_submission(reader, actors.trust, intent, signed, enrollment, tmp_path, actors.clock)

    assert reconcile() == "AWAITING_FINALIZED_INCLUSION"
    reader.advance()
    actors.clock.now = 312
    reader.extrinsics = lambda block: [f"0x{payload.hex()}"]
    reader.block_events = (RuntimeEvent("SubtensorModule", "TimelockedWeightsCommitted",
                                       (enrollment.validator, 1, f"0x{ciphertext}", 34581971), 0),
                           RuntimeEvent("System", "ExtrinsicSuccess", (), 0))
    reader.set("LastUpdate", [91, 0, 0])
    assert reconcile() == "AWAITING_FINALIZED_APPLICATION"
    assert not (tmp_path / "application.json").exists()
    reader.advance(324_000)
    actors.clock.now = 324
    reader.set("Weights", [(1, 65535), (2, 65535)], 0)
    reader.block_events = (RuntimeEvent("SubtensorModule", "WeightsSet", (1, 0), None),
                           RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (1, enrollment.validator), None))
    reader.set("LastUpdate", [92, 0, 0])
    with pytest.raises(ProtocolError, match="WEIGHT_APPLICATION_NOT_ATTRIBUTABLE"):
        reconcile()
    reader.set("LastUpdate", [91, 0, 0])
    assert reconcile() == "APPLIED"
    assert (tmp_path / "application.json").exists()


def test_equal_credit_weights_are_bound_to_roster_and_finalized_state(weight_round):
    reader, actors, intent, report, seats = weight_round

    def proposal():
        return propose_weights(reader, actors.trust, intent, actors.sign(report, "validator"),
                               "validator-hotkey", seats, now=300, max_age=15)

    prepared = proposal()
    assert decode_record(type(prepared), canonical(asdict(prepared))) == prepared
    assert (prepared.uids, prepared.weights, prepared.commit_reveal, prepared.report_id) == (
        (1, 2), (65535, 65535), True, actors.sign(report, "validator").id,
    )
    reader.set("MinAllowedWeights", 3)
    with pytest.raises(ProtocolError, match="CHAIN_WEIGHT_LIMITS_NOT_MET"):
        proposal()
    reader.set("ValidatorPermit", [False])
    with pytest.raises(ProtocolError, match="VALIDATOR_NOT_PERMITTED"):
        proposal()
    reader.set("MinAllowedWeights", 2)
    reader.set("ValidatorPermit", [True])
    reader.advance()
    reader.set("Weights", [(1, 65535), (2, 65535)], 0)
    reader.set("LastUpdate", [reader.height, 0, 0])
    commit = RuntimeEvent("SubtensorModule", "TimelockedWeightsCommitted", ("validator-hotkey", 1), 5)
    applied = RuntimeEvent("SubtensorModule", "WeightsSet", (1, 0), None)
    revealed = RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (1, "validator-hotkey"), None)
    for events in ((commit,), (applied, commit), (applied, replace(revealed, attributes=(1, "other-hotkey"))),
                   (revealed, applied), (applied, commit, revealed), (applied, revealed, applied)):
        reader.block_events = events
        with pytest.raises(ProtocolError, match="WEIGHTS_APPLICATION_UNCONFIRMED"):
            observe_weights(reader, prepared, now=313, max_age=15)
    reader.block_events = (commit, applied, revealed)
    observed = observe_weights(reader, prepared, now=313, max_age=15, block=f"0x{reader.block}")
    assert observed.weights == ((1, 65535), (2, 65535)) and observed.report_id == prepared.report_id
    assert (observed.weights_set_event, observed.confirmation_event) == (1, 2)
    extrinsic = replace(applied, extrinsic=4)
    success = RuntimeEvent("System", "ExtrinsicSuccess", (), 4)
    direct_proposal = replace(prepared, commit_reveal=False)
    for events in ((extrinsic, replace(success, extrinsic=5)), (success, extrinsic)):
        reader.block_events = events
        with pytest.raises(ProtocolError, match="WEIGHTS_APPLICATION_UNCONFIRMED"):
            observe_weights(reader, direct_proposal, now=313, max_age=15)
    reader.block_events = (extrinsic, success)
    direct = observe_weights(reader, direct_proposal, now=313, max_age=15)
    assert (direct.weights_set_event, direct.confirmation_event) == (0, 1)
    reader.block_events = (applied, revealed)
    reader.set("Keys", "replacement", 2)
    with pytest.raises(ProtocolError, match="UID_MAPPING_CHANGED"):
        observe_weights(reader, prepared, now=313, max_age=15)


@pytest.mark.parametrize("weights,reason", [
    ([(1, 1000), (2, 1000)], "FINALIZED_WEIGHTS_MISMATCH"),
    ([(1, 65535), (2, 65535), (3, 0)], "FINALIZED_WEIGHTS_MISMATCH"),
    ([(1, 65535), (2, 65535), (2, 65535)], "FINALIZED_WEIGHTS_MISMATCH"),
    ([(1, 65535), (2,)], "INVALID_FINALIZED_WEIGHTS"),
])
def test_observer_rejects_nonmatching_finalized_rows(weight_round, weights, reason):
    reader, actors, intent, report, seats = weight_round
    proposal = propose_weights(reader, actors.trust, intent, actors.sign(report, "validator"),
                               "validator-hotkey", seats, now=300, max_age=15)
    reader.advance()
    reader.set("Weights", weights, 0)
    reader.block_events = (RuntimeEvent("SubtensorModule", "WeightsSet", (1, 0), None),
                           RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (1, "validator-hotkey"), None))
    with pytest.raises(ProtocolError, match=reason):
        observe_weights(reader, proposal, now=313, max_age=15)


def test_observer_reconstructs_report_proposal_from_historical_state(weight_round):
    reader, actors, intent, report, seats = weight_round
    signed = actors.sign(report, "validator")
    proposal = propose_weights(reader, actors.trust, intent, signed, "validator-hotkey", seats, now=300, max_age=15)
    reader.advance(330_000)
    reader.set("Weights", [(2, 65535), (1, 65535)], 0)
    reader.set("WeightsVersionKey", 34)
    reader.block_events = (RuntimeEvent("SubtensorModule", "WeightsSet", (1, 0), None),
                           RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (1, "validator-hotkey"), None))
    application = reader.block
    reader.advance(342_000)

    def observe(prepared, envelope=signed):
        return observe_report_weights(reader, prepared, actors.trust, intent, envelope, "validator-hotkey", seats,
                                      now=344, max_age=15, block=application)

    assert observe(proposal).report_id == signed.id
    for alteration in (
        {"version_key": 34}, {"expires_at": 500}, {"commit_reveal": False},
        {"uids": (1,), "weights": (65535,), "hotkeys": ("witness-1",)},
    ):
        with pytest.raises(ProtocolError, match="FOREIGN_WEIGHT_PROPOSAL"):
            observe(replace(proposal, **alteration))
    with pytest.raises(ProtocolError, match="WEIGHT_PROPOSAL_BLOCK_MISMATCH"):
        observe(replace(proposal, observed_block=hashed("fork")))
    late = actors.sign(replace(report, evaluated_at=331), "validator")
    with pytest.raises(ProtocolError, match="REPORT_NOT_FRESH"):
        observe(replace(proposal, report_id=late.id), late)


def test_report_observer_rejects_application_that_predates_signed_report(weight_round):
    reader, actors, intent, report, seats = weight_round
    signed = actors.sign(replace(report, evaluated_at=310), "validator")
    proposal = propose_weights(reader, actors.trust, intent, signed, "validator-hotkey", seats, now=310, max_age=15)
    reader.advance(308_000)
    reader.set("Weights", [(1, 65535), (2, 65535)], 0)
    reader.block_events = (RuntimeEvent("SubtensorModule", "WeightsSet", (1, 0), None),
                           RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (1, "validator-hotkey"), None))
    with pytest.raises(ProtocolError, match="WEIGHTS_APPLIED_BEFORE_REPORT"):
        observe_report_weights(reader, proposal, actors.trust, intent, signed, "validator-hotkey", seats,
                               now=311, max_age=15)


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
