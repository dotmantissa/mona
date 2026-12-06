from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from conftest import ALTERNATE, ORIGINAL, hashed
from mona_subnet.chain import propose_weights
from mona_subnet.incentives import ArchivedRound, historical_points, incentive_points
from mona_subnet.journal import Channel, RoundJournal
from mona_subnet.protocol import CandidateOpening, IncentiveIntent, ReferenceChallenge, ReferenceResult, candidate_commitment
from mona_subnet.scoring import GroupScore, IncentiveReport, QuorumReport, score, verify_report
from mona_subnet.simulation import Conditions, Scenario, clipped_ranks, simulate
from mona_subnet.trust import AdjudicatedRoster, PinnedRoundTrust
from mona_subnet.verdict import Outcome, decide
from mona_subnet.wire import ProtocolError
from test_scoring import policy_context
from test_subnet_integration import Reader, instance


@pytest.fixture
def judged(actors):
    original = actors.trust.roster
    roster = AdjudicatedRoster(original.version + 1, original.seats, original.reference, original.reference_workflow,
                              original.validator, "arbiter", "arbiter-workflow")
    for role in (roster.arbiter, roster.arbiter_workflow):
        actors.private[role] = Ed25519PrivateKey.generate()
    actors.trust = PinnedRoundTrust(replace(actors.trust.core, roster_id=roster.id), roster,
                                    {role: private.public_key() for role, private in actors.private.items()}, True)
    return actors


def scored(actors, slot, commits):
    core = actors.trust.core
    nonce = hashed(f"publisher nonce {slot}")
    intent = actors.sign(IncentiveIntent(core, candidate_commitment(core, ORIGINAL, nonce), slot), core.publisher)
    journal = RoundJournal(actors.path.with_name(f"round-{slot}.sqlite"), intent, actors.trust, actors.clock)
    for seat, received in commits:
        actors.clock.now = received
        journal.submit(Channel.COMMIT, actors.commit(intent, seat))
    actors.clock.now = core.commit_close
    journal.freeze_commits()
    journal.submit(Channel.CANDIDATE, actors.sign(CandidateOpening(intent.id, ORIGINAL, nonce), core.publisher))
    journal.submit(Channel.REFERENCE, *actors.reference(intent))
    for seat, _ in commits:
        journal.submit(Channel.REVEAL, *actors.reveal(intent, seat))
    actors.clock.now = core.reveal_close
    return intent, score(actors.trust, intent, journal.snapshot())


def test_signed_speed_history_and_exact_nonuniform_chain_weights(judged):
    actors = judged
    reader = Reader()
    core = replace(actors.trust.core, subnet=instance(reader, actors.trust.core.subnet))
    actors.trust = replace(actors.trust, core=replace(core, frozen_at=50, commit_close=65, reveal_close=80, expires_at=99))
    actors.clock.now = 50
    previous, report = scored(actors, 2, [("alpha", 50)])
    archived = ArchivedRound(previous, actors.sign(report, "validator"))
    actors.trust = replace(actors.trust, core=core)
    actors.clock.now = 100
    intent, report = scored(actors, 4, [("alpha", 150), ("bravo", 190)])
    assert report.samples == (GroupScore("group-a", 1100), GroupScore("group-b", 1020))
    assert incentive_points(actors.trust, actors.trust.intent(intent), report, (archived,)) == {"group-a": 1132, "group-b": 1020}
    signed = actors.sign(report, "validator")
    assert verify_report(actors.trust, intent, signed) == report
    proposal = propose_weights(reader, actors.trust, intent, signed, "validator-hotkey",
                               {"alpha": "witness-1", "bravo": "witness-2"}, now=300, max_age=100, history=(archived,))
    assert proposal.uids == (1, 2)
    assert proposal.weights == (65535, 59051)
    assert historical_points({1: 1200}) > historical_points({2: 1200}) > historical_points({3: 1200})
    assert historical_points({}) == 0
    with pytest.raises(ProtocolError, match="CONFLICTING_HISTORY_ROUNDS"):
        incentive_points(actors.trust, actors.trust.intent(intent), report, (archived, archived))
    forged = replace(archived, report=replace(archived.report, signature="00" * 64))
    with pytest.raises(ProtocolError, match="BAD_SIGNATURE"):
        incentive_points(actors.trust, actors.trust.intent(intent), report, (forged,))


def test_incentive_intent_rejects_legacy_report_and_slot_substitution(judged):
    actors = judged
    intent, report = scored(actors, 2, [("alpha", 100), ("bravo", 110)])
    assert isinstance(report, IncentiveReport)
    common = {field: getattr(report, field) for field in QuorumReport.__slots__}
    with pytest.raises(ProtocolError, match="WRONG_MESSAGE_TYPE_OR_VERSION"):
        verify_report(actors.trust, intent, actors.sign(QuorumReport(**common), "validator"))
    with pytest.raises(ProtocolError, match="REPORT_SLOT_MISMATCH"):
        verify_report(actors.trust, intent, actors.sign(replace(report, slot=3), "validator"))


@pytest.mark.parametrize(("provisional", "witness", "ruling", "expected", "quorum", "sample"), [
    (ALTERNATE, ORIGINAL, ORIGINAL, Outcome.ALLOW, 2, 1300),
    (ALTERNATE, ORIGINAL, None, Outcome.UNKNOWN, 0, None),
    (ORIGINAL, ALTERNATE, ORIGINAL, Outcome.UNKNOWN, 1, None),
    (ORIGINAL, ORIGINAL, None, Outcome.UNKNOWN, 1, None),
    (ALTERNATE, ORIGINAL, hashed("third digest"), Outcome.UNKNOWN, 0, None),
])
def test_signed_reference_challenge_is_bound_and_fail_closed(judged, provisional, witness, ruling, expected, quorum, sample):
    actors = judged
    roster, core = actors.trust.roster, actors.trust.core
    nonce = hashed("challenged publisher nonce")
    intent = actors.sign(IncentiveIntent(core, candidate_commitment(core, ORIGINAL, nonce), 1), core.publisher)
    journal = RoundJournal(actors.path, intent, actors.trust, actors.clock)
    for seat, artifact in (("alpha", witness), ("bravo", ORIGINAL)):
        journal.submit(Channel.COMMIT, actors.commit(intent, seat, artifact))
    actors.clock.now = core.commit_close
    journal.freeze_commits()
    journal.submit(Channel.CANDIDATE, actors.sign(CandidateOpening(intent.id, ORIGINAL, nonce), core.publisher))
    reference, evidence = actors.reference(intent, provisional)
    journal.submit(Channel.REFERENCE, reference, evidence)
    reveal, proof = actors.reveal(intent, "alpha", witness)
    journal.submit(Channel.REVEAL, reveal, proof)
    journal.submit(Channel.REVEAL, *actors.reveal(intent, "bravo"))
    challenge = ReferenceChallenge(intent.id, "alpha", reference.id, reveal.id)
    journal.submit(Channel.CHALLENGE, actors.sign(challenge, "participant-a"))
    journal.submit(Channel.CHALLENGE, actors.sign(replace(challenge, reveal_id=hashed("unseen")), "participant-a"))
    if ruling:
        proof = actors.build(intent, roster.arbiter, roster.arbiter_workflow, ruling)
        journal.submit(Channel.ARBITRATION, actors.sign(ReferenceResult(intent.id, ruling, proof.id, False, 450), roster.arbiter), proof)
    actors.clock.now = core.reveal_close
    report = score(actors.trust, intent, journal.snapshot())
    decision = decide(*policy_context(actors, intent), actors.trust, intent, actors.sign(report, roster.validator),
                      now=actors.clock())
    assert decision.outcome == expected
    assert report.quorum_count == quorum
    assert next((entry.points for entry in report.samples if entry.group == "group-a"), None) == sample
    assert "UNSUPPORTED_CHALLENGE" in {rejection.reason for rejection in report.rejected}
    if not sample and quorum:
        assert "FRIVOLOUS_CHALLENGE" in {rejection.reason for rejection in report.rejected}


@pytest.mark.parametrize(("strategy", "rejection"), [
    ("lazy-echo", "BAD_WITNESS_OPENING"),
    ("peer-copy", "BAD_WITNESS_OPENING"),
    ("same-group-sybil", "GROUP_COMMIT_CONFLICT"),
    ("two-group-collusion", "FRIVOLOUS_CHALLENGE"),
    ("frivolous-challenger", "FRIVOLOUS_CHALLENGE"),
    ("late-spam", "COMMIT_CLOSED"),
    ("wrong-toolchain", "WRONG_BUILD_INPUTS"),
])
def test_each_simulated_attack_runs_through_actual_scoring(strategy, rejection):
    report, outcome = Scenario(677).play(2, strategy, Conditions(False, True, False, (10, 20, 30)))
    credited = {sample.group for sample in report.samples}
    assert {entry.reason for entry in report.rejected} >= {rejection}
    assert "alpha" not in credited
    assert outcome == (Outcome.UNKNOWN if strategy == "two-group-collusion" else Outcome.ALLOW)


def test_two_colluders_and_corrupt_reference_are_a_known_limit():
    model = Scenario(677)
    exposed, outcome = model.play(1, "two-group-collusion", Conditions(True, True, True, (10, 20, 100)))
    assert exposed.quorum_count == 2 and outcome == Outcome.ALLOW
    disputed, outcome = model.play(2, "two-group-collusion", Conditions(True, False, True, (10, 20, 30)))
    assert disputed.reason == "REFERENCE_DISPUTED" and outcome == Outcome.UNKNOWN
    corrected, outcome = model.play(3, "two-group-collusion", Conditions(True, True, True, (10, 20, 30)))
    assert corrected.quorum_count == 1 and outcome == Outcome.UNKNOWN


def test_validator_deviation_and_seed_reproducibility():
    rows = ((6000, 4000, 0), (6000, 4000, 0), (0, 0, 10000))
    assert clipped_ranks(rows, (3000, 3000, 4000)) == (3600, 2400, 0)
    assert clipped_ranks(rows, (2000, 2000, 6000)) == (0, 0, 6000)
    first = simulate(677, 10, 10_000)
    assert first == simulate(677, 10, 10_000)
    assert first["honest_best_unilateral_response"] is True
    assert first["validator_deviation"]["minority_40_percent"]["deviating_payoff"] == 0
    assert first["validator_deviation"]["majority_60_percent"]["deviating_payoff"] == 11_000
