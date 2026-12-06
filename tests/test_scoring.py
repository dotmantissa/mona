from dataclasses import replace

import pytest

from mona_subnet.journal import Channel
from mona_subnet.protocol import CandidateOpening, WitnessCommit
from mona_subnet.scoring import score
from mona_subnet.verdict import Outcome, PlanBinding, PolicyAssessment, RevocationView, decide
from mona_subnet.wire import ProtocolError

from conftest import ALTERNATE, ORIGINAL, hashed


def freeze(actors, journal):
    actors.clock.now = actors.trust.core.commit_close
    journal.freeze_commits()


def close(actors, journal):
    actors.clock.now = actors.trust.core.reveal_close
    return journal.snapshot()


def complete(actors, artifact=ORIGINAL, seats=("alpha", "bravo"), *, reference=True):
    intent, opening, journal = actors.round(artifact)
    for seat in seats:
        journal.submit(Channel.COMMIT, actors.commit(intent, seat))
    freeze(actors, journal)
    journal.submit(Channel.CANDIDATE, opening)
    for seat in seats:
        journal.submit(Channel.REVEAL, *actors.reveal(intent, seat))
    if reference:
        journal.submit(Channel.REFERENCE, *actors.reference(intent))
    return intent, journal


def policy_context(actors, intent, artifact=ORIGINAL):
    core = actors.trust.core
    plan = PlanBinding(hashed("complete install plan"), intent.id, core.target, artifact)
    return plan, PolicyAssessment(plan, core.policy_digest, 420, Outcome.ALLOW), RevocationView(1, 430, frozenset())


@pytest.mark.parametrize("artifact,outcome,reason", [
    (ORIGINAL, Outcome.ALLOW, "EXACT_REBUILD_QUORUM"),
    (ALTERNATE, Outcome.HOLD, "REFERENCE_DIGEST_MISMATCH"),
])
def test_signed_candidates_have_same_scores_but_different_decisions(actors, artifact, outcome, reason):
    intent, journal = complete(actors, artifact)
    snapshot = close(actors, journal)
    report = score(actors.trust, intent, snapshot)
    assert report.candidate_digest == artifact
    assert report.reference_digest == ORIGINAL
    assert report.quorum_count == 2
    assert [(credit.group, credit.seat_id) for credit in report.credits] == [("group-a", "alpha"), ("group-b", "bravo")]
    assert score(actors.trust, intent, replace(snapshot, receipts=tuple(reversed(snapshot.receipts)))) == report
    signed = actors.sign(report, "validator")
    assert signed == actors.sign(score(actors.trust, intent, snapshot), "validator")
    plan, policy, revocations = policy_context(actors, intent, artifact)
    decision = decide(plan, policy, revocations, actors.trust, intent, signed, now=300)
    assert (decision.outcome, decision.reason) == (outcome, reason)
    assert decision.plan_digest == plan.plan_digest
    assert decision.report_id == signed.id
    assert decision.expires_at == (420 if outcome is Outcome.ALLOW else None)


@pytest.mark.parametrize("seats,groups,reason", [
    (("alpha",), ("group-a",), "QUORUM_MISSING"),
    (("alpha", "alpha"), ("group-a",), "QUORUM_MISSING"),
    (("alpha", "alpha-clone", "bravo"), ("group-b",), "QUORUM_MISSING"),
])
def test_duplicate_groups_do_not_complete_quorum(actors, seats, groups, reason):
    intent, journal = complete(actors, seats=seats)
    report = score(actors.trust, intent, close(actors, journal))
    assert tuple(credit.group for credit in report.credits) == groups
    assert report.reason == reason
    plan, policy, revocations = policy_context(actors, intent)
    assert decide(plan, policy, revocations, actors.trust, intent, actors.sign(report, "validator"),
                  now=300).outcome is Outcome.UNKNOWN
    if "alpha-clone" in seats:
        assert sum(entry.reason == "GROUP_COMMIT_CONFLICT" for entry in report.rejected) == 2


@pytest.mark.parametrize("reference_kind,expected", [("missing", "REFERENCE_MISSING"), ("conflict", "REFERENCE_DISPUTED"),
                                                    ("dispute", "REFERENCE_DISPUTED"), ("stale", "REFERENCE_MISSING")])
def test_reference_is_mandatory_and_disagreement_cannot_expire_away(actors, reference_kind, expected):
    intent, journal = complete(actors, reference=False)
    if reference_kind == "conflict":
        journal.submit(Channel.REFERENCE, *actors.reference(intent))
        journal.submit(Channel.REFERENCE, *actors.reference(intent, ALTERNATE, expires_at=260))
    elif reference_kind == "dispute":
        journal.submit(Channel.REFERENCE, *actors.reference(intent, disputed=True))
    elif reference_kind == "stale":
        journal.submit(Channel.REFERENCE, *actors.reference(intent, expires_at=260))
    report = score(actors.trust, intent, close(actors, journal))
    assert (report.reason, report.quorum_count) == (expected, 0)
    plan, policy, revocations = policy_context(actors, intent)
    assert decide(plan, policy, revocations, actors.trust, intent, actors.sign(report, "validator"),
                  now=300).outcome is Outcome.UNKNOWN


def test_conflicting_reveals_disqualify_group_even_after_evidence_expiry(actors):
    intent, journal = complete(actors)
    journal.submit(Channel.REVEAL, *actors.reveal(intent, expires_at=250))
    report = score(actors.trust, intent, close(actors, journal))
    assert [credit.group for credit in report.credits] == ["group-b"]
    assert sum(entry.reason == "GROUP_REVEAL_CONFLICT" for entry in report.rejected) == 2


def test_reveal_boundary_uses_local_receipt_for_witness_evidence(actors):
    intent, _, journal = actors.round()
    journal.submit(Channel.COMMIT, actors.commit(intent))
    reveal = actors.reveal(intent)
    actors.clock.now = 199
    with pytest.raises(ProtocolError, match="OUTSIDE_REVEAL_WINDOW"):
        journal.submit(Channel.REVEAL, *reveal)
    actors.clock.now = 200
    with pytest.raises(ProtocolError, match="COMMITS_NOT_FROZEN"):
        journal.submit(Channel.REVEAL, *reveal)
    journal.freeze_commits()
    assert journal.submit(Channel.REVEAL, *reveal).received_at == 200
    actors.clock.now = 300
    with pytest.raises(ProtocolError, match="OUTSIDE_REVEAL_WINDOW"):
        journal.submit(Channel.REVEAL, *actors.reveal(intent, "bravo"))


def test_foreign_unknown_and_forged_commits_do_not_count(actors):
    intent, _, journal = actors.round()
    model = actors.trust.intent(intent)
    other = actors.sign(replace(model, core=replace(model.core, round_id="other-round")), "publisher")
    foreign = actors.commit(other)
    journal.submit(Channel.COMMIT, foreign)
    unknown = actors.sign(WitnessCommit(intent.id, "unassigned", hashed("seal")), "participant-a")
    journal.submit(Channel.COMMIT, unknown)
    bad_signature = replace(actors.commit(intent), signature="00" * 64)
    journal.submit(Channel.COMMIT, bad_signature)
    stolen_seat = actors.sign(actors.trust.verify(actors.commit(intent), WitnessCommit), "participant-b")
    journal.submit(Channel.COMMIT, stolen_seat)
    freeze(actors, journal)
    journal.submit(Channel.REVEAL, *actors.reveal(intent))
    journal.submit(Channel.REVEAL, *actors.reveal(other))
    report = score(actors.trust, intent, close(actors, journal))
    reasons = {entry.reason for entry in report.rejected}
    assert reasons == {"FOREIGN_INTENT", "UNKNOWN_SEAT", "BAD_SIGNATURE", "WRONG_PARTICIPANT", "NO_ELIGIBLE_COMMIT"}
    assert report.quorum_count == 0


@pytest.mark.parametrize("changes,reason", [
    ({"nonce": hashed("wrong nonce")}, "BAD_WITNESS_OPENING"),
    ({"source_bundle": hashed("foreign source")}, "WRONG_BUILD_INPUTS"),
    ({"recipe": hashed("foreign recipe")}, "WRONG_BUILD_INPUTS"),
    ({"toolchain": hashed("foreign toolchain")}, "WRONG_BUILD_INPUTS"),
    ({"workflow": "workflow-b"}, "UNAUTHORIZED_ISSUER"),
    ({"expires_at": 250}, "EXPIRED_BUILD_EVIDENCE"),
])
def test_invalid_witness_openings_and_build_evidence(actors, changes, reason):
    intent, opening, journal = actors.round()
    for seat in ("alpha", "bravo"):
        journal.submit(Channel.COMMIT, actors.commit(intent, seat))
    freeze(actors, journal)
    journal.submit(Channel.CANDIDATE, opening)
    journal.submit(Channel.REFERENCE, *actors.reference(intent))
    journal.submit(Channel.REVEAL, *actors.reveal(intent, "bravo"))
    reveal, evidence = actors.reveal(intent, **changes)
    journal.submit(Channel.REVEAL, reveal, evidence)
    report = score(actors.trust, intent, close(actors, journal))
    assert report.quorum_count == 1
    assert report.reason == "QUORUM_MISSING"
    assert any(entry.message_id == reveal.id and entry.reason == reason for entry in report.rejected)


def test_candidate_and_witnesses_matching_each_other_not_enough(actors):
    intent, opening, journal = actors.round(ALTERNATE)
    for seat in ("alpha", "bravo"):
        journal.submit(Channel.COMMIT, actors.commit(intent, seat, artifact=ALTERNATE))
    freeze(actors, journal)
    journal.submit(Channel.CANDIDATE, opening)
    journal.submit(Channel.REFERENCE, *actors.reference(intent))
    for seat in ("alpha", "bravo"):
        journal.submit(Channel.REVEAL, *actors.reveal(intent, seat, artifact=ALTERNATE))
    report = score(actors.trust, intent, close(actors, journal))
    assert report.quorum_count == 0
    assert {entry.reason for entry in report.rejected} == {"WITNESS_REFERENCE_MISMATCH"}
    assert report.reason == "QUORUM_MISSING"


def test_bad_publisher_opening_does_not_prevent_credit(actors):
    intent, opening, journal = actors.round()
    for seat in ("alpha", "bravo"):
        journal.submit(Channel.COMMIT, actors.commit(intent, seat))
    freeze(actors, journal)
    wrong = replace(actors.trust.verify(opening, CandidateOpening), artifact_digest=ALTERNATE)
    journal.submit(Channel.CANDIDATE, actors.sign(wrong, "publisher"))
    for seat in ("alpha", "bravo"):
        journal.submit(Channel.REVEAL, *actors.reveal(intent, seat))
    journal.submit(Channel.REFERENCE, *actors.reference(intent))
    report = score(actors.trust, intent, close(actors, journal))
    assert (report.reason, report.quorum_count) == ("BAD_CANDIDATE_OPENING", 2)
    assert {entry.reason for entry in report.rejected} == {"BAD_CANDIDATE_OPENING"}
    plan, policy, revocations = policy_context(actors, intent)
    assert decide(plan, policy, revocations, actors.trust, intent, actors.sign(report, "validator"),
                  now=300).outcome is Outcome.HOLD


def test_cached_valid_allow_cannot_override_a_newer_revocation(actors):
    intent, journal = complete(actors)
    signed = actors.sign(score(actors.trust, intent, close(actors, journal)), "validator")
    plan, policy, revocations = policy_context(actors, intent)
    cached = decide(plan, policy, revocations, actors.trust, intent, signed, now=300)
    assert cached.outcome is Outcome.ALLOW
    newer = RevocationView(2, 301, frozenset({ORIGINAL}))
    decision = decide(plan, policy, newer, actors.trust, intent, signed, now=302)
    assert cached.expires_at > decision.evaluated_at
    assert (decision.outcome, decision.reason, decision.revocation_version) == (Outcome.HOLD, "ACTIVE_REVOCATION", 2)


def test_report_must_be_fresh_signed_and_bound_to_exact_plan_and_intent(actors):
    intent, journal = complete(actors)
    report = score(actors.trust, intent, close(actors, journal))
    signed = actors.sign(report, "validator")
    plan, policy, revocations = policy_context(actors, intent)
    policy = replace(policy, expires_at=500)
    revocations = replace(revocations, expires_at=500)

    def reason(envelope=signed, *, current_plan=plan, current_policy=policy, now=300):
        return decide(current_plan, current_policy, revocations, actors.trust, intent, envelope, now=now).reason

    assert reason(now=report.expires_at) == "REPORT_NOT_FRESH"
    assert reason(now=299) == "REPORT_NOT_FRESH"
    assert reason(replace(signed, signature="00" * 64)) == "BAD_SIGNATURE"
    assert reason(actors.sign(report, "publisher")) == "UNAUTHORIZED_ISSUER"
    assert reason(actors.sign(replace(report, intent_id=hashed("another round")), "validator")) == "REPORT_INTENT_MISMATCH"
    assert reason(current_plan=replace(plan, plan_digest=hashed("changed entrypoint"))) == "POLICY_BINDING_MISMATCH"
    changed = replace(plan, artifact_digest=ALTERNATE)
    assert reason(current_plan=changed, current_policy=replace(policy, plan=changed)) == "CANDIDATE_PLAN_MISMATCH"
    changed = replace(plan, target=replace(plan.target, platform="other-platform"))
    assert reason(current_plan=changed, current_policy=replace(policy, plan=changed)) == "INTENT_PLAN_MISMATCH"


def test_no_embargo_confirmation_fails_closed(actors):
    intent, journal = complete(actors)
    snapshot = close(actors, journal)
    no_embargo = replace(actors.trust, candidate_embargoed=False)
    report = score(no_embargo, intent, snapshot)
    assert (report.reason, report.quorum_count) == ("EMBARGO_UNVERIFIED", 0)
    plan, policy, revocations = policy_context(actors, intent)
    signed = actors.sign(score(actors.trust, intent, snapshot), "validator")
    assert decide(plan, policy, revocations, no_embargo, intent, signed, now=300).outcome is Outcome.UNKNOWN
