from dataclasses import replace

import pytest

from conftest import ORIGINAL, hashed
from mona_subnet.chain import propose_weights
from mona_subnet.incentives import ArchivedRound, historical_points, incentive_points
from mona_subnet.journal import Channel, RoundJournal
from mona_subnet.protocol import CandidateOpening, IncentiveIntent, candidate_commitment
from mona_subnet.scoring import GroupScore, IncentiveReport, QuorumReport, score, verify_report
from mona_subnet.wire import ProtocolError
from test_subnet_integration import Reader, instance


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


def test_signed_speed_history_and_exact_nonuniform_chain_weights(actors):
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


def test_incentive_intent_rejects_legacy_report_and_slot_substitution(actors):
    intent, report = scored(actors, 2, [("alpha", 100), ("bravo", 110)])
    assert isinstance(report, IncentiveReport)
    common = {field: getattr(report, field) for field in QuorumReport.__slots__}
    with pytest.raises(ProtocolError, match="WRONG_MESSAGE_TYPE_OR_VERSION"):
        verify_report(actors.trust, intent, actors.sign(QuorumReport(**common), "validator"))
    with pytest.raises(ProtocolError, match="REPORT_SLOT_MISMATCH"):
        verify_report(actors.trust, intent, actors.sign(replace(report, slot=3), "validator"))
