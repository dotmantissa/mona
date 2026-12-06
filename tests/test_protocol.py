from dataclasses import replace
import json

import pytest

from mona_subnet.journal import Channel, RoundJournal
from mona_subnet.protocol import CandidateOpening, ReleaseIntent, WheelTarget, WitnessCommit, candidate_commitment
from mona_subnet.wire import Envelope, ProtocolError, _signature_input, canonical

from conftest import ORIGINAL, hashed


def test_intent_binds_policy_source_and_subnet(actors):
    signed, _, _ = actors.round()
    assert Envelope.from_bytes(signed.to_bytes()) == signed
    intent = actors.trust.intent(signed)
    for field in ("source_bundle", "policy_digest", "toolchain", "roster_id"):
        changed = replace(intent.core, **{field: hashed("different value")})
        assert changed.id != intent.core.id
        assert candidate_commitment(changed, ORIGINAL, hashed("nonce")) != candidate_commitment(
            intent.core, ORIGINAL, hashed("nonce"))
        with pytest.raises(ProtocolError, match="UNAPPROVED_INTENT"):
            actors.trust.intent(actors.sign(replace(intent, core=changed), intent.core.publisher))
    changed = replace(intent.core, subnet=replace(intent.core.subnet, registration=hashed("new registration")))
    assert changed.id != intent.core.id


@pytest.mark.parametrize("mutation,reason", [
    (lambda raw: raw + b"\n", "NONCANONICAL_JSON"),
    (lambda raw: b'{"issuer":"duplicate",' + raw[1:], "DUPLICATE_FIELD"),
    (lambda raw: canonical({**json.loads(raw), "version": True}), "WRONG_MESSAGE_TYPE_OR_VERSION"),
    (lambda raw: canonical({**json.loads(raw), "unknown": 1}), "BAD_FIELDS"),
    (lambda raw: canonical({**json.loads(raw), "issuer": "misbound"}), "WRONG_ISSUER"),
    (lambda raw: canonical({**json.loads(raw), "body": {"unknown": 1}}), "BAD_FIELDS"),
])
def test_signed_but_ambiguous_payload_is_not_accepted(actors, mutation, reason):
    signed, _, _ = actors.round()
    raw = mutation(signed.payload.encode("ascii"))
    signature = actors.private[signed.issuer].sign(_signature_input(raw)).hex()
    with pytest.raises(ProtocolError, match=reason):
        actors.trust.intent(Envelope(signed.issuer, raw.decode("ascii"), signature))


def test_signature_and_role_are_checked(actors):
    signed, _, _ = actors.round()
    with pytest.raises(ProtocolError, match="BAD_SIGNATURE"):
        actors.trust.intent(replace(signed, signature="00" * 64))
    with pytest.raises(ProtocolError, match="UNAUTHORIZED_ISSUER"):
        actors.trust.intent(actors.sign(actors.trust.intent(signed), "reference"))
    with pytest.raises(ProtocolError, match="WRONG_MESSAGE_TYPE_OR_VERSION"):
        actors.trust.verify(signed, WitnessCommit)


def test_wheel_target_requires_normalized_package_and_pure_python():
    with pytest.raises(ProtocolError, match="WRONG_WHEEL_TARGET"):
        WheelTarget("Mona", "1", "mona-1-py3-none-any.whl", "linux-x86_64")
    with pytest.raises(ProtocolError, match="UNSUPPORTED_WHEEL"):
        WheelTarget("mona", "1", "mona-1-cp312-cp312-linux_x86_64.whl", "linux-x86_64")


def test_deadline_boundaries_and_frozen_state_survive_restart(actors):
    intent, opening, journal = actors.round()
    commit = actors.commit(intent)
    assert ORIGINAL not in commit.payload
    assert hashed("alpha") not in commit.payload
    assert journal.submit(Channel.COMMIT, commit).received_at == 100
    actors.clock.now = 199
    assert journal.submit(Channel.COMMIT, commit).received_at == 100
    with pytest.raises(ProtocolError, match="OUTSIDE_REVEAL_WINDOW"):
        journal.submit(Channel.CANDIDATE, opening)
    with pytest.raises(ProtocolError, match="OUTSIDE_FREEZE_WINDOW"):
        journal.freeze_commits()
    actors.clock.now = 200
    with pytest.raises(ProtocolError, match="COMMIT_CLOSED"):
        journal.submit(Channel.COMMIT, actors.commit(intent, "bravo"))
    with pytest.raises(ProtocolError, match="COMMITS_NOT_FROZEN"):
        journal.submit(Channel.CANDIDATE, opening)
    assert journal.freeze_commits() == 200
    journal = RoundJournal(actors.path, intent, actors.trust, actors.clock)
    assert journal.submit(Channel.CANDIDATE, opening).received_at == 200
    actors.clock.now = 299
    with pytest.raises(ProtocolError, match="REVEALS_NOT_CLOSED"):
        journal.snapshot()
    actors.clock.now = 300
    different = replace(actors.trust.verify(opening, CandidateOpening), nonce=hashed("wrong nonce"))
    with pytest.raises(ProtocolError, match="OUTSIDE_REVEAL_WINDOW"):
        journal.submit(Channel.CANDIDATE, actors.sign(different, "publisher"))
    assert journal.snapshot().frozen_at == 200
    assert len(journal.snapshot().receipts) == 2


def test_rejected_late_receipt_cannot_be_backdated(actors):
    intent, _, journal = actors.round()
    actors.clock.now = 200
    commit = actors.commit(intent)
    with pytest.raises(ProtocolError, match="COMMIT_CLOSED"):
        journal.submit(Channel.COMMIT, commit)
    journal = RoundJournal(actors.path, intent, actors.trust, actors.clock)
    actors.clock.now = 199
    with pytest.raises(ProtocolError, match="CLOCK_REGRESSION"):
        journal.submit(Channel.COMMIT, commit)


def test_journal_refuses_a_different_signed_intent(actors):
    signed, _, _ = actors.round()
    changed = replace(actors.trust.verify(signed, ReleaseIntent), candidate_commitment=hashed("different seal"))
    with pytest.raises(ProtocolError, match="WRONG_JOURNAL_INTENT"):
        RoundJournal(actors.path, actors.sign(changed, "publisher"), actors.trust, actors.clock)
