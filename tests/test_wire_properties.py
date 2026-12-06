from dataclasses import replace
from random import Random

import pytest

from mona_subnet.journal import Channel
from mona_subnet.round_runtime import RoundVerifier
from mona_subnet.wire import Envelope, ProtocolError, canonical

from conftest import ALTERNATE


def test_signed_envelope_fails_closed_on_every_truncation_and_seeded_mutations(actors):
    intent, _, _ = actors.round()
    raw = intent.to_bytes()
    assert actors.trust.intent(Envelope.from_bytes(raw)) == actors.trust.intent(intent)
    for length in range(len(raw)):
        with pytest.raises(ProtocolError):
            Envelope.from_bytes(raw[:length])
    random = Random(677)
    for _iteration in range(256):
        index = random.randrange(len(raw))
        flipped = raw[:index] + bytes([raw[index] ^ (1 << random.randrange(8))]) + raw[index + 1:]
        with pytest.raises(ProtocolError):
            actors.trust.intent(Envelope.from_bytes(flipped))


def test_valid_signature_does_not_allow_replay_or_duplicate_json(actors, tmp_path):
    previous, _, _ = actors.round()
    replay = actors.commit(previous)
    current_actor = replace(actors, path=tmp_path / "next.sqlite3")
    current, _, journal = current_actor.round(ALTERNATE)
    verifier = RoundVerifier(current_actor.trust, current, journal, current_actor.clock)
    with pytest.raises(ProtocolError, match="FOREIGN_INTENT"):
        verifier.receive(Channel.COMMIT, replay)
    with pytest.raises(ProtocolError, match="DUPLICATE_FIELD"):
        Envelope.from_bytes(b'{"issuer":"validator",' + current.to_bytes()[1:])
    with pytest.raises(ProtocolError, match="NONCANONICAL_JSON"):
        Envelope.from_bytes(canonical({"issuer": current.issuer, "payload": current.payload,
                                       "signature": current.signature}) + b"\n")
