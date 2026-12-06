from dataclasses import dataclass, replace
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from mona_subnet.journal import RoundJournal
from mona_subnet.protocol import (
    BuildEvidence, CandidateOpening, ReferenceResult, ReleaseCore, ReleaseIntent, SubnetInstance, WheelTarget,
    WitnessCommit, WitnessReveal, WitnessSeat, candidate_commitment, witness_commitment,
)
from mona_subnet.trust import PinnedRoundTrust, Roster
from mona_subnet.wire import sign

ORIGINAL = "e45180eba182d4d80a4f0d8f409e0e8abdef0fdc120eb565f75429bc70ba960d"
ALTERNATE = "0648097325c3d5bfdc97f3984b8e6e24e17cd1d4462f365246bf9f0d94c61710"


def hashed(label):
    return hashlib.sha256(label.encode()).hexdigest()


@dataclass
class Clock:
    now: int = 100

    def __call__(self):
        return self.now


@dataclass
class Actors:
    clock: Clock
    trust: PinnedRoundTrust
    private: dict
    path: Path

    def sign(self, message, issuer):
        return sign(message, issuer, self.private[issuer].sign)

    def round(self, artifact=ORIGINAL):
        core = self.trust.core
        nonce = hashed("publisher nonce fixture")
        intent = self.sign(ReleaseIntent(core, candidate_commitment(core, artifact, nonce)), core.publisher)
        opening = self.sign(CandidateOpening(intent.id, artifact, nonce), core.publisher)
        journal = RoundJournal(self.path, intent, self.trust, self.clock)
        return intent, opening, journal

    def commit(self, intent, seat_id="alpha", artifact=ORIGINAL, nonce=None):
        seat = self.trust.roster.seat(seat_id)
        nonce = nonce or hashed(seat_id)
        message = WitnessCommit(intent.id, seat_id, witness_commitment(intent.id, seat, artifact, nonce))
        return self.sign(message, seat.participant)

    def build(self, intent, builder, workflow, artifact, **changes):
        core = self.trust.core
        message = BuildEvidence(intent.id, builder, core.source_bundle, core.recipe, core.build_inputs, core.toolchain,
                                core.target, artifact, 460)
        return self.sign(replace(message, **changes), workflow)

    def reveal(self, intent, seat_id="alpha", artifact=ORIGINAL, nonce=None, workflow=None, **evidence_changes):
        seat = self.trust.roster.seat(seat_id)
        evidence = self.build(intent, seat_id, workflow or seat.workflow, artifact, **evidence_changes)
        message = WitnessReveal(intent.id, seat_id, artifact, nonce or hashed(seat_id), evidence.id)
        return self.sign(message, seat.participant), evidence

    def reference(self, intent, artifact=ORIGINAL, expires_at=440, *, disputed=False):
        roster = self.trust.roster
        evidence = self.build(intent, roster.reference, roster.reference_workflow, artifact)
        return self.sign(ReferenceResult(intent.id, artifact, evidence.id, disputed, expires_at), roster.reference), evidence


@pytest.fixture
def actors(tmp_path):
    roster = Roster(1, (
        WitnessSeat("alpha", "group-a", "participant-a", "workflow-a"),
        WitnessSeat("alpha-clone", "group-a", "participant-clone", "workflow-clone"),
        WitnessSeat("bravo", "group-b", "participant-b", "workflow-b"),
        WitnessSeat("charlie", "group-c", "participant-c", "workflow-c"),
    ), "reference", "reference-workflow", "validator")
    core = ReleaseCore(
        "fixture-round", SubnetInstance(hashed("fixture-genesis"), 1, hashed("fixture-registration")),
        "publisher", 1, hashed("policy"), "fixture-source", hashed("bundle"), hashed("recipe"),
        hashed("inputs"), hashed("toolchain"),
        WheelTarget("mona-release-fixture", "0.1.0", "mona_release_fixture-0.1.0-py3-none-any.whl", "linux-x86_64"),
        roster.id, 100, 200, 300, 500,
    )
    private = {key: Ed25519PrivateKey.generate() for key in roster.keys | {core.publisher}}
    trust = PinnedRoundTrust(core, roster, {key: pair.public_key() for key, pair in private.items()}, True)
    return Actors(Clock(), trust, private, tmp_path / "round.sqlite")
