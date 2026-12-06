from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import asdict, dataclass
from types import MappingProxyType

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .journal import Channel, RoundSnapshot
from .protocol import (BuildEvidence, CandidateOpening, ReleaseCore, ReleaseIntent, SubnetInstance, WitnessCommit,
                       WitnessReveal, WitnessSeat, candidate_commitment, witness_commitment)
from .wire import Envelope, Message, ProtocolError, digest, framed_hash, hex_bytes, identifier, require, sign, timestamp, verify


@dataclass(frozen=True, slots=True)
class SharedIntent(ReleaseIntent):
    wire_type = "mona/shared-release-intent"


@dataclass(frozen=True, slots=True)
class KeyPin:
    issuer: str
    public_key: str

    def __post_init__(self) -> None:
        identifier(self.issuer)
        hex_bytes(self.public_key, 32)


@dataclass(frozen=True, slots=True)
class SharedPolicy:
    subnet: SubnetInstance
    version: int
    publisher: str
    seats: tuple[WitnessSeat, ...]
    notaries: tuple[str, ...]
    keys: tuple[KeyPin, ...]
    max_age: int

    def __post_init__(self) -> None:
        timestamp(self.version)
        timestamp(self.max_age)
        require(self.version > 0 and 0 < self.max_age <= 604_800, "BAD_SHARED_POLICY")
        identifier(self.publisher)
        seat_ids = tuple(seat.seat_id for seat in self.seats)
        require(seat_ids == tuple(sorted(set(seat_ids))) and len(seat_ids) == 5
                and len({seat.group for seat in self.seats}) == 5, "EXPECTED_FIVE_DISTINCT_GROUPS")
        for notary in self.notaries:
            identifier(notary)
        require(len(self.notaries) == 4 and self.notaries == tuple(sorted(set(self.notaries))),
                "EXPECTED_FOUR_NOTARIES")
        roles = (self.publisher, *self.notaries, *(seat.participant for seat in self.seats),
                 *(seat.workflow for seat in self.seats))
        require(len(set(roles)) == len(roles), "SHARED_ROLE_KEY")
        require(tuple(pin.issuer for pin in self.keys) == tuple(sorted(roles)), "WRONG_TRUST_KEYS")
        require(len({pin.public_key for pin in self.keys}) == len(roles), "SHARED_ROLE_KEY")

    @property
    def id(self) -> str:
        return framed_hash("shared-policy", asdict(self))

    @property
    def roster_id(self) -> str:
        return framed_hash("shared-roster", tuple(asdict(seat) for seat in self.seats))

    def pin(self, issuer: str) -> str:
        for pin in self.keys:
            if pin.issuer == issuer:
                return pin.public_key
        raise ProtocolError("UNAUTHORIZED_ISSUER")

    def seat(self, seat_id: str) -> WitnessSeat:
        for seat in self.seats:
            if seat.seat_id == seat_id:
                return seat
        raise ProtocolError("UNKNOWN_SEAT")

    def verify[Record: Message](self, envelope: Envelope, schema: type[Record], issuer: str | None = None) -> Record:
        require(issuer is None or envelope.issuer == issuer, "UNAUTHORIZED_ISSUER")
        return verify(envelope, schema, Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.pin(envelope.issuer))))

    def intent(self, envelope: Envelope) -> SharedIntent:
        intent = self.verify(envelope, SharedIntent, self.publisher)
        core = intent.core
        require((core.subnet, core.publisher, core.roster_id, core.policy_version, core.policy_digest)
                == (self.subnet, self.publisher, self.roster_id, self.version, self.id), "UNAPPROVED_SHARED_INTENT")
        return intent


@dataclass(frozen=True, slots=True)
class SharedRoundTrust:
    core: ReleaseCore
    roster: SharedPolicy
    candidate_embargoed: bool = True

    @property
    def keys(self):
        return MappingProxyType({pin.issuer: Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin.public_key))
                                 for pin in self.roster.keys})

    def intent(self, envelope: Envelope) -> SharedIntent:
        intent = self.roster.intent(envelope)
        require(intent.core == self.core, "UNAPPROVED_INTENT")
        return intent

    def verify[Record: Message](self, envelope: Envelope, schema: type[Record], *, issuer: str | None = None) -> Record:
        return self.roster.verify(envelope, schema, issuer)


def build_key(policy: SharedPolicy, intent: SharedIntent) -> str:
    core = intent.core
    return framed_hash("shared-build", {"publisher_key": policy.pin(policy.publisher),
                       "source_bundle": core.source_bundle, "recipe": core.recipe, "build_inputs": core.build_inputs,
                       "toolchain": core.toolchain, "target": asdict(core.target)})


@dataclass(frozen=True, slots=True)
class TranscriptEntry:
    channel: str
    received_at: int
    message: Envelope
    evidence: tuple[Envelope, ...]

    def __post_init__(self) -> None:
        timestamp(self.received_at)
        require(self.channel in (Channel.COMMIT, Channel.CANDIDATE, Channel.REVEAL), "UNSUPPORTED_SHARED_CHANNEL")
        require(len(self.evidence) == int(self.channel == Channel.REVEAL), "WRONG_EVIDENCE_SHAPE")

    @property
    def identity(self) -> tuple[str, str, str]:
        return self.channel, self.message.id, self.evidence[0].id if self.evidence else ""


@dataclass(frozen=True, slots=True)
class SharedTranscript:
    intent: Envelope
    frozen_at: int
    evaluated_at: int
    entries: tuple[TranscriptEntry, ...]

    def __post_init__(self) -> None:
        timestamp(self.frozen_at)
        timestamp(self.evaluated_at)
        require(len(self.entries) <= 64, "SHARED_TRANSCRIPT_TOO_LARGE")
        entries = tuple(entry.identity for entry in self.entries)
        require(entries == tuple(sorted(set(entries))), "UNSORTED_OR_DUPLICATE_RECEIPTS")

    @property
    def id(self) -> str:
        return framed_hash("shared-transcript", asdict(self))

    @classmethod
    def from_snapshot(cls, intent: Envelope, snapshot: RoundSnapshot) -> SharedTranscript:
        require(intent.id == snapshot.intent_id, "WRONG_JOURNAL_INTENT")
        entries = (TranscriptEntry(receipt.channel.value, receipt.received_at, receipt.message,
                                   (receipt.evidence,) if receipt.evidence else ()) for receipt in snapshot.receipts)
        return cls(intent, snapshot.frozen_at, snapshot.evaluated_at, tuple(sorted(entries, key=lambda entry: entry.identity)))


@dataclass(frozen=True, slots=True)
class TranscriptAttestation(Message):
    wire_type = "mona/shared-transcript-attestation"
    transcript_id: str

    def __post_init__(self) -> None:
        digest(self.transcript_id)


@dataclass(frozen=True, slots=True)
class SharedReceipt:
    transcript: SharedTranscript
    attestations: tuple[Envelope, ...]

    def __post_init__(self) -> None:
        issuers = tuple(attestation.issuer for attestation in self.attestations)
        require(3 <= len(issuers) <= 4 and issuers == tuple(sorted(set(issuers))), "NOTARY_QUORUM_REQUIRED")


@dataclass(frozen=True, slots=True)
class SharedResult:
    status: str
    reason: str
    build_key: str
    transcript_id: str
    filename: str
    candidate_digest: str
    supporting_groups: tuple[str, ...]
    expires_at: int = 0
    verified_digest: str = ""


def canonical_transcript(policy: SharedPolicy, envelope: Envelope, snapshot: RoundSnapshot) -> SharedTranscript:
    core = policy.intent(envelope).core
    observed = SharedTranscript.from_snapshot(envelope, snapshot)
    require(core.commit_close <= observed.frozen_at < core.reveal_close <= observed.evaluated_at,
            "BAD_SHARED_TRANSCRIPT_WINDOW")
    entries = []
    for entry in observed.entries:
        if entry.channel == Channel.COMMIT:
            require(core.frozen_at <= entry.received_at < core.commit_close, "OUTSIDE_COMMIT_WINDOW")
            received_at = core.frozen_at
        else:
            require(observed.frozen_at <= entry.received_at < core.reveal_close, "OUTSIDE_REVEAL_WINDOW")
            received_at = core.commit_close
        entries.append(TranscriptEntry(entry.channel, received_at, entry.message, entry.evidence))
    return SharedTranscript(envelope, core.commit_close, core.reveal_close, tuple(entries))


def _replay(policy: SharedPolicy, transcript: SharedTranscript, now: int) -> SharedResult:
    timestamp(now)
    intent = policy.intent(transcript.intent)
    intent_id, core = transcript.intent.id, intent.core
    require(core.commit_close <= transcript.frozen_at < core.reveal_close <= transcript.evaluated_at
            <= now, "BAD_SHARED_TRANSCRIPT_WINDOW")
    require(now < min(core.expires_at, transcript.evaluated_at + policy.max_age), "SHARED_RECEIPT_EXPIRED")
    key = build_key(policy, intent)
    transcript_id = transcript.id
    seats = {seat.seat_id: seat for seat in policy.seats}
    commits: dict[str, set[str]] = defaultdict(set)
    openings: set[str] = set()
    incorrect_opening = False
    for entry in transcript.entries:
        try:
            if entry.channel == Channel.COMMIT:
                require(core.frozen_at <= entry.received_at < core.commit_close, "OUTSIDE_COMMIT_WINDOW")
                commit = policy.verify(entry.message, WitnessCommit, entry.message.issuer)
                seat = seats.get(commit.seat_id)
                if seat is None or entry.message.issuer != seat.participant or commit.intent_id != intent_id:
                    raise ProtocolError("WRONG_COMMIT_SCOPE")
                commits[seat.seat_id].add(commit.commitment)
            elif entry.channel == Channel.CANDIDATE:
                require(transcript.frozen_at <= entry.received_at < core.reveal_close, "OUTSIDE_REVEAL_WINDOW")
                opening = policy.verify(entry.message, CandidateOpening, policy.publisher)
                require(opening.intent_id == intent_id, "FOREIGN_INTENT")
                if candidate_commitment(core, opening.artifact_digest, opening.nonce) != intent.candidate_commitment:
                    incorrect_opening = True
                else:
                    openings.add(opening.artifact_digest)
        except ProtocolError:
            continue

    candidate = next(iter(openings)) if len(openings) == 1 else ""

    def result(status: str, reason: str, groups: tuple[str, ...] = (), expires_at: int = 0,
               verified_digest: str = "") -> SharedResult:
        return SharedResult(status, reason, key, transcript_id, core.target.filename, candidate, groups, expires_at,
                            verified_digest)

    if incorrect_opening or len(openings) > 1:
        return result("MISMATCH", "CANDIDATE_OPENING_CONFLICT")
    if not candidate:
        return result("UNKNOWN", "CANDIDATE_OPENING_MISSING")

    outputs: dict[str, dict[str, int]] = defaultdict(dict)
    for entry in transcript.entries:
        if entry.channel != Channel.REVEAL:
            continue
        try:
            require(transcript.frozen_at <= entry.received_at < core.reveal_close, "OUTSIDE_REVEAL_WINDOW")
            reveal = policy.verify(entry.message, WitnessReveal, entry.message.issuer)
            seat = seats.get(reveal.seat_id)
            if seat is None or entry.message.issuer != seat.participant or reveal.intent_id != intent_id:
                raise ProtocolError("WRONG_REVEAL_SCOPE")
            require(commits[seat.seat_id] == {witness_commitment(intent_id, seat, reveal.rebuild_digest, reveal.nonce)},
                    "NO_UNAMBIGUOUS_COMMIT")
            envelope = entry.evidence[0]
            require(envelope.id == reveal.evidence_id, "WRONG_BUILD_EVIDENCE_ID")
            evidence = policy.verify(envelope, BuildEvidence, seat.workflow)
            require((evidence.intent_id, evidence.builder, evidence.source_bundle, evidence.recipe, evidence.build_inputs,
                     evidence.toolchain, evidence.target, evidence.rebuild_digest)
                    == (intent_id, seat.seat_id, core.source_bundle, core.recipe, core.build_inputs,
                        core.toolchain, core.target, reveal.rebuild_digest), "WRONG_BUILD_EVIDENCE")
            require(now < evidence.expires_at, "EXPIRED_BUILD_EVIDENCE")
            votes = outputs[reveal.rebuild_digest]
            votes[seat.group] = max(votes.get(seat.group, 0), evidence.expires_at)
        except ProtocolError:
            continue
    for output, groups in outputs.items():
        if len(groups) >= 3:
            eligible = tuple(sorted(groups))
            if output == candidate:
                expiry = min(sorted(groups.values(), reverse=True)[2], core.expires_at, transcript.evaluated_at + policy.max_age)
                return result("MATCH", "INDEPENDENT_DIGEST_QUORUM", eligible, expiry, output)
            return result("MISMATCH", "QUORUM_DIGEST_DIFFERS", eligible, verified_digest=output)
    return result("UNKNOWN", "NO_DIGEST_QUORUM")


def attest_transcript(policy: SharedPolicy, transcript: SharedTranscript, snapshot: RoundSnapshot, issuer: str,
                      signer: Callable[[bytes], bytes], *, now: int) -> Envelope:
    require(issuer in policy.notaries, "UNAUTHORIZED_NOTARY")
    require(transcript == canonical_transcript(policy, transcript.intent, snapshot), "TRANSCRIPT_JOURNAL_MISMATCH")
    evaluation = _replay(policy, transcript, now)
    attestation = sign(TranscriptAttestation(evaluation.transcript_id), issuer, signer)
    policy.verify(attestation, TranscriptAttestation, issuer)
    return attestation


def verify_receipt(policy: SharedPolicy, receipt: SharedReceipt, *, expected_build_key: str, now: int) -> SharedResult:
    digest(expected_build_key)
    transcript_id = receipt.transcript.id
    for attestation in receipt.attestations:
        require(attestation.issuer in policy.notaries, "UNAUTHORIZED_NOTARY")
        body = policy.verify(attestation, TranscriptAttestation, attestation.issuer)
        require(body.transcript_id == transcript_id, "WRONG_ATTESTED_TRANSCRIPT")
    evaluation = _replay(policy, receipt.transcript, now)
    require(evaluation.build_key == expected_build_key, "UNEXPECTED_BUILD_KEY")
    return evaluation
