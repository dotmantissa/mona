from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .journal import Channel, Receipt, RoundSnapshot
from .protocol import (
    BuildEvidence, CandidateOpening, IncentiveIntent, ReferenceResult, ReleaseCore, WitnessCommit, WitnessReveal,
    WitnessSeat, candidate_commitment, witness_commitment,
)
from .trust import PinnedRoundTrust
from .wire import Envelope, Message, ProtocolError, digest, identifier, require, timestamp

QUORUM = 2
BASE_POINTS = 1000
SPEED_POINTS = 200


@dataclass(frozen=True, order=True, slots=True)
class Credit:
    group: str
    seat_id: str
    witness_evidence: str

    def __post_init__(self) -> None:
        identifier(self.group)
        identifier(self.seat_id)
        digest(self.witness_evidence)


@dataclass(frozen=True, order=True, slots=True)
class Rejection:
    message_id: str
    evidence_id: str
    reason: str

    def __post_init__(self) -> None:
        digest(self.message_id)
        if self.evidence_id:
            digest(self.evidence_id)
        identifier(self.reason)


@dataclass(frozen=True, slots=True)
class QuorumReport(Message):
    wire_type = "mona/quorum-report"
    intent_id: str
    candidate_digest: str
    reference_digest: str
    credits: tuple[Credit, ...]
    accepted: tuple[str, ...]
    rejected: tuple[Rejection, ...]
    reason: str
    evaluated_at: int
    expires_at: int

    def __post_init__(self) -> None:
        digest(self.intent_id)
        for value in (self.candidate_digest, self.reference_digest):
            if value:
                digest(value)
        for value in self.accepted:
            digest(value)
        identifier(self.reason)
        timestamp(self.evaluated_at)
        timestamp(self.expires_at)
        require(self.credits == tuple(sorted(self.credits))
                and len(self.credits) == len({credit.group for credit in self.credits}), "DUPLICATE_OR_UNSORTED_CREDIT")
        require(all(credit.witness_evidence in self.accepted for credit in self.credits), "MISSING_CREDIT_EVIDENCE")
        require(self.accepted == tuple(sorted(set(self.accepted)))
                and self.rejected == tuple(sorted(set(self.rejected))), "DUPLICATE_OR_UNSORTED_EVIDENCE")
        require(not self.credits or bool(self.reference_digest), "MISSING_REFERENCE")

    @property
    def quorum_count(self) -> int:
        return len(self.credits)


@dataclass(frozen=True, order=True, slots=True)
class GroupScore:
    group: str
    points: int

    def __post_init__(self) -> None:
        identifier(self.group)
        require(type(self.points) is int and BASE_POINTS <= self.points <= BASE_POINTS + SPEED_POINTS,
                "INVALID_ROUND_POINTS")


@dataclass(frozen=True, slots=True)
class IncentiveReport(QuorumReport):
    wire_type = "mona/incentive-report"
    slot: int
    samples: tuple[GroupScore, ...]

    def __post_init__(self) -> None:
        QuorumReport.__post_init__(self)
        timestamp(self.slot)
        require(tuple(sample.group for sample in self.samples) == tuple(credit.group for credit in self.credits),
                "UNBOUND_GROUP_SCORES")


def verify_report(trust: PinnedRoundTrust, signed_intent: Envelope, envelope: Envelope) -> QuorumReport:
    intent = trust.intent(signed_intent)
    schema = IncentiveReport if isinstance(intent, IncentiveIntent) else QuorumReport
    report = trust.verify(envelope, schema, issuer=trust.roster.validator)
    require(report.intent_id == signed_intent.id, "REPORT_INTENT_MISMATCH")
    if isinstance(intent, IncentiveIntent):
        require(isinstance(report, IncentiveReport) and report.slot == intent.slot, "REPORT_SLOT_MISMATCH")
    return report


def timeliness_points(core: ReleaseCore, received_at: int) -> int:
    require(core.frozen_at <= received_at < core.commit_close, "COMMIT_CLOSED")
    return SPEED_POINTS * (core.commit_close - received_at) // (core.commit_close - core.frozen_at)


def _build_evidence(trust: PinnedRoundTrust, core: ReleaseCore, receipt: Receipt, *, evidence_id: str,
                    intent_id: str, builder: str, workflow: str, rebuild_digest: str) -> BuildEvidence:
    envelope = receipt.evidence
    require(envelope is not None and envelope.id == evidence_id, "WRONG_BUILD_EVIDENCE_ID")
    evidence = trust.verify(envelope, BuildEvidence, issuer=workflow)
    require(evidence.intent_id == intent_id, "FOREIGN_BUILD_EVIDENCE")
    require(evidence.builder == builder and evidence.rebuild_digest == rebuild_digest, "WRONG_BUILD_OUTPUT")
    require(evidence.source_bundle == core.source_bundle and evidence.recipe == core.recipe
            and evidence.build_inputs == core.build_inputs and evidence.toolchain == core.toolchain
            and evidence.target == core.target, "WRONG_BUILD_INPUTS")
    require(receipt.received_at < evidence.expires_at, "EXPIRED_BUILD_EVIDENCE")
    return evidence


def _witness_seat(trust: PinnedRoundTrust, message: WitnessCommit | WitnessReveal, receipt: Receipt,
                  intent_id: str) -> WitnessSeat:
    require(message.intent_id == intent_id, "FOREIGN_INTENT")
    seat = trust.roster.seat(message.seat_id)
    require(seat.participant == receipt.message.issuer, "WRONG_PARTICIPANT")
    return seat


def score(trust: PinnedRoundTrust, signed_intent: Envelope, snapshot: RoundSnapshot) -> QuorumReport:
    intent = trust.intent(signed_intent)
    intent_id, core, now = signed_intent.id, intent.core, snapshot.evaluated_at
    require(snapshot.intent_id == intent_id, "WRONG_SNAPSHOT_INTENT")
    require(core.commit_close <= snapshot.frozen_at < core.reveal_close <= now, "UNSEALED_SNAPSHOT")
    accepted: set[str] = set()
    rejected: set[Rejection] = set()
    expiry = core.expires_at
    bad_candidate_opening = False
    commit_times: dict[str, int] = {}

    def accept(receipt: Receipt) -> None:
        accepted.add(receipt.message.id)
        if receipt.evidence is not None:
            accepted.add(receipt.evidence.id)

    def reject(receipt: Receipt, reason: str) -> None:
        rejected.add(Rejection(receipt.message.id, receipt.evidence.id if receipt.evidence else "", reason))

    def finish(reason: str, *, candidate: str = "", reference: str = "",
               credits: tuple[Credit, ...] = ()) -> QuorumReport:
        reason = "BAD_CANDIDATE_OPENING" if bad_candidate_opening else reason
        common = (intent_id, candidate, reference, tuple(sorted(credits)), tuple(sorted(accepted)),
                  tuple(sorted(rejected)), reason, now, expiry)
        if isinstance(intent, IncentiveIntent):
            samples = tuple(GroupScore(credit.group, BASE_POINTS + timeliness_points(core, commit_times[credit.group]))
                            for credit in sorted(credits))
            return IncentiveReport(*common, intent.slot, samples)
        return QuorumReport(*common)

    if not trust.candidate_embargoed:
        return finish("EMBARGO_UNVERIFIED")
    if now >= expiry:
        return finish("ROUND_EXPIRED")

    unique = set(snapshot.receipts)
    commits: dict[str, dict[str, tuple[Receipt, WitnessCommit]]] = defaultdict(dict)
    for receipt in sorted(unique, key=lambda item: (item.received_at, item.message.id)):
        if receipt.channel is not Channel.COMMIT:
            continue
        try:
            require(core.frozen_at <= receipt.received_at < core.commit_close, "COMMIT_CLOSED")
            require(receipt.evidence is None, "WRONG_EVIDENCE_SHAPE")
            message = trust.verify(receipt.message, WitnessCommit)
            seat = _witness_seat(trust, message, receipt, intent_id)
        except ProtocolError as error:
            reject(receipt, str(error))
            continue
        commits[seat.group].setdefault(receipt.message.id, (receipt, message))

    eligible: dict[str, WitnessCommit] = {}
    for group, entries in commits.items():
        if len(entries) != 1:
            for receipt, _ in entries.values():
                reject(receipt, "GROUP_COMMIT_CONFLICT")
            continue
        receipt, message = next(iter(entries.values()))
        accept(receipt)
        eligible[group] = message
        commit_times[group] = receipt.received_at

    openings: dict[str, tuple[Receipt, CandidateOpening]] = {}
    references: dict[str, tuple[Receipt, ReferenceResult, int]] = {}
    reveals: dict[str, dict[str, tuple[Receipt, WitnessReveal, int]]] = defaultdict(dict)
    for receipt in sorted(unique, key=lambda item: (item.received_at, item.message.id,
                                                    item.evidence.id if item.evidence else "")):
        if receipt.channel is Channel.COMMIT:
            continue
        try:
            require(snapshot.frozen_at <= receipt.received_at < core.reveal_close, "OUTSIDE_REVEAL_WINDOW")
            if receipt.channel is Channel.CANDIDATE:
                require(receipt.evidence is None, "WRONG_EVIDENCE_SHAPE")
                opening = trust.verify(receipt.message, CandidateOpening, issuer=core.publisher)
                require(opening.intent_id == intent_id, "FOREIGN_INTENT")
                if candidate_commitment(core, opening.artifact_digest, opening.nonce) != intent.candidate_commitment:
                    bad_candidate_opening = True
                    raise ProtocolError("BAD_CANDIDATE_OPENING")
                openings.setdefault(receipt.message.id, (receipt, opening))
            elif receipt.channel is Channel.REFERENCE:
                reference = trust.verify(receipt.message, ReferenceResult, issuer=trust.roster.reference)
                require(reference.intent_id == intent_id, "FOREIGN_INTENT")
                require(receipt.received_at < reference.expires_at, "EXPIRED_REFERENCE")
                evidence = _build_evidence(trust, core, receipt, evidence_id=reference.evidence_id,
                                           intent_id=intent_id, builder=trust.roster.reference,
                                           workflow=trust.roster.reference_workflow,
                                           rebuild_digest=reference.rebuild_digest)
                references.setdefault(receipt.message.id, (receipt, reference, min(evidence.expires_at,
                                                                                  reference.expires_at)))
            else:
                require(receipt.channel is Channel.REVEAL, "UNKNOWN_CHANNEL")
                reveal = trust.verify(receipt.message, WitnessReveal)
                seat = _witness_seat(trust, reveal, receipt, intent_id)
                commit = eligible.get(seat.group)
                require(commit is not None and commit.seat_id == seat.seat_id, "NO_ELIGIBLE_COMMIT")
                require(witness_commitment(intent_id, seat, reveal.rebuild_digest, reveal.nonce)
                        == commit.commitment, "BAD_WITNESS_OPENING")
                evidence = _build_evidence(trust, core, receipt, evidence_id=reveal.evidence_id,
                                           intent_id=intent_id, builder=seat.seat_id, workflow=seat.workflow,
                                           rebuild_digest=reveal.rebuild_digest)
                reveals[seat.group].setdefault(receipt.message.id, (receipt, reveal, evidence.expires_at))
        except ProtocolError as error:
            reject(receipt, str(error))

    candidate_digest = ""
    if len(openings) == 1:
        receipt, opening = next(iter(openings.values()))
        accept(receipt)
        candidate_digest = opening.artifact_digest
    elif openings:
        for receipt, _ in openings.values():
            reject(receipt, "CONFLICTING_CANDIDATE_OPENINGS")

    results: dict[str, tuple[Receipt, WitnessReveal, int]] = {}
    for group, entries in reveals.items():
        if len(entries) == 1:
            entry = next(iter(entries.values()))
            if entry[2] > now:
                results[group] = entry
            else:
                reject(entry[0], "EXPIRED_BUILD_EVIDENCE")
        else:
            for receipt, _, _ in entries.values():
                reject(receipt, "GROUP_REVEAL_CONFLICT")

    digests = {result.rebuild_digest for _, result, _ in references.values()}
    if len(digests) > 1 or any(result.disputed for _, result, _ in references.values()):
        for receipt, _, _ in (*references.values(), *results.values()):
            reject(receipt, "REFERENCE_DISPUTED")
        return finish("REFERENCE_DISPUTED", candidate=candidate_digest)
    fresh_references = []
    for receipt, _, reference_expiry in references.values():
        if reference_expiry <= now:
            reject(receipt, "EXPIRED_REFERENCE")
            continue
        fresh_references.append(reference_expiry)
        accept(receipt)
    if not fresh_references:
        for receipt, _, _ in results.values():
            reject(receipt, "REFERENCE_MISSING")
        return finish("REFERENCE_MISSING", candidate=candidate_digest)

    reference_digest = next(iter(digests))
    expiry = min(expiry, *fresh_references)
    credits = []
    for group, (receipt, reveal, witness_expiry) in results.items():
        if reveal.rebuild_digest != reference_digest:
            reject(receipt, "WITNESS_REFERENCE_MISMATCH")
            continue
        accept(receipt)
        expiry = min(expiry, witness_expiry)
        credits.append(Credit(group, reveal.seat_id, reveal.evidence_id))

    if not candidate_digest:
        reason = "CANDIDATE_UNRESOLVED"
    elif len(credits) < QUORUM:
        reason = "QUORUM_MISSING"
    else:
        reason = "QUORUM_PRESENT"
    return finish(reason, candidate=candidate_digest, reference=reference_digest, credits=tuple(credits))
