from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .journal import Channel, Receipt, RoundJournal
from .protocol import BuildEvidence, CandidateOpening, ReferenceChallenge, ReferenceResult, WitnessCommit, WitnessReveal
from .scoring import score, verify_report
from .shared_receipts import SharedRoundTrust
from .trust import AdjudicatedRoster, PinnedRoundTrust
from .wire import Envelope, ProtocolError, require, sign
from .worker import commit_build, persist_once, resume_commit, reveal_build


class RoundVerifier:
    def __init__(self, trust: PinnedRoundTrust | SharedRoundTrust, intent: Envelope, journal: RoundJournal,
                 clock: Callable[[], int]) -> None:
        trust.intent(intent)
        self.trust = trust
        self.intent = intent
        self.journal = journal
        self.clock = clock
        self._reference: Envelope | None = None

    def reference(self) -> Envelope | None:
        core = self.trust.core
        if isinstance(self.trust.roster, AdjudicatedRoster) and core.commit_close <= self.clock() < core.reveal_close:
            return self._reference
        return None

    def receive(self, channel: Channel, message: Envelope, evidence: Envelope | None = None) -> Receipt:
        if isinstance(self.trust, SharedRoundTrust):
            require(channel in (Channel.COMMIT, Channel.REVEAL, Channel.CANDIDATE), "UNSUPPORTED_SHARED_CHANNEL")
        if channel is Channel.COMMIT:
            data = self.trust.verify(message, WitnessCommit)
            require(message.issuer == self.trust.roster.seat(data.seat_id).participant, "WRONG_PARTICIPANT")
        elif channel is Channel.REVEAL:
            data = self.trust.verify(message, WitnessReveal)
            seat = self.trust.roster.seat(data.seat_id)
            require(message.issuer == seat.participant, "WRONG_PARTICIPANT")
            self._verify_evidence(evidence, data.evidence_id, seat.workflow)
        elif channel is Channel.CANDIDATE:
            data = self.trust.verify(message, CandidateOpening, issuer=self.trust.core.publisher)
        elif channel is Channel.REFERENCE:
            if not isinstance(self.trust, PinnedRoundTrust):
                raise ProtocolError("REFERENCE_NOT_ENABLED")
            data = self.trust.verify(message, ReferenceResult, issuer=self.trust.roster.reference)
            self._verify_evidence(evidence, data.evidence_id, self.trust.roster.reference_workflow)
        elif channel is Channel.CHALLENGE:
            require(isinstance(self.trust.roster, AdjudicatedRoster), "CHALLENGE_NOT_ENABLED")
            data = self.trust.verify(message, ReferenceChallenge)
            require(message.issuer == self.trust.roster.seat(data.seat_id).participant, "WRONG_PARTICIPANT")
        elif channel is Channel.ARBITRATION:
            roster = self.trust.roster
            require(isinstance(roster, AdjudicatedRoster), "ARBITRATION_NOT_ENABLED")
            data = self.trust.verify(message, ReferenceResult, issuer=roster.arbiter)
            self._verify_evidence(evidence, data.evidence_id, roster.arbiter_workflow)
        else:
            raise ProtocolError("UNKNOWN_CHANNEL")
        require(data.intent_id == self.intent.id, "FOREIGN_INTENT")
        receipt = self.journal.submit(channel, message, evidence,
                                      limit_per_issuer=2 if isinstance(self.trust, SharedRoundTrust) else None)
        if channel is Channel.REFERENCE:
            self._reference = message
        return receipt

    def _verify_evidence(self, evidence: Envelope | None, identifier: str, workflow: str) -> None:
        require(evidence is not None and evidence.id == identifier, "WRONG_BUILD_EVIDENCE_ID")
        verified = self.trust.verify(evidence, BuildEvidence, issuer=workflow)
        require(verified.intent_id == self.intent.id, "FOREIGN_BUILD_EVIDENCE")

    def advance(self) -> None:
        if self.trust.core.commit_close <= self.clock() < self.trust.core.reveal_close:
            self.journal.freeze_commits()

    def finalize(self, destination: Path, signer: Callable[[bytes], bytes]) -> Envelope:
        if not isinstance(self.trust, PinnedRoundTrust):
            raise ProtocolError("LEGACY_REPORT_NOT_ENABLED")
        snapshot = self.journal.snapshot()
        validator = self.trust.roster.validator
        try:
            persisted = Envelope.from_bytes(destination.read_bytes())
        except FileNotFoundError:
            report = sign(score(self.trust, self.intent, snapshot), validator, signer)
            verify_report(self.trust, self.intent, report)
            try:
                persist_once(destination, report.to_bytes())
            except FileExistsError:
                persisted = Envelope.from_bytes(destination.read_bytes())
            else:
                return report
        verify_report(self.trust, self.intent, persisted)
        return persisted


@dataclass(frozen=True, slots=True)
class WitnessRound:
    trust: PinnedRoundTrust | SharedRoundTrust
    intent: Envelope
    seat: str
    spool: Path
    clock: Callable[[], int]

    def commit(self, rebuild: Callable[[], tuple[Path, Envelope]], signer: Callable[[bytes], bytes]) -> Envelope:
        core = self.trust.intent(self.intent).core
        require(self.trust.candidate_embargoed and core.frozen_at <= self.clock() < core.commit_close, "COMMIT_NOT_OPEN")
        self.trust.roster.seat(self.seat)
        try:
            return resume_commit(self.trust, self.intent, self.seat, self.spool, now=self.clock())
        except FileNotFoundError:
            wheel, evidence = rebuild()
        try:
            return commit_build(self.trust, self.intent, self.seat, wheel, evidence, self.spool, signer, now=self.clock())
        except FileExistsError:
            return resume_commit(self.trust, self.intent, self.seat, self.spool, now=self.clock())

    def reveal(self) -> tuple[Envelope, Envelope]:
        message, evidence = reveal_build(self.trust, self.intent, self.spool, now=self.clock())
        seat = self.trust.roster.seat(self.seat)
        opening = self.trust.verify(message, WitnessReveal, issuer=seat.participant)
        require(opening.seat_id == self.seat, "WRONG_SPOOLED_OPENING")
        return message, evidence
