from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .authorization import Approval, ApprovalUnavailable
from .chain import ChainUnavailable
from .protocol import WheelTarget
from .scoring import QUORUM, verify_report
from .trust import PinnedRoundTrust
from .wire import Envelope, ProtocolError, digest, timestamp


class Outcome(StrEnum):
    ALLOW = "ALLOW"
    HOLD = "HOLD"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class PlanBinding:
    plan_digest: str
    intent_id: str
    target: WheelTarget
    artifact_digest: str

    def __post_init__(self) -> None:
        for value in (self.plan_digest, self.intent_id, self.artifact_digest):
            digest(value)


@dataclass(frozen=True, slots=True)
class PolicyAssessment:
    plan: PlanBinding
    policy_digest: str
    expires_at: int
    outcome: Outcome

    def __post_init__(self) -> None:
        digest(self.policy_digest)
        timestamp(self.expires_at)


@dataclass(frozen=True, slots=True)
class RevocationView:
    version: int
    expires_at: int
    active_digests: frozenset[str]

    def __post_init__(self) -> None:
        timestamp(self.version)
        timestamp(self.expires_at)
        for value in self.active_digests:
            digest(value)


@dataclass(frozen=True, slots=True)
class Decision:
    plan_digest: str
    outcome: Outcome
    reason: str
    policy_version: int
    revocation_version: int
    report_id: str | None
    evaluated_at: int
    expires_at: int | None
    authority_mode: str = "LOCAL_PIN"
    chain_block: str | None = None


def decide(plan: PlanBinding, policy: PolicyAssessment, revocations: RevocationView,
           trust: PinnedRoundTrust, signed_intent: Envelope, signed_report: Envelope | None, *, now: int,
           authorize: Callable[[Envelope, Envelope, int], Approval] | None = None,
           alternate_keys: Mapping[str, Ed25519PublicKey] | None = None) -> Decision:
    timestamp(now)
    core = trust.core

    def result(outcome: Outcome, reason: str, expiry: int | None = None) -> Decision:
        return Decision(plan.plan_digest, outcome, reason, core.policy_version, revocations.version,
                        signed_report.id if signed_report else None, now, expiry)

    if plan.artifact_digest in revocations.active_digests:
        return result(Outcome.HOLD, "ACTIVE_REVOCATION")
    if policy.plan != plan or policy.policy_digest != core.policy_digest:
        return result(Outcome.UNKNOWN, "POLICY_BINDING_MISMATCH")
    if policy.outcome is Outcome.HOLD:
        return result(Outcome.HOLD, "HARD_POLICY_DENY")
    try:
        intent = trust.intent(signed_intent)
    except ProtocolError as error:
        return result(Outcome.HOLD, str(error))
    if plan.intent_id != signed_intent.id or plan.target != intent.core.target:
        return result(Outcome.HOLD, "INTENT_PLAN_MISMATCH")
    if not trust.candidate_embargoed:
        return result(Outcome.UNKNOWN, "EMBARGO_UNVERIFIED")
    if policy.outcome is not Outcome.ALLOW or now >= policy.expires_at:
        return result(Outcome.UNKNOWN, "POLICY_UNRESOLVED")
    if now >= revocations.expires_at:
        return result(Outcome.UNKNOWN, "REVOCATION_VIEW_EXPIRED")
    if signed_report is None:
        return result(Outcome.UNKNOWN, "REPORT_MISSING")
    try:
        report = verify_report(trust, signed_intent, signed_report,
                               alternate_keys=alternate_keys if authorize is not None else None)
        for credit in report.credits:
            if trust.roster.seat(credit.seat_id).group != credit.group:
                return result(Outcome.HOLD, "REPORT_ROSTER_MISMATCH")
    except ProtocolError as error:
        return result(Outcome.HOLD, str(error))
    if not core.reveal_close <= report.evaluated_at <= now < report.expires_at <= core.expires_at:
        return result(Outcome.UNKNOWN, "REPORT_NOT_FRESH")
    if report.candidate_digest and report.candidate_digest != plan.artifact_digest:
        return result(Outcome.HOLD, "CANDIDATE_PLAN_MISMATCH")
    if report.reason == "BAD_CANDIDATE_OPENING":
        return result(Outcome.HOLD, report.reason)
    if report.reason != "QUORUM_PRESENT":
        return result(Outcome.UNKNOWN, report.reason)
    if report.quorum_count < QUORUM or not (report.reference_digest and report.candidate_digest):
        return result(Outcome.UNKNOWN, "QUORUM_MISSING")
    if report.candidate_digest != report.reference_digest:
        return result(Outcome.HOLD, "REFERENCE_DIGEST_MISMATCH")
    expiry = min(report.expires_at, policy.expires_at, revocations.expires_at)
    if authorize is None:
        return result(Outcome.ALLOW, "EXACT_REBUILD_QUORUM", expiry)
    try:
        approved = authorize(signed_intent, signed_report, now)
    except (ApprovalUnavailable, ChainUnavailable, FileNotFoundError) as error:
        return result(Outcome.UNKNOWN, "VALIDATOR_APPROVALS_MISSING" if isinstance(error, FileNotFoundError) else str(error))
    except ProtocolError as error:
        return result(Outcome.HOLD, str(error))
    if approved.expires_at is not None:
        expiry = min(expiry, approved.expires_at)
    if now >= expiry:
        return result(Outcome.UNKNOWN, "VALIDATOR_APPROVALS_EXPIRED")
    return Decision(plan.plan_digest, Outcome.ALLOW, "EXACT_REBUILD_QUORUM", core.policy_version,
                    revocations.version, signed_report.id, now, expiry, approved.mode, approved.chain_block)
