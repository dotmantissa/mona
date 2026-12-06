from __future__ import annotations

from dataclasses import replace

from mona_subnet.shared_receipts import SharedPolicy, SharedReceipt, verify_receipt
from mona_subnet.shared_status import CertifiedStatus, StatusCheckpoint, status_lineage
from mona_subnet.verdict import Decision, Outcome
from mona_subnet.wire import ProtocolError, require

from .models import InstallPlan
from .revocations import Revocation, RevocationState
from .state import State


def refresh_status(policy: SharedPolicy, statuses: tuple[CertifiedStatus, ...], state: State, scope: str,
                   *, now: int, persist: bool) -> StatusCheckpoint:
    lineage = status_lineage(policy, statuses, now=now)
    require(bool(lineage), "SHARED_STATUS_MISSING")
    state.floor_status(f"consumer:{scope}:{policy.id}", tuple(item.id for item in lineage), persist=persist)
    head = lineage[-1]
    require(now < head.expires_at, "SHARED_STATUS_STALE")
    return head


def verify_shared_plan(plan: InstallPlan, decision: Decision, policy: SharedPolicy, receipt: SharedReceipt,
                       status: StatusCheckpoint, build_key: str, *, now: int) -> Decision:
    if any(artifact.sha256 in status.revoked for artifact in plan.artifacts):
        return replace(decision, outcome=Outcome.HOLD, reason="SHARED_ARTIFACT_REVOKED", expires_at=None)
    result = verify_receipt(policy, receipt, expected_build_key=build_key, now=now)
    if result.status == "UNKNOWN":
        return replace(decision, outcome=Outcome.UNKNOWN, reason=result.reason, expires_at=None)
    if (result.status == "MISMATCH" or policy.intent(receipt.transcript.intent).core.target != plan.app.target
            or result.candidate_digest != plan.app.sha256):
        return replace(decision, outcome=Outcome.HOLD, reason="SHARED_RECEIPT_PLAN_MISMATCH", expires_at=None)
    if decision.expires_at is None:
        raise ProtocolError("LEGACY_DECISION_EXPIRED")
    return replace(decision, expires_at=min(decision.expires_at, status.expires_at, result.expires_at))


def merge_recall_status(revocations: RevocationState, status: StatusCheckpoint) -> RevocationState:
    denied = tuple(Revocation(f"shared-{artifact}", artifact, "", "", "", "", "SHARED_ARTIFACT_REVOKED", status.id)
                   for artifact in status.revoked)
    return replace(revocations, active=(*revocations.active, *denied), expires_at=min(revocations.expires_at, status.expires_at))
