from __future__ import annotations

from dataclasses import dataclass

from .capacity import CapacityReceipt, Payable
from .shared_receipts import SharedPolicy
from .wire import Envelope, Message, digest, require


@dataclass(frozen=True, slots=True)
class FederationApproval(Message):
    wire_type = "mona/federated-capacity-approval"
    policy_id: str
    receipt_id: str

    def __post_init__(self) -> None:
        digest(self.policy_id)
        digest(self.receipt_id)


def approved_payables(policy: SharedPolicy, receipt: CapacityReceipt,
                      approvals: tuple[Envelope, ...]) -> tuple[Payable, ...]:
    issuers = {item.issuer for item in approvals}
    require(3 <= len(approvals) <= 4 and len(issuers) == len(approvals) and issuers <= set(policy.notaries),
            "FEDERATION_QUORUM_REQUIRED")
    expected = FederationApproval(policy.id, receipt.id)
    require(all(policy.verify(item, FederationApproval) == expected for item in approvals),
            "FEDERATION_CAPACITY_RECEIPT_MISMATCH")
    return receipt.payables
