from __future__ import annotations

from dataclasses import asdict, dataclass

from .shared_receipts import SharedPolicy
from .wire import Envelope, Message, digest, framed_hash, require, timestamp


@dataclass(frozen=True, slots=True)
class StatusCheckpoint(Message):
    wire_type = "mona/shared-status"
    policy_id: str
    revision: int
    parent: str
    issued_at: int
    expires_at: int
    revoked: tuple[str, ...]

    def __post_init__(self) -> None:
        digest(self.policy_id)
        for value in (self.revision, self.issued_at, self.expires_at):
            timestamp(value)
        require(self.revision > 0 and self.issued_at < self.expires_at, "INVALID_SHARED_STATUS")
        if self.revision == 1:
            require(not self.parent, "WRONG_SHARED_STATUS_PARENT")
        else:
            digest(self.parent)
        require(len(self.revoked) <= 256 and self.revoked == tuple(sorted(set(self.revoked))), "INVALID_SHARED_REVOCATIONS")
        for artifact in self.revoked:
            digest(artifact)

    @property
    def id(self) -> str:
        return framed_hash("shared-status-checkpoint", asdict(self))


@dataclass(frozen=True, slots=True)
class CertifiedStatus:
    declarations: tuple[Envelope, ...]

    def __post_init__(self) -> None:
        issuers = tuple(declaration.issuer for declaration in self.declarations)
        require(3 <= len(issuers) <= 4 and issuers == tuple(sorted(set(issuers))), "STATUS_NOTARY_QUORUM_REQUIRED")

    def verify(self, policy: SharedPolicy) -> StatusCheckpoint:
        bodies = []
        for declaration in self.declarations:
            require(declaration.issuer in policy.notaries, "UNAUTHORIZED_NOTARY")
            bodies.append(policy.verify(declaration, StatusCheckpoint, declaration.issuer))
        head = bodies[0]
        require(all(item == head for item in bodies), "STATUS_NOTARIES_DISAGREE")
        return head


def extend_status(policy: SharedPolicy, previous: StatusCheckpoint | None, checkpoint: StatusCheckpoint,
                  *, now: int) -> None:
    require(checkpoint.policy_id == policy.id, "WRONG_SHARED_STATUS_POLICY")
    require(checkpoint.issued_at <= now and checkpoint.expires_at - checkpoint.issued_at <= policy.max_age,
            "INVALID_SHARED_STATUS_TIME")
    if previous is None:
        require(checkpoint.revision == 1, "SHARED_STATUS_GENESIS_REQUIRED")
    else:
        require(checkpoint.revision == previous.revision + 1 and checkpoint.parent == previous.id
                and previous.issued_at <= checkpoint.issued_at, "SHARED_STATUS_CHAIN_GAP")
        require(set(previous.revoked) <= set(checkpoint.revoked), "SHARED_REVOCATION_REMOVED")


def status_lineage(policy: SharedPolicy, bundle: tuple[CertifiedStatus, ...], *, now: int) -> tuple[StatusCheckpoint, ...]:
    timestamp(now)
    require(len(bundle) <= 256, "SHARED_STATUS_CHAIN_TOO_LARGE")
    checkpoints: list[StatusCheckpoint] = []
    for certificate in bundle:
        current = certificate.verify(policy)
        extend_status(policy, checkpoints[-1] if checkpoints else None, current, now=now)
        checkpoints.append(current)
    return tuple(checkpoints)
