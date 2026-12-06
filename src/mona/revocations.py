from __future__ import annotations

from dataclasses import dataclass

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from mona_subnet.verdict import RevocationView
from mona_subnet.wire import Message, ProtocolError, digest, identifier, require, timestamp

from .models import Artifact, InstallPlan


@dataclass(frozen=True, slots=True)
class Revocation:
    id: str
    artifact_digest: str
    registry: str
    package: str
    minimum_version: str
    maximum_version: str
    reason: str
    evidence: str

    def __post_init__(self) -> None:
        identifier(self.id)
        identifier(self.reason)
        digest(self.evidence)
        if self.artifact_digest:
            digest(self.artifact_digest)
            require(not any((self.registry, self.package, self.minimum_version, self.maximum_version)),
                    "AMBIGUOUS_REVOCATION")
        else:
            identifier(self.registry)
            identifier(self.package)
            try:
                require(canonicalize_name(self.package) == self.package
                        and Version(self.minimum_version) <= Version(self.maximum_version), "INVALID_REVOCATION_RANGE")
            except InvalidVersion as error:
                raise ProtocolError("INVALID_REVOCATION_RANGE") from error

    def matches(self, item: Artifact) -> bool:
        if self.artifact_digest:
            return item.sha256 == self.artifact_digest
        return (item.registry == self.registry and item.target.package == self.package
                and Version(self.minimum_version) <= Version(item.target.version) <= Version(self.maximum_version))


@dataclass(frozen=True, slots=True)
class RevocationBundle(Message):
    wire_type = "mona/revocation-bundle"
    profile: str
    version: int
    issued_at: int
    expires_at: int
    additions: tuple[Revocation, ...]
    reversals: tuple[str, ...]

    def __post_init__(self) -> None:
        identifier(self.profile)
        for value in (self.version, self.issued_at, self.expires_at):
            timestamp(value)
        require(self.version > 0 and self.issued_at < self.expires_at, "BAD_REVOCATION_WINDOW")
        ids = tuple(item.id for item in self.additions)
        require(ids == tuple(sorted(set(ids))) and self.reversals == tuple(sorted(set(self.reversals)))
                and not set(ids).intersection(self.reversals), "INVALID_REVOCATION_CHANGES")
        for item in self.reversals:
            identifier(item)


@dataclass(frozen=True, slots=True)
class RevocationState:
    version: int = 0
    head: str = ""
    expires_at: int = 0
    active: tuple[Revocation, ...] = ()
    closed: tuple[str, ...] = ()

    def advance(self, bundle: RevocationBundle, envelope_id: str, now: int) -> RevocationState:
        require(bundle.issued_at <= now, "FUTURE_REVOCATION_BUNDLE")
        if bundle.version == self.version:
            require(envelope_id == self.head, "REVOCATION_FORK")
            return self
        require(bundle.version == self.version + 1, "REVOCATION_SEQUENCE_GAP_OR_ROLLBACK")
        active = {item.id: item for item in self.active}
        for item in bundle.additions:
            require(item.id not in active and item.id not in self.closed, "DUPLICATE_REVOCATION_ID")
            active[item.id] = item
        if bundle.reversals:
            require(now < bundle.expires_at, "STALE_REVOCATION_REVERSAL")
        for item in bundle.reversals:
            require(item in active, "UNKNOWN_REVOCATION_ID")
            del active[item]
        return RevocationState(bundle.version, envelope_id, bundle.expires_at,
                               tuple(active[key] for key in sorted(active)), tuple(sorted((*self.closed, *bundle.reversals))))

    def view(self, plan: InstallPlan) -> RevocationView:
        return RevocationView(self.version, self.expires_at, frozenset(
            item.sha256 for item in plan.artifacts if any(entry.matches(item) for entry in self.active)
        ))
