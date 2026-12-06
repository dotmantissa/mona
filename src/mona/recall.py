from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from mona_subnet.wire import Envelope, Message, ProtocolError, digest, framed_hash, identifier, require, timestamp

from .deployment import release_pointer
from .gate import Authority
from .operator import Operator
from .revocations import RevocationState
from .state import Observation, Status


@dataclass(frozen=True, slots=True)
class Inventory(Message):
    wire_type = "mona/inventory-snapshot"
    profile: str
    deployment: str
    generated_at: int
    current_id: str
    observations: tuple[Observation, ...]

    def __post_init__(self) -> None:
        identifier(self.profile)
        identifier(self.deployment)
        timestamp(self.generated_at)
        ids = {observation.id for observation in self.observations}
        require(len(ids) == len(self.observations), "DUPLICATE_INVENTORY_OBSERVATION")
        require(all(observation.profile == self.profile and observation.deployment == self.deployment
                    and observation.observed_at <= self.generated_at
                    for observation in self.observations), "INVALID_INVENTORY_SCOPE")
        if self.current_id:
            digest(self.current_id)
            require(any(observation.id == self.current_id and observation.status == Status.ACTIVE
                        for observation in self.observations), "INVALID_INVENTORY_CURRENT")


def snapshot(operator: Operator) -> Inventory:
    alias = operator.deployment.alias
    history = operator.state.entries(operator.gate.profile, alias)
    current = next((entry for entry in reversed(history) if entry.observation.status == Status.ACTIVE), None)
    current_id = ""
    if current and current.release == release_pointer(Path(operator.deployment.root)) and operator.adapter.healthy(current.release):
        current_id = current.observation.id
    observations = {entry.release: entry.observation for entry in history}
    return Inventory(operator.gate.profile, alias, operator.clock(), current_id, tuple(observations.values()))


@dataclass(frozen=True, slots=True)
class Match:
    deployment: str
    status: str
    observation_id: str = ""
    position: str = ""
    revocation_id: str = ""
    reason: str = ""
    notification_id: str = ""


def recall(profile: str, revocations: RevocationState, roster: Mapping[str, Authority],
           inventories: Mapping[str, Envelope], *, now: int, max_age: int) -> tuple[Match, ...]:
    require(max_age > 0, "INVALID_INVENTORY_MAX_AGE")
    findings: list[Match] = []
    for alias, authority in sorted(roster.items()):
        signed = inventories.get(alias)
        if signed is None:
            findings.append(Match(alias, "UNKNOWN", reason="INVENTORY_MISSING"))
            continue
        try:
            inventory = authority.verify(signed, Inventory)
            require(inventory.deployment == alias and inventory.profile == profile, "FOREIGN_INVENTORY")
            require(inventory.generated_at <= now, "FUTURE_INVENTORY")
        except ProtocolError as error:
            findings.append(Match(alias, "UNKNOWN", reason=str(error)))
            continue
        fresh = now < inventory.generated_at + max_age
        matches = []
        for item in inventory.observations:
            for revocation in revocations.active:
                if any(revocation.matches(artifact) for artifact in item.artifacts):
                    position = "CURRENT" if fresh and item.id == inventory.current_id else (
                        "PREVIOUS" if fresh and inventory.current_id and item.status == Status.ACTIVE else item.status)
                    alert = framed_hash("recall-notification", [profile, revocation.id, item.id])
                    matches.append(Match(alias, "OBSERVED_AFFECTED", item.id, position, revocation.id,
                                         revocation.reason, alert))
        findings.extend(matches)
        if not fresh or not inventory.current_id:
            findings.append(Match(alias, "UNKNOWN", reason="CURRENT_INVENTORY_UNVERIFIED"))
        elif not matches:
            if now < revocations.expires_at:
                findings.append(Match(alias, "NO_MATCH_IN_OBSERVATIONS"))
            else:
                findings.append(Match(alias, "UNKNOWN", reason="REVOCATION_FEED_STALE"))
    return tuple(findings)
