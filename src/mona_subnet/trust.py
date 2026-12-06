from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from types import MappingProxyType

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .protocol import IncentiveIntent, ReleaseCore, ReleaseIntent, WitnessSeat
from .wire import Envelope, Message, ProtocolError, decode_record, framed_hash, identifier, require, verify


@dataclass(frozen=True, slots=True)
class Roster:
    version: int
    seats: tuple[WitnessSeat, ...]
    reference: str
    reference_workflow: str
    validator: str

    def __post_init__(self) -> None:
        require(type(self.version) is int and 0 < self.version <= 2**53 - 1, "BAD_ROSTER_VERSION")
        seat_ids = tuple(seat.seat_id for seat in self.seats)
        require(seat_ids == tuple(sorted(set(seat_ids))), "UNSORTED_OR_DUPLICATE_SEATS")
        require(len({seat.group for seat in self.seats}) == 3, "EXPECTED_THREE_GROUPS")
        roles = (self.reference, self.reference_workflow, self.validator)
        for key in roles:
            identifier(key)
        assignments = (*roles, *(seat.participant for seat in self.seats), *(seat.workflow for seat in self.seats))
        require(len(assignments) == len(set(assignments)), "SHARED_ROLE_KEY")

    @property
    def id(self) -> str:
        return framed_hash("roster", asdict(self))

    def seat(self, seat_id: str) -> WitnessSeat:
        for seat in self.seats:
            if seat.seat_id == seat_id:
                return seat
        raise ProtocolError("UNKNOWN_SEAT")

    @property
    def keys(self) -> frozenset[str]:
        return frozenset((self.reference, self.reference_workflow, self.validator,
                          *(seat.participant for seat in self.seats), *(seat.workflow for seat in self.seats)))


@dataclass(frozen=True, slots=True)
class AdjudicatedRoster(Roster):
    arbiter: str
    arbiter_workflow: str

    def __post_init__(self) -> None:
        Roster.__post_init__(self)
        identifier(self.arbiter)
        identifier(self.arbiter_workflow)
        require(self.arbiter != self.arbiter_workflow and not Roster.keys.fget(self) & {self.arbiter, self.arbiter_workflow},
                "SHARED_ARBITER_KEY")

    @property
    def keys(self) -> frozenset[str]:
        return Roster.keys.fget(self) | {self.arbiter, self.arbiter_workflow}


def decode_roster(raw: bytes) -> Roster:
    try:
        return decode_record(Roster, raw)
    except ProtocolError as error:
        if str(error) != "BAD_FIELDS":
            raise
    return decode_record(AdjudicatedRoster, raw)


@dataclass(frozen=True, slots=True)
class PinnedRoundTrust:
    core: ReleaseCore
    roster: Roster
    keys: Mapping[str, Ed25519PublicKey]
    candidate_embargoed: bool

    def __post_init__(self) -> None:
        require(self.roster.id == self.core.roster_id, "WRONG_ROSTER")
        require(self.core.publisher not in self.roster.keys, "SHARED_ROLE_KEY")
        required = self.roster.keys | {self.core.publisher}
        require(set(self.keys) == required, "WRONG_TRUST_KEYS")
        require(len({key.public_bytes_raw() for key in self.keys.values()}) == len(required), "SHARED_ROLE_KEY")
        require(type(self.candidate_embargoed) is bool, "BAD_EMBARGO_FLAG")
        object.__setattr__(self, "keys", MappingProxyType(dict(self.keys)))

    def verify[Record: Message](self, envelope: Envelope, schema: type[Record], *, issuer: str | None = None) -> Record:
        require(issuer is None or envelope.issuer == issuer, "UNAUTHORIZED_ISSUER")
        key = self.keys.get(envelope.issuer)
        require(key is not None, "UNAUTHORIZED_ISSUER")
        return verify(envelope, schema, key)

    def intent(self, envelope: Envelope) -> ReleaseIntent:
        schema = IncentiveIntent if envelope.kind == IncentiveIntent.wire_type else ReleaseIntent
        intent = self.verify(envelope, schema, issuer=self.core.publisher)
        require(intent.core == self.core, "UNAPPROVED_INTENT")
        require(isinstance(intent, IncentiveIntent) == isinstance(self.roster, AdjudicatedRoster), "WRONG_ROUND_PROTOCOL")
        return intent
