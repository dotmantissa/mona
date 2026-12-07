from __future__ import annotations

from dataclasses import asdict, dataclass, replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .protocol import WitnessSeat
from .shared_receipts import KeyPin, SharedPolicy, build_key
from .wire import Envelope, Message, digest, framed_hash, identifier, require, timestamp, verify


@dataclass(frozen=True, slots=True)
class GroupControl:
    group: str
    domain: str
    hotkey: str

    def __post_init__(self) -> None:
        identifier(self.group)
        identifier(self.domain)
        identifier(self.hotkey)


@dataclass(frozen=True, slots=True)
class ShadowWindow:
    parent_policy_id: str
    round_id: str
    build_key: str
    readiness_deadline: int
    frozen_at: int
    reveal_close: int
    standby_budget_micros: int
    controls: tuple[GroupControl, ...]

    def __post_init__(self) -> None:
        digest(self.parent_policy_id)
        digest(self.build_key)
        identifier(self.round_id)
        for value in (self.readiness_deadline, self.frozen_at, self.reveal_close, self.standby_budget_micros):
            timestamp(value)
        require(self.readiness_deadline < self.frozen_at < self.reveal_close, "INVALID_REPLACEMENT_WINDOW")
        groups = tuple(control.group for control in self.controls)
        require(len(groups) == 5 and groups == tuple(sorted(set(groups)))
                and len({item.domain for item in self.controls}) == len({item.hotkey for item in self.controls}) == 5,
                "INVALID_INCUMBENT_CONTROLS")

    @property
    def id(self) -> str:
        return framed_hash("shadow-replacement-window", asdict(self))


@dataclass(frozen=True, slots=True)
class StandbyOffer(Message):
    wire_type = "mona/shadow-standby-offer"
    window_id: str
    seat: WitnessSeat
    control: GroupControl
    participant_key: KeyPin
    workflow_key: KeyPin
    valid_from: int
    reserved_until: int
    reservation_micros: int
    work_micros: int
    audit_reference: str

    def __post_init__(self) -> None:
        digest(self.window_id)
        digest(self.audit_reference)
        for value in (self.valid_from, self.reserved_until, self.reservation_micros, self.work_micros):
            timestamp(value)
        require(self.valid_from < self.reserved_until and self.work_micros > 0, "INVALID_STANDBY_TERMS")
        require((self.participant_key.issuer, self.workflow_key.issuer, self.control.group)
                == (self.seat.participant, self.seat.workflow, self.seat.group), "STANDBY_ROLE_MISMATCH")

    @property
    def id(self) -> str:
        return framed_hash("shadow-standby-slot", asdict(self))


@dataclass(frozen=True, slots=True)
class Withdrawal(Message):
    wire_type = "mona/shadow-seat-withdrawal"
    window_id: str
    seat_id: str
    observed_at: int

    def __post_init__(self) -> None:
        digest(self.window_id)
        identifier(self.seat_id)
        timestamp(self.observed_at)


@dataclass(frozen=True, slots=True)
class ReplacementClaim(Message):
    wire_type = "mona/shadow-roster-replacement"
    window_id: str
    offer_id: str
    departing_seat: str
    withdrawal_id: str
    readiness_reference: str
    child_policy_id: str
    intent_id: str
    certified_at: int

    def __post_init__(self) -> None:
        for value in (self.window_id, self.offer_id, self.child_policy_id, self.intent_id):
            digest(value)
        require(bool(self.withdrawal_id) != bool(self.readiness_reference), "REPLACEMENT_NEEDS_ONE_TRIGGER")
        digest(self.withdrawal_id or self.readiness_reference)
        identifier(self.departing_seat)
        timestamp(self.certified_at)


@dataclass(frozen=True, slots=True)
class ReplacementBundle:
    window: ShadowWindow
    offer: StandbyOffer
    participant: Envelope
    workflow: Envelope
    withdrawals: tuple[Envelope, ...]
    approvals: tuple[Envelope, ...]

    def __post_init__(self) -> None:
        require(len(self.withdrawals) <= 1, "REPLACEMENT_NEEDS_ONE_TRIGGER")
        issuers = tuple(item.issuer for item in self.approvals)
        require(3 <= len(issuers) <= 4 and issuers == tuple(sorted(set(issuers))), "NOTARY_QUORUM_REQUIRED")


def shadow_child(parent: SharedPolicy, window: ShadowWindow, offer: StandbyOffer, departing_seat: str) -> SharedPolicy:
    controls = window.controls
    require(window.parent_policy_id == parent.id and {item.group for item in controls} ==
            {seat.group for seat in parent.seats}, "WRONG_REPLACEMENT_PARENT")
    require(offer.window_id == window.id, "WRONG_STANDBY_WINDOW")
    require(all(offer.control.group != item.group and offer.control.domain != item.domain
                and offer.control.hotkey != item.hotkey for item in controls), "STANDBY_CONTROL_REUSED")
    require(offer.seat.seat_id not in {seat.seat_id for seat in parent.seats}
            and {offer.participant_key.issuer, offer.workflow_key.issuer}.isdisjoint(pin.issuer for pin in parent.keys)
            and {offer.participant_key.public_key, offer.workflow_key.public_key}.isdisjoint(
                pin.public_key for pin in parent.keys), "STANDBY_IDENTITY_REUSED")
    departing = parent.seat(departing_seat)
    seats = [seat for seat in parent.seats if seat != departing] + [offer.seat]
    pins = [pin for pin in parent.keys if pin.issuer not in (departing.participant, departing.workflow)]
    pins.extend((offer.participant_key, offer.workflow_key))
    return replace(parent, version=parent.version + 1, seats=tuple(sorted(seats, key=lambda seat: seat.seat_id)),
                   keys=tuple(sorted(pins, key=lambda pin: pin.issuer)))


@dataclass(frozen=True, slots=True)
class ShadowReplacement:
    claim: ReplacementClaim
    policy: SharedPolicy
    reservation_id: str
    maximum_micros: int
    intent_id: str


def replay_replacement(parent: SharedPolicy, bundle: ReplacementBundle, intent: Envelope, *,
                       expected_window_id: str, expected_child_id: str) -> ShadowReplacement:
    window, offer = bundle.window, bundle.offer
    require(window.id == expected_window_id, "UNAPPROVED_REPLACEMENT_WINDOW")
    pin_pairs = ((bundle.participant, offer.participant_key), (bundle.workflow, offer.workflow_key))
    for declaration, pin in pin_pairs:
        require(declaration.issuer == pin.issuer, "STANDBY_ROLE_MISMATCH")
        require(verify(declaration, StandbyOffer, Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin.public_key))) ==
                offer, "STANDBY_OFFER_MISMATCH")
    maximum = offer.reservation_micros + offer.work_micros
    require(maximum <= window.standby_budget_micros, "STANDBY_BUDGET_EXCEEDED")
    claims = []
    for declaration in bundle.approvals:
        require(declaration.issuer in parent.notaries, "UNAUTHORIZED_REPLACEMENT_NOTARY")
        claims.append(parent.verify(declaration, ReplacementClaim))
    claim = claims[0]
    require(all(item == claim for item in claims) and (claim.window_id, claim.offer_id) == (window.id, offer.id),
            "REPLACEMENT_NOTARY_DISAGREEMENT")
    require(offer.valid_from <= claim.certified_at < window.frozen_at and window.reveal_close <= offer.reserved_until,
            "STANDBY_RESERVATION_NOT_LIVE")
    if claim.withdrawal_id:
        require(len(bundle.withdrawals) == 1 and bundle.withdrawals[0].id == claim.withdrawal_id,
                "MISSING_CERTIFIED_WITHDRAWAL")
        departing = parent.seat(claim.departing_seat)
        withdrawal = parent.verify(bundle.withdrawals[0], Withdrawal, departing.participant)
        require((withdrawal.window_id, withdrawal.seat_id) == (window.id, departing.seat_id)
                and withdrawal.observed_at <= claim.certified_at, "WRONG_SEAT_WITHDRAWAL")
    else:
        require(not bundle.withdrawals and window.readiness_deadline <= claim.certified_at,
                "READINESS_DEADLINE_NOT_MISSED")
    child = shadow_child(parent, window, offer, claim.departing_seat)
    require(child.id == claim.child_policy_id == expected_child_id, "UNAPPROVED_REPLACEMENT_POLICY")
    opened = child.intent(intent)
    core = opened.core
    require((core.round_id, core.frozen_at, core.reveal_close, build_key(child, opened)) ==
            (window.round_id, window.frozen_at, window.reveal_close, window.build_key)
            and intent.id == claim.intent_id, "WRONG_REPLACEMENT_INTENT")
    return ShadowReplacement(claim, child, offer.id, maximum, intent.id)
