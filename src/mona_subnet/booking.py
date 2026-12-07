from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .capacity import Assignment, CapacityPlan
from .shared_receipts import KeyPin, SharedIntent, SharedPolicy, build_key
from .wire import Envelope, Message, ProtocolError, digest, framed_hash, require, timestamp, verify


def quote_id(quote: Assignment) -> str:
    return framed_hash("capacity-quote", asdict(quote))


@dataclass(frozen=True, slots=True)
class FleetDemand(Message):
    wire_type = "mona/capacity-demand"
    policy_id: str
    quote_id: str
    cutoff: int

    def __post_init__(self) -> None:
        digest(self.policy_id)
        digest(self.quote_id)
        timestamp(self.cutoff)


@dataclass(frozen=True, slots=True)
class BookingDecision:
    quote_id: str
    build_key: str
    epoch: int
    status: str
    fleets: tuple[str, ...]
    reserved_units: int


@dataclass(frozen=True, slots=True)
class EpochBooking:
    epoch: int
    booked_live_jobs: int
    booked_audit_jobs: int
    booked_fleet_requests: int
    coalesced_requests: int
    reserved_units: int
    duplicate_reservation_units: int


@dataclass(frozen=True, slots=True)
class Booking:
    input_id: str
    plan_id: str | None
    plan: CapacityPlan | None
    decisions: tuple[BookingDecision, ...]
    epochs: tuple[EpochBooking, ...]


def require_booked_intent(policy: SharedPolicy, plan: CapacityPlan, intent_id: str, release: SharedIntent) -> None:
    key = build_key(policy, release)
    match = (key, intent_id, release.core.publisher, release.core.reveal_close)
    require(plan.policy_id == policy.id and any(
        (job.build_key, job.intent_id, job.publisher, job.deadline) == match for job in plan.assignments
    ), "UNBOOKED_CAPACITY_INTENT")


def book_capacity(policy: SharedPolicy, quotes: tuple[Assignment, ...], fleets: tuple[KeyPin, ...],
                  requests: tuple[Envelope, ...], *, cutoff: int, now: int, epoch_budget: int,
                  publisher_quota: int) -> Booking:
    for value in (cutoff, now, epoch_budget, publisher_quota):
        timestamp(value)
    require(cutoff <= now and epoch_budget > 0 and publisher_quota > 0, "INVALID_BOOKING_LIMITS")
    require(0 < len(quotes) <= 256 and 0 < len(fleets) <= 64 and len(requests) <= 4096, "BOOKING_BOUNDS_EXCEEDED")
    require(len({quote.build_key for quote in quotes}) == len({quote.intent_id for quote in quotes}) == len(quotes),
            "DUPLICATE_BOOKING_QUOTE")
    require(all(quote.publisher == policy.publisher and quote.deadline > cutoff for quote in quotes),
            "FOREIGN_OR_CLOSED_BOOKING_QUOTE")
    pins = {fleet.issuer: fleet.public_key for fleet in fleets}
    require(len(pins) == len(fleets) and len(set(pins.values())) == len(fleets)
            and not pins.keys() & {pin.issuer for pin in policy.keys}
            and not set(pins.values()) & {pin.public_key for pin in policy.keys}, "CONFLICTING_FLEET_PINS")
    keys = {issuer: Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)) for issuer, key in pins.items()}
    ordered = sorted(quotes, key=lambda quote: (quote.epoch, quote.deadline, quote.build_key))
    catalog = {quote_id(quote): quote for quote in ordered}
    live_ids = {identifier for identifier, quote in catalog.items() if quote.kind == "live"}
    demand: dict[str, set[str]] = defaultdict(set)
    policy_id = policy.id
    for request in requests:
        key = keys.get(request.issuer)
        if key is None:
            raise ProtocolError("UNENROLLED_FLEET")
        signed = verify(request, FleetDemand, key)
        require(signed.policy_id == policy_id and signed.cutoff == cutoff and signed.quote_id in live_ids,
                "FLEET_DEMAND_OUTSIDE_BOOKING")
        demand[signed.quote_id].add(request.issuer)

    spend: Counter[int] = Counter()
    counts: Counter[int] = Counter()
    decisions = {}
    metrics: Counter[tuple[int, str]] = Counter()
    for identifier, quote in sorted(catalog.items(), key=lambda item: item[1].kind != "audit"):
        requested = tuple(sorted(demand[identifier]))
        price = len(policy.seats) * quote.unit_price
        epoch = quote.epoch
        if quote.kind == "live" and not requested:
            status = "NO_FLEET_DEMAND"
        elif counts[epoch] >= publisher_quota:
            status = "PUBLISHER_QUOTA"
        elif spend[epoch] + price > epoch_budget:
            status = "EPOCH_BUDGET"
        else:
            status = "BOOKED"
        require(quote.kind != "audit" or status == "BOOKED", "AUDIT_RESERVATION_EXCEEDS_LIMITS")
        reserved = price if status == "BOOKED" else 0
        if reserved:
            spend[epoch] += reserved
            counts[epoch] += 1
            metrics[epoch, quote.kind] += 1
            if requested:
                metrics[epoch, "booked_fleets"] += len(requested)
                metrics[epoch, "coalesced"] += len(requested) - 1
                metrics[epoch, "duplicate_units"] += (len(requested) - 1) * reserved
        decisions[identifier] = BookingDecision(identifier, quote.build_key, epoch, status, requested, reserved)
    approved = tuple(quote for identifier, quote in catalog.items() if decisions[identifier].status == "BOOKED")
    plan = CapacityPlan(policy_id, epoch_budget, publisher_quota, approved) if approved else None
    input_id = framed_hash("capacity-booking-input", {
        "policy_id": policy_id, "cutoff": cutoff, "epoch_budget": epoch_budget, "publisher_quota": publisher_quota,
        "quotes": list(catalog), "fleets": pins,
        "requests": sorted({request.id for request in requests}),
    })
    epochs = tuple(EpochBooking(epoch, metrics[epoch, "live"], metrics[epoch, "audit"], metrics[epoch, "booked_fleets"],
                                metrics[epoch, "coalesced"], spend[epoch], metrics[epoch, "duplicate_units"])
                   for epoch in sorted({quote.epoch for quote in quotes}))
    return Booking(input_id, plan.id if plan is not None else None, plan,
                   tuple(decisions[identifier] for identifier in catalog), epochs)
