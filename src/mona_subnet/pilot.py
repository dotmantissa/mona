from __future__ import annotations

from dataclasses import asdict, dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .shared_receipts import KeyPin, SharedPolicy, SharedReceipt, verify_receipt
from .wire import Envelope, Message, ProtocolError, digest, framed_hash, identifier, require, timestamp, verify


COST_CATEGORIES = ("audit_signing", "compute", "egress_retention", "reserved_capacity", "support")


@dataclass(frozen=True, slots=True)
class PilotRelease:
    receipt_id: str
    build_key: str

    def __post_init__(self) -> None:
        digest(self.receipt_id)
        digest(self.build_key)


@dataclass(frozen=True, slots=True)
class PilotTerms:
    policy_id: str
    deal_id: str
    fleets: tuple[KeyPin, ...]
    reviewer: KeyPin
    payer: str
    fee_usd_micros: int
    starts_at: int
    closes_at: int

    def __post_init__(self) -> None:
        digest(self.policy_id)
        identifier(self.deal_id)
        for value in (self.fee_usd_micros, self.starts_at, self.closes_at):
            timestamp(value)
        require(self.fee_usd_micros > 0 and self.starts_at < self.closes_at, "INVALID_PILOT_TERMS")
        aliases = tuple(fleet.issuer for fleet in self.fleets)
        pins = (*self.fleets, self.reviewer)
        require(len(aliases) == len(set(aliases)) == 2 and aliases == tuple(sorted(aliases)) and self.payer in aliases
                and self.reviewer.issuer not in aliases and len({pin.public_key for pin in pins}) == 3,
                "PILOT_REQUIRES_DISTINCT_FLEETS_AND_REVIEWER")

    @property
    def id(self) -> str:
        return framed_hash("pilot-terms", asdict(self))


@dataclass(frozen=True, slots=True)
class PilotRun(Message):
    wire_type = "mona/pilot-run"
    terms_id: str
    receipt_id: str
    wheel_digest: str
    run_id: str
    observed_at: int
    elapsed_ms: int
    mode: str
    outcome: str

    def __post_init__(self) -> None:
        for value in (self.terms_id, self.receipt_id, self.wheel_digest, self.run_id):
            digest(value)
        timestamp(self.observed_at)
        timestamp(self.elapsed_ms)
        require(self.mode in ("shadow", "staging", "production") and self.outcome in ("ALLOW", "HOLD", "UNKNOWN"),
                "INVALID_PILOT_RUN")


@dataclass(frozen=True, slots=True)
class PilotCost:
    category: str
    usd_micros: int
    record_id: str

    def __post_init__(self) -> None:
        timestamp(self.usd_micros)
        digest(self.record_id)


@dataclass(frozen=True, slots=True)
class PilotFinance(Message):
    wire_type = "mona/pilot-finance"
    terms_id: str
    reviewed_at: int
    order_id: str
    invoice_id: str
    settlement_id: str
    settled_usd_micros: int
    refunded_usd_micros: int
    costs: tuple[PilotCost, ...]

    def __post_init__(self) -> None:
        for reference in (self.terms_id, self.order_id, self.invoice_id, self.settlement_id):
            digest(reference)
        for amount in (self.reviewed_at, self.settled_usd_micros, self.refunded_usd_micros):
            timestamp(amount)
        require(self.refunded_usd_micros <= self.settled_usd_micros, "INVALID_PILOT_REFUND")
        require(tuple(cost.category for cost in self.costs) == COST_CATEGORIES, "INCOMPLETE_OR_UNSORTED_PILOT_COSTS")


def pilot_receipt_id(receipt: SharedReceipt) -> str:
    return framed_hash("pilot-release-receipt", asdict(receipt))


def replay_pilot(terms: PilotTerms, policy: SharedPolicy, releases: tuple[PilotRelease, ...], receipts: tuple[SharedReceipt, ...],
                 runs: tuple[Envelope, ...], finance: Envelope | None, *, expected_terms_id: str, now: int) -> dict:
    require(terms.id == expected_terms_id and terms.policy_id == policy.id, "UNAPPROVED_PILOT_TERMS")
    require(all(pin.public_key not in {key.public_key for key in policy.keys}
                and pin.issuer not in {key.issuer for key in policy.keys} for pin in (*terms.fleets, terms.reviewer)),
            "PILOT_SIGNERS_OVERLAP_PROTOCOL")
    require(len(receipts) == 2 and len(runs) <= 4, "PILOT_EVIDENCE_COUNT_MISMATCH")
    require(len(releases) == len({item.receipt_id for item in releases})
            == len({item.build_key for item in releases}) == 2, "PILOT_REQUIRES_TWO_DISTINCT_RELEASES")
    proofs = {pilot_receipt_id(receipt): receipt for receipt in receipts}
    approved = {release.receipt_id: release.build_key for release in releases}
    require(proofs.keys() == approved.keys(), "FOREIGN_PILOT_RECEIPT")
    for receipt_id, receipt in proofs.items():
        closed = receipt.transcript.evaluated_at
        observation = verify_receipt(policy, receipt, expected_build_key=approved[receipt_id], now=closed)
        require(terms.starts_at <= closed <= min(now, terms.closes_at) and observation.status == "MATCH",
                "PILOT_RECEIPT_OUTSIDE_DELIVERY_WINDOW")
    pins = {key.issuer: Ed25519PublicKey.from_public_bytes(bytes.fromhex(key.public_key)) for key in terms.fleets}
    seen: set[tuple[str, str]] = set()
    run_ids: set[str] = set()
    observations = []
    last_run = terms.starts_at
    for envelope in sorted(runs, key=lambda item: (item.issuer, item.id)):
        key = pins.get(envelope.issuer)
        if key is None:
            raise ProtocolError("UNENROLLED_PILOT_FLEET")
        run = verify(envelope, PilotRun, key)
        pair = (envelope.issuer, run.receipt_id)
        require(run.terms_id == terms.id and run.receipt_id in approved and pair not in seen and run.run_id not in run_ids
                and terms.starts_at <= run.observed_at <= min(now, terms.closes_at), "FOREIGN_OR_DUPLICATE_PILOT_RUN")
        receipt = proofs[run.receipt_id]
        require(run.observed_at >= receipt.transcript.evaluated_at, "PILOT_RUN_BEFORE_RECEIPT")
        if run.outcome == "ALLOW":
            proof = verify_receipt(policy, receipt, expected_build_key=approved[run.receipt_id], now=run.observed_at)
            require(proof.status == "MATCH" and proof.verified_digest == run.wheel_digest, "PILOT_ALLOW_DOES_NOT_MATCH_RECEIPT")
        seen.add(pair)
        run_ids.add(run.run_id)
        observations.append({"fleet": envelope.issuer, **asdict(run)})
        last_run = max(last_run, run.observed_at)
    repeat = len(observations) == 4 and all(item["outcome"] == "ALLOW" for item in observations)
    net = costs = margin = None
    if finance is not None:
        require(finance.issuer == terms.reviewer.issuer, "UNENROLLED_PILOT_REVIEWER")
        reviewer = Ed25519PublicKey.from_public_bytes(bytes.fromhex(terms.reviewer.public_key))
        finance_body = verify(finance, PilotFinance, reviewer)
        require(finance_body.terms_id == terms.id and max(last_run, terms.closes_at) <= finance_body.reviewed_at <= now,
                "PILOT_FINANCE_NOT_RECONCILED_AFTER_WINDOW")
        net = finance_body.settled_usd_micros - finance_body.refunded_usd_micros
        costs = sum(item.usd_micros for item in finance_body.costs)
        margin = net - costs
    return {"source": "SIGNED_PILOT_REPLAY", "terms_id": terms.id, "payer": terms.payer, "observations": observations,
            "repeat_delivery_attested": repeat, "finance_attested": finance is not None,
            "paid_repeat_attested": repeat and net is not None and net >= terms.fee_usd_micros,
            "net_revenue_usd_micros": net, "cost_usd_micros": costs, "contribution_usd_micros": margin,
            "identity_and_settlement_independently_verified": False}
