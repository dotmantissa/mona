from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from fractions import Fraction

from .shared_receipts import SharedPolicy, SharedReceipt, verify_receipt
from .wire import digest, framed_hash, identifier, require, timestamp


@dataclass(frozen=True, slots=True)
class Assignment:
    build_key: str
    intent_id: str
    publisher: str
    epoch: int
    deadline: int
    kind: str
    unit_price: int
    audit_commitment: str

    def __post_init__(self) -> None:
        digest(self.build_key)
        digest(self.intent_id)
        identifier(self.publisher)
        for value in (self.epoch, self.deadline, self.unit_price):
            timestamp(value)
        require(self.unit_price > 0 and self.kind in ("live", "audit"), "INVALID_CAPACITY_ASSIGNMENT")
        if self.kind == "audit":
            digest(self.audit_commitment)
        else:
            require(not self.audit_commitment, "UNEXPECTED_AUDIT_COMMITMENT")


@dataclass(frozen=True, slots=True)
class CapacityPlan:
    policy_id: str
    epoch_budget: int
    publisher_quota: int
    assignments: tuple[Assignment, ...]

    def __post_init__(self) -> None:
        digest(self.policy_id)
        timestamp(self.epoch_budget)
        timestamp(self.publisher_quota)
        require(self.epoch_budget > 0 and self.publisher_quota > 0 and 0 < len(self.assignments) <= 256,
                "INVALID_CAPACITY_PLAN")
        order = tuple((job.epoch, job.deadline, job.build_key) for job in self.assignments)
        require(order == tuple(sorted(order)), "UNSORTED_CAPACITY_ASSIGNMENTS")
        keys = {job.build_key for job in self.assignments}
        intents = {job.intent_id for job in self.assignments}
        require(len(keys) == len(intents) == len(self.assignments), "DUPLICATE_CAPACITY_ASSIGNMENT")
        spend: Counter[int] = Counter()
        quotas: Counter[tuple[int, str]] = Counter()
        for job in self.assignments:
            spend[job.epoch] += 5 * job.unit_price
            quotas[job.epoch, job.publisher] += 1
        require(max(spend.values()) <= self.epoch_budget, "CAPACITY_BUDGET_EXCEEDED")
        require(max(quotas.values()) <= self.publisher_quota, "PUBLISHER_CAPACITY_QUOTA_EXCEEDED")

    @property
    def id(self) -> str:
        return framed_hash("capacity-plan", asdict(self))


@dataclass(frozen=True, slots=True)
class CapacityProof:
    build_key: str
    receipt: SharedReceipt
    audit_nonce: str

    def __post_init__(self) -> None:
        digest(self.build_key)
        if self.audit_nonce:
            digest(self.audit_nonce)


def audit_seal(build_key: str, output: str, nonce: str) -> str:
    for value in (build_key, output, nonce):
        digest(value)
    return framed_hash("capacity-audit", [build_key, output, nonce])


@dataclass(frozen=True, slots=True)
class GroupCapacity:
    group: str
    live_assigned: int
    live_delivered: int
    audit_assigned: int
    audit_delivered: int
    history_samples: int
    score: int


@dataclass(frozen=True, slots=True)
class Payable:
    id: str
    build_key: str
    group: str
    units: int


@dataclass(frozen=True, slots=True)
class CapacityReceipt:
    plan_id: str
    proofs_id: str
    epoch: int
    closed_at: int
    reserved_units: int
    delivered_units: int
    groups: tuple[GroupCapacity, ...]
    payables: tuple[Payable, ...]

    @property
    def id(self) -> str:
        return framed_hash("capacity-receipt", asdict(self))


def settle_capacity(policy: SharedPolicy, plan: CapacityPlan, proofs: tuple[CapacityProof, ...], *,
                    expected_plan_id: str, expected_proofs_id: str, epoch: int, now: int) -> CapacityReceipt:
    timestamp(epoch)
    timestamp(now)
    require(plan.id == expected_plan_id and plan.policy_id == policy.id, "UNAPPROVED_CAPACITY_PLAN")
    eligible = {job.build_key: job for job in plan.assignments if job.epoch <= epoch}
    require(all(job.publisher == policy.publisher and job.deadline <= now for job in eligible.values()),
            "UNFINALIZED_OR_FOREIGN_CAPACITY_ASSIGNMENT")
    proof_by_key = {proof.build_key: proof for proof in proofs}
    require(len(proof_by_key) == len(proofs) and proof_by_key.keys() <= eligible.keys(), "UNASSIGNED_OR_DUPLICATE_PROOF")
    proofs_id = capacity_proofs_id(proofs)
    require(proofs_id == expected_proofs_id, "UNAPPROVED_CAPACITY_PROOFS")
    history: dict[str, list[bool]] = defaultdict(list)
    counts: Counter[tuple[str, str, str]] = Counter()
    payables = []
    groups = sorted(seat.group for seat in policy.seats)
    reserved = 0
    for key, job in eligible.items():
        proof = proof_by_key.get(key)
        delivered: tuple[str, ...] = ()
        if proof is not None:
            transcript = proof.receipt.transcript
            require(transcript.intent.id == job.intent_id and transcript.evaluated_at == job.deadline,
                    "CAPACITY_PROOF_OUTSIDE_ASSIGNMENT")
            evaluation = verify_receipt(policy, proof.receipt, expected_build_key=key, now=job.deadline)
            if job.kind == "audit":
                require(bool(proof.audit_nonce), "MISSING_AUDIT_OPENING")
                if (evaluation.verified_digest and audit_seal(key, evaluation.verified_digest, proof.audit_nonce)
                        == job.audit_commitment):
                    delivered = evaluation.supporting_groups
            else:
                require(not proof.audit_nonce, "UNEXPECTED_AUDIT_OPENING")
                delivered = evaluation.supporting_groups
        if job.epoch == epoch:
            reserved += 5 * job.unit_price
        for group in groups:
            if job.epoch < epoch:
                history[group].append(group in delivered)
            else:
                counts[group, job.kind, "assigned"] += 1
                if group in delivered:
                    counts[group, job.kind, "delivered"] += 1
                    payment_id = framed_hash("capacity-payable", [policy.pin(policy.publisher), key, group])
                    payables.append(Payable(payment_id, key, group, job.unit_price))
    require(reserved > 0, "CAPACITY_EPOCH_NOT_FOUND")
    scores = []
    for group in groups:
        past = history[group][-16:]
        live, good_live = (counts[group, "live", field] for field in ("assigned", "delivered"))
        audit, good_audit = (counts[group, "audit", field] for field in ("assigned", "delivered"))
        score = 0
        if good_live and audit and past:
            reliability = Fraction(4, 5) + Fraction(sum(past), 5 * len(past))
            score = int(1_000_000 * reliability * (Fraction(4 * good_live, 5 * live) + Fraction(good_audit, 5 * audit)))
        scores.append(GroupCapacity(group, live, good_live, audit, good_audit, len(past), score))
    closed_at = max(job.deadline for job in eligible.values() if job.epoch == epoch)
    return CapacityReceipt(plan.id, proofs_id, epoch, closed_at, reserved, sum(item.units for item in payables),
                           tuple(scores), tuple(payables))


def capacity_proofs_id(proofs: tuple[CapacityProof, ...]) -> str:
    return framed_hash("capacity-proofs", tuple(asdict(proof) for proof in sorted(proofs, key=lambda item: item.build_key)))
