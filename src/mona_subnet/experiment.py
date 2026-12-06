from __future__ import annotations

from dataclasses import asdict, dataclass
from statistics import median

from .wire import digest, framed_hash, identifier, require, timestamp


@dataclass(frozen=True, slots=True)
class Case:
    id: str
    inputs: str
    fault: str
    allowed_digest: str

    def __post_init__(self) -> None:
        identifier(self.id)
        identifier(self.fault)
        digest(self.inputs)
        if self.allowed_digest:
            digest(self.allowed_digest)


@dataclass(frozen=True, slots=True)
class Design:
    groups: tuple[str, ...]
    assignment_limit: int
    quorum: int
    cost_limit: int
    deadline_ms: int
    minimum_cases: int
    required_gain_bps: int
    cases: tuple[Case, ...]

    def __post_init__(self) -> None:
        for value in self.groups:
            identifier(value)
        require(self.groups == tuple(sorted(set(self.groups))) and 0 < self.quorum <= self.assignment_limit <= len(self.groups),
                "INVALID_STUDY_GROUP_BUDGET")
        ids = tuple(case.id for case in self.cases)
        require(len(ids) == len(set(ids)), "DUPLICATE_STUDY_CASE")
        for value in (self.cost_limit, self.deadline_ms, self.minimum_cases, self.required_gain_bps):
            timestamp(value)
        require(min(self.cost_limit, self.deadline_ms, self.minimum_cases, self.required_gain_bps) > 0
                and self.required_gain_bps <= 10_000, "INVALID_STUDY_THRESHOLDS")

    @property
    def id(self) -> str:
        return framed_hash("comparison-design", asdict(self))


@dataclass(frozen=True, slots=True)
class Trial:
    case_id: str
    inputs: str
    arm: str
    assignments: tuple[str, ...]
    matched: tuple[str, ...]
    supported: bool
    quorum_ms: int
    approved_digest: str
    builder_cost: int
    reference_cost: int
    validation_cost: int
    enrollment_ms: int
    evidence_id: str

    def __post_init__(self) -> None:
        identifier(self.case_id)
        digest(self.inputs)
        digest(self.evidence_id)
        require(self.arm in {"network", "centralized"}, "INVALID_STUDY_ARM")
        for group in (*self.assignments, *self.matched):
            identifier(group)
        for value in (self.quorum_ms, self.builder_cost, self.reference_cost, self.validation_cost, self.enrollment_ms):
            timestamp(value)
        if self.approved_digest:
            digest(self.approved_digest)

    @property
    def cost(self) -> int:
        return self.builder_cost + self.reference_cost + self.validation_cost


@dataclass(frozen=True, slots=True)
class Study:
    design: Design
    trials: tuple[Trial, ...]


def compare(study: Study) -> dict:
    design = study.design
    cases = {case.id: case for case in design.cases}
    observed = {}
    for trial in study.trials:
        identity = (trial.case_id, trial.arm)
        require(identity not in observed and trial.case_id in cases and trial.inputs == cases[trial.case_id].inputs,
                "UNMATCHED_STUDY_INPUT")
        require(len(set(trial.assignments)) == len(trial.assignments) <= design.assignment_limit
                and set(trial.assignments) <= set(design.groups), "UNMATCHED_ASSIGNMENT_BUDGET")
        require(len(set(trial.matched)) == len(trial.matched) and set(trial.matched) <= set(trial.assignments)
                and bool(trial.quorum_ms) == (len(trial.matched) >= design.quorum), "BAD_STUDY_QUORUM")
        require(trial.supported or not (trial.assignments or trial.matched or trial.approved_digest),
                "INVALID_UNSUPPORTED_TRIAL")
        require(trial.cost <= design.cost_limit, "STUDY_COST_LIMIT_EXCEEDED")
        observed[identity] = trial
    arms = ("network", "centralized")
    require(len(observed) == len(cases) * len(arms), "INCOMPLETE_STUDY_PAIRS")
    metrics = {}
    paired_supported = {case for case in cases if all(observed[case, arm].supported for arm in arms)}
    for arm in arms:
        trials = [item for item in study.trials if item.arm == arm]
        acceptable = [trial for trial in trials if trial.case_id in paired_supported
                      and 0 < trial.quorum_ms <= design.deadline_ms
                      and trial.approved_digest == cases[trial.case_id].allowed_digest]
        false_allows = sum(bool(trial.approved_digest) and (
            trial.approved_digest != cases[trial.case_id].allowed_digest
            or not 0 < trial.quorum_ms <= design.deadline_ms) for trial in trials)
        costs = sum(trial.cost for trial in trials)
        metrics[arm] = {"supported": sum(trial.supported for trial in trials), "timely_valid_quorums": len(acceptable),
                        "missing_or_late_quorums": sum(trial.supported and not 0 < trial.quorum_ms <= design.deadline_ms
                                                      for trial in trials),
                        "false_approvals": false_allows, "total_cost": costs,
                        "cost_per_valid_quorum": costs / len(acceptable) if acceptable else None,
                        "median_quorum_ms": median(item.quorum_ms for item in acceptable) if acceptable else None,
                        "enrollment_ms": sum(item.enrollment_ms for item in trials)}
    gain = metrics["network"]["timely_valid_quorums"] - metrics["centralized"]["timely_valid_quorums"]
    threshold_met = len(paired_supported) >= design.minimum_cases and metrics["network"]["false_approvals"] == 0 and (
        gain * 10_000 >= design.required_gain_bps * len(paired_supported))
    return {"design_id": design.id, "pairs": len(cases), "paired_supported": len(paired_supported),
            "threshold_met": threshold_met, "arms": metrics}
