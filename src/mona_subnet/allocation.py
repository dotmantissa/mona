from __future__ import annotations

from dataclasses import asdict, dataclass

from .capacity import CapacityPlan, CapacityReceipt
from .protocol import ReleaseCore
from .wire import digest, framed_hash, identifier, require, timestamp


MODES = ("static", "performance")


@dataclass(frozen=True, slots=True)
class LaunchOrder:
    intent_id: str
    groups: tuple[str, ...]

    def __post_init__(self) -> None:
        digest(self.intent_id)
        for group in self.groups:
            identifier(group)
        require(len(self.groups) == len(set(self.groups)) == 5, "INVALID_LAUNCH_GROUPS")


@dataclass(frozen=True, slots=True)
class Allocation:
    plan_id: str
    history_id: str
    history_closed_at: int
    mode: str
    reserve_delay: int
    orders: tuple[LaunchOrder, ...]

    def __post_init__(self) -> None:
        digest(self.plan_id)
        digest(self.history_id)
        timestamp(self.history_closed_at)
        require(self.mode in MODES and 0 < self.reserve_delay <= 300, "INVALID_ALLOCATION_MODE_OR_DELAY")
        intents = tuple(order.intent_id for order in self.orders)
        require(0 < len(intents) <= 256 and intents == tuple(sorted(set(intents))), "INVALID_ALLOCATION_ORDERS")

    @property
    def id(self) -> str:
        return framed_hash("capacity-allocation", asdict(self))

    def start_at(self, plan: CapacityPlan, intent_id: str, core: ReleaseCore, group: str,
                 policy_groups: frozenset[str]) -> int:
        require(self.plan_id == plan.id and self.history_closed_at < core.frozen_at
                and core.frozen_at + self.reserve_delay < core.commit_close, "ALLOCATION_OUTSIDE_RELEASE_WINDOW")
        order = next((item for item in self.orders if item.intent_id == intent_id), None)
        require(order is not None and frozenset(order.groups) == policy_groups and group in policy_groups,
                "UNALLOCATED_WITNESS_GROUP")
        assert order is not None
        return core.frozen_at + (self.reserve_delay if group in order.groups[3:] else 0)


def allocate(target: CapacityPlan, history: CapacityReceipt, *, mode: str, reserve_delay: int) -> Allocation:
    require(all(job.epoch > history.epoch and job.deadline > history.closed_at for job in target.assignments),
            "ALLOCATION_HISTORY_NOT_PRIOR")
    scores = {group.group: group.score for group in history.groups}
    groups = tuple(sorted(scores))
    require(len(groups) == len(history.groups) == 5, "INVALID_ALLOCATION_HISTORY_GROUPS")
    orders = []
    for position, job in enumerate(target.assignments):
        offset = (job.epoch + position) % len(groups)
        rotation = groups[offset:] + groups[:offset]
        ranked = (tuple(sorted(rotation, key=lambda group: -scores[group]))
                  if mode == "performance" and job.kind == "live" else rotation)
        orders.append(LaunchOrder(job.intent_id, ranked))
    return Allocation(target.id, history.id, history.closed_at, mode, reserve_delay,
                      tuple(sorted(orders, key=lambda item: item.intent_id)))


@dataclass(frozen=True, slots=True)
class WorkerTiming:
    group: str
    elapsed_ms: int
    matched: bool

    def __post_init__(self) -> None:
        identifier(self.group)
        timestamp(self.elapsed_ms)


@dataclass(frozen=True, slots=True)
class TimingTrial:
    intent_id: str
    commit_window_ms: int
    workers: tuple[WorkerTiming, ...]

    def __post_init__(self) -> None:
        digest(self.intent_id)
        timestamp(self.commit_window_ms)
        require(len(self.workers) == len({worker.group for worker in self.workers}) == 5, "INVALID_TIMING_TRIAL_GROUPS")


def compare_allocation(target: CapacityPlan, history: CapacityReceipt, trials: tuple[TimingTrial, ...], *,
                       reserve_delay: int) -> dict:
    control = allocate(target, history, mode="static", reserve_delay=reserve_delay)
    ranked = allocate(target, history, mode="performance", reserve_delay=reserve_delay)
    arms = {arm.mode: {order.intent_id: order for order in arm.orders} for arm in (control, ranked)}
    live = {job.intent_id for job in target.assignments if job.kind == "live"}
    by_intent = {trial.intent_id: trial for trial in trials}
    require(bool(live) and by_intent.keys() == live and len(by_intent) == len(trials), "UNMATCHED_ALLOCATION_TRIALS")
    groups = {group.group for group in history.groups}
    outcomes = []
    wins = losses = ties = 0
    for intent_id, trial in sorted(by_intent.items()):
        require({worker.group for worker in trial.workers} == groups and 1000 * reserve_delay < trial.commit_window_ms,
                "ALLOCATION_TRIAL_CONTROLS_DIFFER")
        terminal = {}
        for mode, orders in arms.items():
            reserves = orders[intent_id].groups[3:]
            ready = sorted(worker.elapsed_ms + (1000 * reserve_delay if worker.group in reserves else 0)
                           for worker in trial.workers if worker.matched)
            terminal[mode] = ready[2] if len(ready) >= 3 and ready[2] < trial.commit_window_ms else None
        gain = int(terminal["performance"] is not None) - int(terminal["static"] is not None)
        wins += gain > 0
        losses += gain < 0
        ties += gain == 0
        outcomes.append({"intent_id": intent_id, "quorum_ready_ms": terminal, "timely_gain": gain})
    return {"evidence": "TIMING_MODEL_ONLY", "plan_id": target.id, "history_id": history.id,
            "allocation_ids": {control.mode: control.id, ranked.mode: ranked.id},
            "trace_id": framed_hash("allocation-timing-traces", [asdict(trial) for _, trial in sorted(by_intent.items())]),
            "reserved_units_per_arm": 5 * sum(job.unit_price for job in target.assignments),
            "wins": wins, "losses": losses, "ties": ties, "trials": outcomes}
