from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from mona_subnet.scoring import verify_report
from mona_subnet.verdict import Decision, Outcome
from mona_subnet.wire import Envelope, ProtocolError, require

from .deployment import Adapter, Deployment, await_health, prepare_release, release_pointer, serialize, switch
from .gate import Evidence, Gate
from .models import InstallPlan
from .revocations import RevocationBundle, RevocationState
from .state import Entry, Observation, State, Status
from .wheels import inspect_plan, stage, staged_paths, wheel_paths


@dataclass(frozen=True, slots=True)
class Upgrade:
    decision: Decision
    observation: Observation | None = None


@dataclass(slots=True)
class Operator:
    gate: Gate
    state: State
    deployment: Deployment
    adapter: Adapter
    evidence: Callable[[], Evidence]
    feed: Callable[[], Envelope | None]
    clock: Callable[[], int]
    shared_check: Callable[[InstallPlan, Decision, int, bool], Decision] | None = None

    def refresh(self, *, persist: bool) -> RevocationState:
        current = self.state.revocations(self.gate.profile)
        try:
            signed = self.feed()
            if signed is None:
                return current
            bundle = self.gate.authority.verify(signed, RevocationBundle)
            return self.state.import_revocations(self.gate.profile, bundle, signed.id, self.clock(), persist=persist)
        except (ProtocolError, OSError):
            return replace(current, expires_at=0)

    def _decision(self, plan: InstallPlan, *, persist: bool) -> tuple[Decision, Evidence | None]:
        view = self.refresh(persist=persist).view(plan)
        if view.active_digests:
            return Decision(plan.id, Outcome.HOLD, "ACTIVE_REVOCATION", self.gate.trust.core.policy_version,
                            view.version, None, self.clock(), None), None
        try:
            evidence = self.evidence()
        except (ProtocolError, OSError) as error:
            reason = str(error) if isinstance(error, ProtocolError) else "EVIDENCE_UNAVAILABLE"
            outcome = Outcome.UNKNOWN if reason.endswith("_MISSING") or reason == "EVIDENCE_UNAVAILABLE" else Outcome.HOLD
            return Decision(plan.id, outcome, reason, self.gate.trust.core.policy_version, view.version, None,
                            self.clock(), None), None
        decision = self.gate.check(plan, evidence, view, now=self.clock())
        try:
            require(plan.adapter_digest == self.deployment.id, "WRONG_ADAPTER")
            policy = self.gate.policy(evidence)
            self.state.floor_policy(self.gate.profile, policy.version, evidence.policy.id, persist=persist)
        except ProtocolError as error:
            decision = replace(decision, outcome=Outcome.HOLD, reason=str(error), expires_at=None)
        if decision.outcome is Outcome.ALLOW and self.shared_check is not None:
            try:
                decision = self.shared_check(plan, decision, self.clock(), persist)
            except (ProtocolError, OSError) as error:
                reason = str(error) if isinstance(error, ProtocolError) else "SHARED_EVIDENCE_UNAVAILABLE"
                decision = replace(decision, outcome=Outcome.UNKNOWN, reason=reason, expires_at=None)
        if decision.outcome is Outcome.ALLOW and self.clock() >= decision.expires_at:
            decision = replace(decision, outcome=Outcome.UNKNOWN, reason="DECISION_EXPIRED_DURING_CHECK", expires_at=None)
        return decision, evidence

    @staticmethod
    def _refuse(decision: Decision, error: ProtocolError) -> Decision:
        reason = str(error)
        outcome = Outcome.UNKNOWN if reason in {
            "WHEEL_UNAVAILABLE", "WHEEL_READ_FAILED", "OFFLINE_INSTALL_FAILED", "RECONCILIATION_REQUIRED",
        } else Outcome.HOLD
        return replace(decision, outcome=outcome, reason=reason, expires_at=None)

    def check(self, plan: InstallPlan, source: Path) -> Decision:
        decision, _ = self._decision(plan, persist=False)
        if decision.outcome is Outcome.ALLOW:
            try:
                inspect_plan(plan, wheel_paths(plan, source))
            except ProtocolError as error:
                return self._refuse(decision, error)
            decision, _ = self._decision(plan, persist=False)
        return decision

    def upgrade(self, plan: InstallPlan, source: Path, *, health_wait: float = 15) -> Upgrade:
        if self.shared_check is None:
            preliminary = self.check(plan, source)
            if preliminary.outcome is not Outcome.ALLOW:
                return Upgrade(preliminary)
        root = Path(self.deployment.root)
        with serialize(root):
            self.state.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            decision, evidence = self._decision(plan, persist=True)
            if decision.outcome is not Outcome.ALLOW:
                return Upgrade(decision)
            assert evidence is not None and evidence.report is not None
            history = self.state.entries(self.gate.profile, self.deployment.alias)
            active = next((entry for entry in reversed(history) if entry.observation.status == Status.ACTIVE), None)
            if ((history and history[-1].observation.status == Status.PROMOTING)
                    or release_pointer(root) != (active.release if active else None)):
                return Upgrade(self._refuse(decision, ProtocolError("RECONCILIATION_REQUIRED")))
            if active and active.observation.plan_id == plan.id and self.adapter.healthy(active.release):
                return Upgrade(decision, active.observation)
            releases = root / "releases"
            releases.mkdir(mode=0o700, exist_ok=True)
            try:
                release = stage(plan, source, releases)
            except ProtocolError as error:
                return Upgrade(self._refuse(decision, error))
            prepare_release(release, plan.entrypoint)
            report = verify_report(self.gate.trust, evidence.intent, evidence.report)
            entry = Entry(release.name, Observation(self.gate.profile, self.deployment.alias, self.deployment.role, plan.id,
                                                    evidence.report.id, plan.artifacts, self.clock(), Status.STAGED.value,
                                                    active.observation.id if active else ""), report.accepted)
            self.state.append(entry)
            try:
                inspect_plan(plan, staged_paths(plan, release))
                final, refreshed = self._decision(plan, persist=True)
                if final.outcome is not Outcome.ALLOW or refreshed is None or refreshed.report != evidence.report:
                    self.state.append(entry.transition(Status.FAILED, self.clock()))
                    if final.outcome is Outcome.ALLOW:
                        final = replace(final, outcome=Outcome.UNKNOWN, reason="REPORT_CHANGED_DURING_STAGE", expires_at=None)
                    return Upgrade(final)
            except ProtocolError as error:
                self.state.append(entry.transition(Status.FAILED, self.clock()))
                return Upgrade(self._refuse(decision, error))
            self.state.append(entry.transition(Status.PROMOTING, self.clock()))
            if self.clock() >= final.expires_at:
                self.state.append(entry.transition(Status.FAILED, self.clock()))
                return Upgrade(replace(final, outcome=Outcome.UNKNOWN, reason="DECISION_EXPIRED_BEFORE_SWITCH", expires_at=None))
            try:
                switch(root, release.name)
                self.adapter.restart()
                healthy = await_health(self.adapter, release.name, health_wait)
            except (OSError, ProtocolError):
                healthy = False
            completed = entry.transition(Status.ACTIVE if healthy else Status.FAILED, self.clock())
            self.state.append(completed)
            if not healthy:
                final = replace(final, outcome=Outcome.UNKNOWN, reason="ACTIVATION_UNCONFIRMED", expires_at=None)
            return Upgrade(final, completed.observation)

    def reconcile(self) -> Observation | None:
        root = Path(self.deployment.root)
        with serialize(root):
            history = self.state.entries(self.gate.profile, self.deployment.alias)
            if not history or history[-1].observation.status not in {Status.PROMOTING, Status.FAILED}:
                return None
            entry = history[-1]
            pointer = release_pointer(root)
            if pointer == entry.release and self.adapter.healthy(entry.release):
                observed = entry.transition(Status.ACTIVE, self.clock())
            elif entry.observation.status == Status.PROMOTING and any(
                    item.release == pointer and item.observation.id == entry.observation.previous_active_id
                    and self.adapter.healthy(item.release) for item in history):
                observed = entry.transition(Status.FAILED, self.clock())
            elif entry.observation.status == Status.PROMOTING and pointer is None and not entry.observation.previous_active_id:
                observed = entry.transition(Status.FAILED, self.clock())
            else:
                return None
            self.state.append(observed)
            return observed.observation
