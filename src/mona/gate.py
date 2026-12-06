from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mona_subnet.authorization import Approval
from mona_subnet.trust import PinnedRoundTrust
from mona_subnet.chain import ChainUnavailable, SubnetBinding
from mona_subnet.verdict import Decision, Outcome, PlanBinding, PolicyAssessment, RevocationView, decide
from mona_subnet.wire import Envelope, ProtocolError, require, verify

from .models import DependencyPolicy, InstallPlan, PublisherPolicy, ReleasePassport
from .registry import AttestationUnavailable


@dataclass(frozen=True, slots=True)
class Authority:
    issuer: str
    key: Ed25519PublicKey

    def verify[Record](self, envelope: Envelope, schema: type[Record]) -> Record:
        require(envelope.issuer == self.issuer, "UNAUTHORIZED_ISSUER")
        return verify(envelope, schema, self.key)


@dataclass(frozen=True, slots=True)
class Evidence:
    intent: Envelope
    policy: Envelope
    passport: Envelope | None
    report: Envelope | None


@dataclass(frozen=True, slots=True)
class Gate:
    profile: str
    authority: Authority
    trust: PinnedRoundTrust
    chain: Callable[[str, int], SubnetBinding] | None = None
    verify_registry: Callable[[DependencyPolicy], None] | None = None
    authorize_report: Callable[[Envelope, Envelope, int], Approval] | None = None
    alternate_report_keys: Mapping[str, Ed25519PublicKey] | None = None

    def policy(self, evidence: Evidence) -> PublisherPolicy:
        policy = self.authority.verify(evidence.policy, PublisherPolicy)
        core = self.trust.intent(evidence.intent).core
        require(policy.publisher == core.publisher and policy.profile == self.profile, "WRONG_PUBLISHER_POLICY")
        require(core.policy_digest == evidence.policy.id and core.policy_version == policy.version,
                "POLICY_INTENT_MISMATCH")
        return policy

    def check(self, plan: InstallPlan, evidence: Evidence, revocations: RevocationView, *, now: int) -> Decision:
        core = self.trust.core
        decision = Decision(plan.id, Outcome.HOLD, "ACTIVE_REVOCATION", core.policy_version, revocations.version,
                            evidence.report.id if evidence.report else None, now, None)
        if any(item.sha256 in revocations.active_digests for item in plan.artifacts):
            return decision
        try:
            policy = self.policy(evidence)
            require(policy.registry == plan.app.registry and policy.application == plan.application
                    and policy.adapter_digest == plan.adapter_digest, "PLAN_OUTSIDE_POLICY")
            require(tuple(item for item in plan.artifacts if item != plan.app)
                    == tuple(pin.artifact for pin in policy.dependencies), "DEPENDENCY_POLICY_MISMATCH")
            if evidence.passport is None:
                return replace(decision, outcome=Outcome.UNKNOWN, reason="PASSPORT_MISSING")
            passport = self.trust.verify(evidence.passport, ReleasePassport, issuer=policy.publisher)
            require((passport.intent_id, passport.policy_id, passport.plan_id, passport.artifact_digest)
                    == (evidence.intent.id, evidence.policy.id, plan.id, plan.app.sha256), "PASSPORT_BINDING_MISMATCH")
        except ProtocolError as error:
            return replace(decision, reason=str(error))
        for pin in policy.dependencies:
            if pin.attest_required:
                if self.verify_registry is None:
                    return replace(decision, outcome=Outcome.UNKNOWN, reason="REGISTRY_ATTESTATION_UNVERIFIED")
                try:
                    self.verify_registry(pin)
                except AttestationUnavailable as error:
                    return replace(decision, outcome=Outcome.UNKNOWN, reason=str(error))
                except ProtocolError as error:
                    return replace(decision, reason=str(error))
        expiry = min(policy.expires_at, passport.expires_at)
        checked = None
        if self.chain is not None:
            try:
                checked = self.chain(evidence.policy.id, now)
            except ChainUnavailable as error:
                return replace(decision, outcome=Outcome.UNKNOWN, reason=str(error))
            except ProtocolError as error:
                return replace(decision, reason=str(error))
            expiry = min(expiry, checked.expires_at)
        binding = PlanBinding(plan.id, evidence.intent.id, plan.app.target, plan.app.sha256)
        assessment = PolicyAssessment(binding, evidence.policy.id, expiry, Outcome.ALLOW)
        decision = decide(binding, assessment, revocations, self.trust, evidence.intent, evidence.report, now=now,
                          authorize=self.authorize_report, alternate_keys=self.alternate_report_keys)
        if checked and self.authorize_report is None:
            return replace(decision, authority_mode="CHAIN_VERIFIED", chain_block=checked.head.block)
        return decision
