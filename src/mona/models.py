from __future__ import annotations

from dataclasses import asdict, dataclass
import re

from mona_subnet.protocol import WheelTarget
from mona_subnet.wire import Message, digest, framed_hash, identifier, require, timestamp


@dataclass(frozen=True, slots=True)
class Artifact:
    registry: str
    target: WheelTarget
    sha256: str

    def __post_init__(self) -> None:
        identifier(self.registry)
        digest(self.sha256)
        require(self.target.platform == "linux-x86_64", "UNSUPPORTED_PLATFORM")


@dataclass(frozen=True, slots=True)
class InstallPlan:
    version: int
    application: str
    artifacts: tuple[Artifact, ...]
    entrypoint: str
    adapter_digest: str

    def __post_init__(self) -> None:
        require(type(self.version) is int and self.version == 1, "UNSUPPORTED_LOCK_VERSION")
        packages = tuple(artifact.target.package for artifact in self.artifacts)
        require(packages == tuple(sorted(set(packages))) and self.application in packages, "INVALID_LOCK_CLOSURE")
        require(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*(\.[A-Za-z_][A-Za-z_0-9]*)*", self.entrypoint) is not None,
                "UNSUPPORTED_ENTRYPOINT")
        digest(self.adapter_digest)

    @property
    def app(self) -> Artifact:
        return next(artifact for artifact in self.artifacts if artifact.target.package == self.application)

    @property
    def id(self) -> str:
        return framed_hash("install-plan", asdict(self))


@dataclass(frozen=True, slots=True)
class DependencyPolicy:
    artifact: Artifact
    attest_required: bool
    repository: str = ""
    workflow: str = ""
    environment: str = ""

    def __post_init__(self) -> None:
        if self.attest_required:
            require(self.artifact.registry == "pypi" and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
                    self.repository) is not None and re.fullmatch(r"[A-Za-z0-9_.-]+\.ya?ml", self.workflow) is not None,
                    "UNSUPPORTED_REGISTRY_PUBLISHER")
        else:
            require(not any((self.repository, self.workflow, self.environment)), "UNEXPECTED_REGISTRY_PUBLISHER")


@dataclass(frozen=True, slots=True)
class PublisherPolicy(Message):
    wire_type = "mona/publisher-policy"
    profile: str
    version: int
    publisher: str
    registry: str
    application: str
    adapter_digest: str
    dependencies: tuple[DependencyPolicy, ...]
    expires_at: int

    def __post_init__(self) -> None:
        for value in (self.profile, self.publisher, self.registry, self.application):
            identifier(value)
        timestamp(self.version)
        require(self.version > 0, "BAD_POLICY_VERSION")
        digest(self.adapter_digest)
        timestamp(self.expires_at)
        packages = tuple(pin.artifact.target.package for pin in self.dependencies)
        require(packages == tuple(sorted(set(packages))) and self.application not in packages,
                "INVALID_DEPENDENCY_POLICY")


@dataclass(frozen=True, slots=True)
class ReleasePassport(Message):
    wire_type = "mona/release-passport"
    intent_id: str
    policy_id: str
    plan_id: str
    artifact_digest: str
    expires_at: int

    def __post_init__(self) -> None:
        for value in (self.intent_id, self.policy_id, self.plan_id, self.artifact_digest):
            digest(value)
        timestamp(self.expires_at)
