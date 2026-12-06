from __future__ import annotations

from dataclasses import asdict, dataclass

from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from .wire import Message, ProtocolError, digest, framed_hash, identifier, require, timestamp


@dataclass(frozen=True, slots=True)
class SubnetInstance:
    genesis: str
    netuid: int
    registration: str

    def __post_init__(self) -> None:
        digest(self.genesis)
        require(type(self.netuid) is int and 0 <= self.netuid <= 65_535, "BAD_NETUID")
        digest(self.registration)


@dataclass(frozen=True, slots=True)
class WheelTarget:
    package: str
    version: str
    filename: str
    platform: str

    def __post_init__(self) -> None:
        identifier(self.package)
        identifier(self.platform)
        require(self.filename.isascii() and len(self.filename) <= 255
                and not any(character in self.filename for character in "/\\\x00"), "BAD_WHEEL")
        try:
            name, version, _, tags = parse_wheel_filename(self.filename)
            require(self.package == name == canonicalize_name(self.package)
                    and self.version == str(Version(self.version)) == str(version), "WRONG_WHEEL_TARGET")
        except (InvalidWheelFilename, InvalidVersion) as error:
            raise ProtocolError("BAD_WHEEL") from error
        require(all(tag.platform == "any" and tag.abi == "none" for tag in tags), "UNSUPPORTED_WHEEL")


@dataclass(frozen=True, slots=True)
class ReleaseCore:
    round_id: str
    subnet: SubnetInstance
    publisher: str
    policy_version: int
    policy_digest: str
    source_revision: str
    source_bundle: str
    recipe: str
    build_inputs: str
    toolchain: str
    target: WheelTarget
    roster_id: str
    frozen_at: int
    commit_close: int
    reveal_close: int
    expires_at: int

    def __post_init__(self) -> None:
        identifier(self.round_id)
        identifier(self.publisher)
        identifier(self.source_revision)
        require(type(self.policy_version) is int and 0 < self.policy_version <= 2**53 - 1, "BAD_POLICY_VERSION")
        for value in (self.policy_digest, self.source_bundle, self.recipe, self.build_inputs, self.toolchain,
                      self.roster_id):
            digest(value)
        for value in (self.frozen_at, self.commit_close, self.reveal_close, self.expires_at):
            timestamp(value)
        require(self.frozen_at < self.commit_close < self.reveal_close < self.expires_at, "BAD_DEADLINES")

    @property
    def id(self) -> str:
        return framed_hash("intent-core", asdict(self))


@dataclass(frozen=True, slots=True)
class ReleaseIntent(Message):
    wire_type = "mona/release-intent"
    core: ReleaseCore
    candidate_commitment: str

    def __post_init__(self) -> None:
        digest(self.candidate_commitment)


@dataclass(frozen=True, slots=True)
class IncentiveIntent(ReleaseIntent):
    wire_type = "mona/incentive-release-intent"
    slot: int

    def __post_init__(self) -> None:
        ReleaseIntent.__post_init__(self)
        timestamp(self.slot)


@dataclass(frozen=True, slots=True)
class WitnessSeat:
    seat_id: str
    group: str
    participant: str
    workflow: str

    def __post_init__(self) -> None:
        for value in (self.seat_id, self.group, self.participant, self.workflow):
            identifier(value)
        require(self.participant != self.workflow, "SHARED_ROLE_KEY")


@dataclass(frozen=True, slots=True)
class CandidateOpening(Message):
    wire_type = "mona/candidate-opening"
    intent_id: str
    artifact_digest: str
    nonce: str

    def __post_init__(self) -> None:
        for value in (self.intent_id, self.artifact_digest, self.nonce):
            digest(value)


@dataclass(frozen=True, slots=True)
class WitnessCommit(Message):
    wire_type = "mona/witness-commit"
    intent_id: str
    seat_id: str
    commitment: str

    def __post_init__(self) -> None:
        digest(self.intent_id)
        identifier(self.seat_id)
        digest(self.commitment)


@dataclass(frozen=True, slots=True)
class WitnessReveal(Message):
    wire_type = "mona/witness-reveal"
    intent_id: str
    seat_id: str
    rebuild_digest: str
    nonce: str
    evidence_id: str

    def __post_init__(self) -> None:
        identifier(self.seat_id)
        for value in (self.intent_id, self.rebuild_digest, self.nonce, self.evidence_id):
            digest(value)


@dataclass(frozen=True, slots=True)
class BuildEvidence(Message):
    wire_type = "mona/build-evidence"
    intent_id: str
    builder: str
    source_bundle: str
    recipe: str
    build_inputs: str
    toolchain: str
    target: WheelTarget
    rebuild_digest: str
    expires_at: int

    def __post_init__(self) -> None:
        identifier(self.builder)
        for value in (self.intent_id, self.source_bundle, self.recipe, self.build_inputs, self.toolchain,
                      self.rebuild_digest):
            digest(value)
        timestamp(self.expires_at)


@dataclass(frozen=True, slots=True)
class ReferenceResult(Message):
    wire_type = "mona/reference-result"
    intent_id: str
    rebuild_digest: str
    evidence_id: str
    disputed: bool
    expires_at: int

    def __post_init__(self) -> None:
        for value in (self.intent_id, self.rebuild_digest, self.evidence_id):
            digest(value)
        require(type(self.disputed) is bool, "BAD_DISPUTE_FLAG")
        timestamp(self.expires_at)


@dataclass(frozen=True, slots=True)
class ReferenceChallenge(Message):
    wire_type = "mona/reference-challenge"
    intent_id: str
    seat_id: str
    reference_id: str
    reveal_id: str

    def __post_init__(self) -> None:
        identifier(self.seat_id)
        for value in (self.intent_id, self.reference_id, self.reveal_id):
            digest(value)


def candidate_commitment(core: ReleaseCore, artifact_digest: str, nonce: str) -> str:
    digest(artifact_digest)
    digest(nonce)
    return framed_hash("candidate-commitment", {"core_id": core.id, "digest": artifact_digest, "nonce": nonce})


def witness_commitment(intent_id: str, seat: WitnessSeat, rebuild_digest: str, nonce: str) -> str:
    for value in (intent_id, rebuild_digest, nonce):
        digest(value)
    return framed_hash("witness-commitment", {"intent_id": intent_id, "seat_id": seat.seat_id,
                                            "group": seat.group, "digest": rebuild_digest, "nonce": nonce})
