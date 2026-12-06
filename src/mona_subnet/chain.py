from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Protocol

from .protocol import SubnetInstance
from .scoring import QuorumReport
from .trust import PinnedRoundTrust
from .wire import Envelope, ProtocolError, canonical, digest, framed_hash, hex_bytes, identifier, require, timestamp

DEFAULTABLE_WEIGHT_PARAMETERS = frozenset({
    "MinAllowedWeights", "MaxWeightsLimit", "WeightsVersionKey", "CommitRevealWeightsEnabled",
})


class FinalizedReader(Protocol):
    def genesis(self) -> str: ...
    def finalized(self) -> str: ...
    def block_number(self, block: str) -> int: ...
    def value(self, pallet: str, item: str, keys: tuple, block: str) -> object | None: ...
    def verify_owner(self, account: str, payload: bytes, signature: str) -> bool: ...


class SubstrateReader:
    def __init__(self, url: str) -> None:
        from substrateinterface import SubstrateInterface

        require(url.startswith(("https://", "wss://")), "CHAIN_TLS_REQUIRED")
        self.rpc = SubstrateInterface(url=url, ss58_format=42, auto_reconnect=False,
                                      ws_options={"timeout": 10})

    def _rpc(self, method: str, params: list) -> object:
        response = self.rpc.rpc_request(method, params)
        require("result" in response, "CHAIN_RPC_ERROR")
        return response["result"]

    def genesis(self) -> str:
        return self._rpc("chain_getBlockHash", [0]).removeprefix("0x")

    def finalized(self) -> str:
        return self._rpc("chain_getFinalizedHead", []).removeprefix("0x")

    def block_number(self, block: str) -> int:
        header = self._rpc("chain_getHeader", [f"0x{block}"])
        return int(header["number"], 16)

    def value(self, pallet: str, item: str, keys: tuple, block: str) -> object | None:
        from substrateinterface.storage import StorageKey

        block_hash = f"0x{block}"
        self.rpc.init_runtime(block_hash=block_hash)
        storage = StorageKey.create_from_storage_function(pallet, item, list(keys), runtime_config=self.rpc.runtime_config,
                                                          metadata=self.rpc.metadata)
        if self._rpc("state_getStorage", [storage.to_hex(), block_hash]) is None and not (
                pallet == "SubtensorModule" and item in DEFAULTABLE_WEIGHT_PARAMETERS):
            return None
        return self.rpc.query(pallet, item, list(keys), block_hash=block_hash).value

    def verify_owner(self, account: str, payload: bytes, signature: str) -> bool:
        from substrateinterface import Keypair, KeypairType

        return Keypair(ss58_address=account, crypto_type=KeypairType.SR25519).verify(payload, bytes.fromhex(signature))

    def close(self) -> None:
        self.rpc.close()


class ChainUnavailable(ProtocolError):
    pass


@dataclass(frozen=True, slots=True)
class SubnetHead:
    instance: SubnetInstance
    owner: str
    block: str
    height: int
    observed_at: int


def finalized_subnet(reader: FinalizedReader, expected: SubnetInstance, now: int, max_age: int) -> SubnetHead:
    timestamp(now)
    require(type(max_age) is int and 0 < max_age <= 3600, "BAD_CHAIN_MAX_AGE")
    try:
        genesis = reader.genesis()
        digest(genesis)
        require(genesis == expected.genesis, "WRONG_CHAIN_GENESIS")
        block = reader.finalized()
        digest(block)
        height = reader.block_number(block)
        registered = reader.value("SubtensorModule", "NetworkRegisteredAt", (expected.netuid,), block)
        owner = reader.value("SubtensorModule", "SubnetOwner", (expected.netuid,), block)
        exists = reader.value("SubtensorModule", "NetworksAdded", (expected.netuid,), block)
        millis = reader.value("Timestamp", "Now", (), block)
    except ProtocolError:
        raise
    except Exception as error:
        raise ChainUnavailable("CHAIN_READ_UNAVAILABLE") from error
    if exists is None or registered is None or owner is None or millis is None:
        raise ChainUnavailable("CHAIN_STORAGE_MISSING")
    require(exists is True and type(registered) is int and 0 < registered <= height, "SUBNET_NOT_REGISTERED")
    require(type(millis) is int and millis >= 0, "INVALID_CHAIN_TIMESTAMP")
    observed = millis // 1000
    if not observed <= now < observed + max_age:
        raise ChainUnavailable("CHAIN_HEAD_NOT_FRESH")
    registration = framed_hash("subnet-registration", [genesis, expected.netuid, registered])
    require(registration == expected.registration, "SUBNET_REGISTRATION_CHANGED")
    identifier(owner)
    return SubnetHead(expected, owner, block, height, observed)


@dataclass(frozen=True, slots=True)
class OwnerPolicy:
    instance: SubnetInstance
    owner: str
    policy_id: str
    issued_at: int
    expires_at: int

    def __post_init__(self) -> None:
        identifier(self.owner)
        digest(self.policy_id)
        timestamp(self.issued_at)
        timestamp(self.expires_at)
        require(self.issued_at < self.expires_at, "INVALID_OWNER_POLICY_WINDOW")

    def payload(self) -> bytes:
        return canonical({"type": "mona/subnet-owner-policy", "version": 1, "body": asdict(self)})


@dataclass(frozen=True, slots=True)
class SignedOwnerPolicy:
    statement: OwnerPolicy
    signature: str


@dataclass(frozen=True, slots=True)
class SubnetBinding:
    head: SubnetHead
    policy_id: str
    expires_at: int


def verify_binding(reader: FinalizedReader, proof: SignedOwnerPolicy, instance: SubnetInstance, owner: str,
                   policy_id: str, now: int, max_age: int) -> SubnetBinding:
    statement = proof.statement
    hex_bytes(proof.signature, 64)
    head = finalized_subnet(reader, instance, now, max_age)
    require(head.owner == owner, "SUBNET_OWNER_CHANGED")
    require((statement.instance, statement.owner, statement.policy_id) == (instance, owner, policy_id),
            "OWNER_POLICY_BINDING_MISMATCH")
    if not statement.issued_at <= now < statement.expires_at:
        raise ChainUnavailable("OWNER_POLICY_NOT_FRESH")
    try:
        valid = reader.verify_owner(owner, statement.payload(), proof.signature)
    except ValueError as error:
        raise ProtocolError("INVALID_OWNER_ACCOUNT") from error
    require(valid, "OWNER_POLICY_SIGNATURE_INVALID")
    return SubnetBinding(head, policy_id, min(head.observed_at + max_age, statement.expires_at))


@dataclass(frozen=True, slots=True)
class WeightProposal:
    subnet: SubnetInstance
    observed_block: str
    observed_height: int
    validator_hotkey: str
    validator_uid: int
    uids: tuple[int, ...]
    hotkeys: tuple[str, ...]
    weights: tuple[int, ...]
    version_key: int
    commit_reveal: bool
    intent_id: str
    report_id: str
    expires_at: int

    def __post_init__(self) -> None:
        for value in (self.observed_block, self.intent_id, self.report_id):
            digest(value)
        for value in (self.observed_height, self.version_key, self.expires_at):
            timestamp(value)
        _number(self.validator_uid)
        identifier(self.validator_hotkey)
        require(len(self.uids) == len(self.hotkeys) == len(self.weights) and bool(self.uids)
                and self.uids == tuple(sorted(set(self.uids))) and self.validator_uid not in self.uids
                and len(set(self.hotkeys)) == len(self.hotkeys) and all(weight == 65_535 for weight in self.weights),
                "INVALID_WEIGHT_PROPOSAL")
        for uid, hotkey in zip(self.uids, self.hotkeys, strict=True):
            _number(uid)
            identifier(hotkey)


def _number(value: object, maximum: int = 65_535) -> int:
    require(type(value) is int and 0 <= value <= maximum, "INVALID_CHAIN_WEIGHT_PARAMETERS")
    return value


def propose_weights(reader: FinalizedReader, trust: PinnedRoundTrust, intent: Envelope, report: Envelope,
                    validator: str, seat_hotkeys: dict[str, str], *, now: int, max_age: int) -> WeightProposal:
    core = trust.intent(intent).core
    verified = trust.verify(report, QuorumReport, issuer=trust.roster.validator)
    require(trust.candidate_embargoed and verified.intent_id == intent.id
            and core.reveal_close <= verified.evaluated_at <= now < verified.expires_at <= core.expires_at,
            "REPORT_NOT_FRESH")
    head = finalized_subnet(reader, core.subnet, now, max_age)

    def read(item: str, *keys) -> object:
        return reader.value("SubtensorModule", item, (core.subnet.netuid, *keys), head.block)

    def resolve(hotkey: str) -> int:
        identifier(hotkey)
        uid = _number(read("Uids", hotkey))
        require(read("Keys", uid) == hotkey, "UID_MAPPING_CHANGED")
        return uid

    validator_uid = resolve(validator)
    permits = read("ValidatorPermit")
    require(isinstance(permits, (list, tuple)) and len(permits) > validator_uid
            and permits[validator_uid] is True, "VALIDATOR_NOT_PERMITTED")
    targets = []
    for credit in verified.credits:
        seat = trust.roster.seat(credit.seat_id)
        require(seat.group == credit.group and credit.seat_id in seat_hotkeys, "WEIGHT_SEAT_NOT_ENROLLED")
        hotkey = seat_hotkeys[credit.seat_id]
        targets.append((resolve(hotkey), hotkey))
    targets.sort()
    uids = tuple(uid for uid, _ in targets)
    require(len(uids) == len(set(uids)) and validator_uid not in uids, "DUPLICATE_OR_SELF_WEIGHTS")
    minimum = _number(read("MinAllowedWeights"))
    limit = _number(read("MaxWeightsLimit"))
    require(len(uids) >= max(1, minimum) and 65_535 <= limit * len(uids), "CHAIN_WEIGHT_LIMITS_NOT_MET")
    version = _number(read("WeightsVersionKey"), 2**53 - 1)
    mode = read("CommitRevealWeightsEnabled")
    require(type(mode) is bool, "CHAIN_WEIGHT_MODE_UNKNOWN")
    return WeightProposal(core.subnet, head.block, head.height, validator, validator_uid, uids,
                          tuple(hotkey for _, hotkey in targets),
                          (65_535,) * len(uids), version, mode, intent.id, report.id,
                          min(verified.expires_at, head.observed_at + max_age))


@dataclass(frozen=True, slots=True)
class WeightObservation:
    proposal_id: str
    intent_id: str
    report_id: str
    block: str
    height: int
    weights: tuple[tuple[int, int], ...]


def observe_weights(reader: FinalizedReader, proposal: WeightProposal, *, now: int, max_age: int) -> WeightObservation:
    head = finalized_subnet(reader, proposal.subnet, now, max_age)
    require(head.height > proposal.observed_height, "WEIGHT_OBSERVATION_NOT_LATER")

    def read(item: str, *keys) -> object:
        return reader.value("SubtensorModule", item, (proposal.subnet.netuid, *keys), head.block)

    require(read("Keys", proposal.validator_uid) == proposal.validator_hotkey, "UID_MAPPING_CHANGED")
    require(all(read("Keys", uid) == hotkey for uid, hotkey in zip(proposal.uids, proposal.hotkeys, strict=True)),
            "UID_MAPPING_CHANGED")
    last_updates = read("LastUpdate")
    require(isinstance(last_updates, (list, tuple)) and len(last_updates) > proposal.validator_uid
            and type(last_updates[proposal.validator_uid]) is int
            and proposal.observed_height < last_updates[proposal.validator_uid] <= head.height, "WEIGHTS_NOT_UPDATED")
    weights = read("Weights", proposal.validator_uid)
    require(isinstance(weights, (list, tuple)), "FINALIZED_WEIGHTS_MISSING")
    values = tuple(sorted((_number(uid), _number(weight)) for uid, weight in weights if weight > 0))
    require(tuple(uid for uid, _ in values) == proposal.uids
            and len({weight for _, weight in values}) == 1, "FINALIZED_WEIGHTS_MISMATCH")
    return WeightObservation(framed_hash("weight-proposal", asdict(proposal)), proposal.intent_id, proposal.report_id,
                             head.block, head.height, values)
