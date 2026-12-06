from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Protocol

from .capacity import CapacityReceipt
from .incentives import ArchivedRound, incentive_points
from .protocol import IncentiveIntent, SubnetInstance
from .scoring import IncentiveReport, verify_report
from .trust import PinnedRoundTrust
from .wire import Envelope, ProtocolError, canonical, digest, framed_hash, hex_bytes, identifier, require, timestamp

DEFAULTABLE_WEIGHT_PARAMETERS = frozenset({
    "MinAllowedWeights", "MaxWeightsLimit", "WeightsVersionKey", "CommitRevealWeightsEnabled",
    "WeightsSetRateLimit", "RevealPeriodEpochs", "CommitRevealWeightsVersion",
})


@dataclass(frozen=True, slots=True)
class RuntimeEvent:
    pallet: str
    name: str
    attributes: tuple
    extrinsic: int | None


class FinalizedReader(Protocol):
    def genesis(self) -> str: ...
    def finalized(self) -> str: ...
    def block_number(self, block: str) -> int: ...
    def block_hash(self, height: int) -> str: ...
    def events(self, block: str) -> tuple[RuntimeEvent, ...]: ...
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

    def block_hash(self, height: int) -> str:
        return self._rpc("chain_getBlockHash", [height]).removeprefix("0x")

    def extrinsics(self, block: str) -> list[str]:
        return self._rpc("chain_getBlock", [f"0x{block}"])["block"]["extrinsics"]

    def events(self, block: str) -> tuple[RuntimeEvent, ...]:
        records = (record.value for record in self.rpc.get_events(block_hash=f"0x{block}"))
        return tuple(RuntimeEvent(event["module_id"], event["event_id"],
                                  tuple(event["attributes"]) if isinstance(event["attributes"], (tuple, list)) else (),
                                  event["extrinsic_idx"]) for event in records)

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
        head = _subnet_at(reader, expected, block)
    except ProtocolError:
        raise
    except Exception as error:
        raise ChainUnavailable("CHAIN_READ_UNAVAILABLE") from error
    if not head.observed_at <= now < head.observed_at + max_age:
        raise ChainUnavailable("CHAIN_HEAD_NOT_FRESH")
    return head


def _subnet_at(reader: FinalizedReader, expected: SubnetInstance, block: str) -> SubnetHead:
    try:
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
    registration = framed_hash("subnet-registration", [expected.genesis, expected.netuid, registered])
    require(registration == expected.registration, "SUBNET_REGISTRATION_CHANGED")
    identifier(owner)
    return SubnetHead(expected, owner, block, height, millis // 1000)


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
                and len(set(self.hotkeys)) == len(self.hotkeys) and max(self.weights) == 65_535
                and all(type(weight) is int and 0 < weight <= 65_535 for weight in self.weights),
                "INVALID_WEIGHT_PROPOSAL")
        for uid, hotkey in zip(self.uids, self.hotkeys, strict=True):
            _number(uid)
            identifier(hotkey)


def _number(value: object, maximum: int = 65_535) -> int:
    require(type(value) is int and 0 <= value <= maximum, "INVALID_CHAIN_WEIGHT_PARAMETERS")
    return value


@dataclass(frozen=True, slots=True)
class CapacityMiner:
    group: str
    hotkey: str

    def __post_init__(self) -> None:
        identifier(self.group)
        identifier(self.hotkey)


def _capacity_proposal(reader: FinalizedReader, head: SubnetHead, receipt: CapacityReceipt, validator: str,
                       miners: tuple[CapacityMiner, ...], max_age: int) -> WeightProposal:
    require(receipt.closed_at <= head.observed_at, "CAPACITY_EPOCH_NOT_CLOSED_ON_CHAIN")
    points = {result.group: result.score for result in receipt.groups}
    assigned = {miner.group: miner.hotkey for miner in miners}
    require(len(assigned) == len(miners) and assigned.keys() == points.keys()
            and len(set(assigned.values())) == len(miners), "INVALID_CAPACITY_HOTKEY_ENROLLMENT")

    def get(name, *keys):
        return reader.value("SubtensorModule", name, (head.instance.netuid, *keys), head.block)

    def resolve(hotkey):
        identifier(hotkey)
        uid = _number(get("Uids", hotkey))
        require(get("Keys", uid) == hotkey, "UID_MAPPING_CHANGED")
        return uid

    validator_uid = resolve(validator)
    permits = get("ValidatorPermit")
    require(isinstance(permits, (list, tuple)) and len(permits) > validator_uid
            and permits[validator_uid] is True, "VALIDATOR_NOT_PERMITTED")
    targets = sorted((resolve(hotkey), hotkey, points[group]) for group, hotkey in assigned.items() if points[group] > 0)
    require(bool(targets), "NO_CURRENT_CAPACITY_WEIGHTS")
    uids = tuple(uid for uid, _, _ in targets)
    require(len(uids) == len(set(uids)) and validator_uid not in uids, "DUPLICATE_OR_SELF_WEIGHTS")
    peak = max(score for _, _, score in targets)
    weights = tuple((score * 65_535 + peak // 2) // peak for _, _, score in targets)
    minimum, maximum = _number(get("MinAllowedWeights")), _number(get("MaxWeightsLimit"))
    require(len(weights) >= max(1, minimum) and min(weights) > 0
            and 65_535 ** 2 <= maximum * sum(weights), "CHAIN_WEIGHT_LIMITS_NOT_MET")
    version = _number(get("WeightsVersionKey"), 2**53 - 1)
    require(get("CommitRevealWeightsEnabled") is True, "CAPACITY_COMMIT_REVEAL_REQUIRED")
    return WeightProposal(head.instance, head.block, head.height, validator, validator_uid, uids,
                          tuple(hotkey for _, hotkey, _ in targets), weights, version, True,
                          receipt.plan_id, receipt.id, head.observed_at + max_age)


def propose_capacity_weights(reader: FinalizedReader, subnet: SubnetInstance, receipt: CapacityReceipt, validator: str,
                             miners: tuple[CapacityMiner, ...], *, now: int, max_age: int) -> WeightProposal:
    head = finalized_subnet(reader, subnet, now, max_age)
    return _capacity_proposal(reader, head, receipt, validator, miners, max_age)


def observe_capacity_weights(reader: FinalizedReader, proposal: WeightProposal, subnet: SubnetInstance,
                             receipt: CapacityReceipt, validator: str, miners: tuple[CapacityMiner, ...],
                             *, now: int, max_age: int, block: str) -> WeightObservation:
    require(proposal.subnet == subnet, "FOREIGN_WEIGHT_PROPOSAL")
    head = _observation_head(reader, proposal, now, max_age)
    origin = _subnet_at(reader, subnet, proposal.observed_block)
    require(_capacity_proposal(reader, origin, receipt, validator, miners, max_age) == proposal, "FOREIGN_WEIGHT_PROPOSAL")
    return _observe_weights(reader, proposal, head, block, receipt.closed_at)


def propose_weights(reader: FinalizedReader, trust: PinnedRoundTrust, intent: Envelope, report: Envelope,
                    validator: str, seat_hotkeys: dict[str, str], *, now: int, max_age: int,
                    history: tuple[ArchivedRound, ...] = ()) -> WeightProposal:
    head = finalized_subnet(reader, trust.core.subnet, now, max_age)
    return _weight_proposal(reader, head, trust, intent, report, validator, seat_hotkeys, max_age, now, history)


def _weight_proposal(reader: FinalizedReader, head: SubnetHead, trust: PinnedRoundTrust, intent: Envelope,
                     report: Envelope, validator: str, seat_hotkeys: dict[str, str], max_age: int,
                     now: int | None = None, history: tuple[ArchivedRound, ...] = ()) -> WeightProposal:
    release = trust.intent(intent)
    core = release.core
    verified = verify_report(trust, intent, report)
    checked_at = max(head.observed_at, verified.evaluated_at) if now is None else now
    expiry = min(verified.expires_at, head.observed_at + max_age)
    require(trust.candidate_embargoed and verified.intent_id == intent.id
            and core.reveal_close <= verified.evaluated_at <= checked_at < expiry
            and verified.expires_at <= core.expires_at,
            "REPORT_NOT_FRESH")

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
    if isinstance(release, IncentiveIntent) and isinstance(verified, IncentiveReport):
        points = incentive_points(trust, release, verified, history)
    else:
        require(not history, "LEGACY_REPORT_HAS_NO_HISTORY")
        points = {credit.group: 1 for credit in verified.credits}
    targets = []
    for credit in verified.credits:
        seat = trust.roster.seat(credit.seat_id)
        require(seat.group == credit.group and credit.seat_id in seat_hotkeys, "WEIGHT_SEAT_NOT_ENROLLED")
        hotkey = seat_hotkeys[credit.seat_id]
        if credit.group in points:
            targets.append((resolve(hotkey), hotkey, points[credit.group]))
    targets.sort()
    uids = tuple(uid for uid, _, _ in targets)
    require(len(uids) == len(set(uids)) and validator_uid not in uids, "DUPLICATE_OR_SELF_WEIGHTS")
    minimum = _number(read("MinAllowedWeights"))
    limit = _number(read("MaxWeightsLimit"))
    require(len(uids) >= max(1, minimum), "CHAIN_WEIGHT_LIMITS_NOT_MET")
    peak = max(value for _, _, value in targets)
    weights = tuple((value * 65_535 + peak // 2) // peak for _, _, value in targets)
    require(65_535 ** 2 <= limit * sum(weights), "CHAIN_WEIGHT_LIMITS_NOT_MET")
    version = _number(read("WeightsVersionKey"), 2**53 - 1)
    mode = read("CommitRevealWeightsEnabled")
    require(type(mode) is bool, "CHAIN_WEIGHT_MODE_UNKNOWN")
    return WeightProposal(core.subnet, head.block, head.height, validator, validator_uid, uids,
                          tuple(hotkey for _, hotkey, _ in targets), weights, version, mode, intent.id, report.id, expiry)


@dataclass(frozen=True, slots=True)
class WeightObservation:
    proposal_id: str
    intent_id: str
    report_id: str
    block: str
    height: int
    weights: tuple[tuple[int, int], ...]
    weights_set_event: int
    confirmation_event: int


def observe_weights(reader: FinalizedReader, proposal: WeightProposal, *, now: int, max_age: int,
                    block: str | None = None) -> WeightObservation:
    head = _observation_head(reader, proposal, now, max_age)
    return _observe_weights(reader, proposal, head, block)


def _observation_head(reader: FinalizedReader, proposal: WeightProposal, now: int, max_age: int) -> SubnetHead:
    head = finalized_subnet(reader, proposal.subnet, now, max_age)
    require(proposal.observed_height < head.height, "WEIGHT_OBSERVATION_NOT_LATER")
    require(reader.block_hash(proposal.observed_height) == proposal.observed_block, "WEIGHT_PROPOSAL_BLOCK_MISMATCH")
    return head


def _observe_weights(reader: FinalizedReader, proposal: WeightProposal, head: SubnetHead, block: str | None,
                     report_evaluated_at: int | None = None) -> WeightObservation:
    if block is not None:
        block = block.removeprefix("0x")
        digest(block)
        height = reader.block_number(block)
        require(height <= head.height and reader.block_hash(height) == block, "WEIGHT_BLOCK_NOT_FINALIZED")
        head = _subnet_at(reader, proposal.subnet, block)
    require(head.height > proposal.observed_height, "WEIGHT_OBSERVATION_NOT_LATER")
    if report_evaluated_at is not None:
        require(report_evaluated_at <= head.observed_at, "WEIGHTS_APPLIED_BEFORE_REPORT")

    def read(item: str, *keys) -> object:
        return reader.value("SubtensorModule", item, (proposal.subnet.netuid, *keys), head.block)

    require(read("Keys", proposal.validator_uid) == proposal.validator_hotkey, "UID_MAPPING_CHANGED")
    require(all(read("Keys", uid) == hotkey for uid, hotkey in zip(proposal.uids, proposal.hotkeys, strict=True)),
            "UID_MAPPING_CHANGED")
    events = tuple(enumerate(reader.events(head.block)))
    applications = [(index, event) for index, event in events if event.pallet == "SubtensorModule"
                    and event.name == "WeightsSet" and event.attributes == (proposal.subnet.netuid, proposal.validator_uid)]
    require(len(applications) == 1, "WEIGHTS_APPLICATION_UNCONFIRMED")
    weights_set_index, application = applications[0]
    if proposal.commit_reveal:
        confirmations = [index for index, event in events if event.pallet == "SubtensorModule"
                         and event.name == "TimelockedWeightsRevealed"
                         and event.attributes == (proposal.subnet.netuid, proposal.validator_hotkey)
                         and index == weights_set_index + 1 and application.extrinsic is None and event.extrinsic is None]
    else:
        confirmations = [index for index, event in events if event.pallet == "System"
                         and event.name == "ExtrinsicSuccess" and application.extrinsic is not None
                         and event.extrinsic == application.extrinsic and index > weights_set_index]
    require(len(confirmations) == 1, "WEIGHTS_APPLICATION_UNCONFIRMED")
    weights = read("Weights", proposal.validator_uid)
    require(isinstance(weights, (list, tuple)), "FINALIZED_WEIGHTS_MISSING")
    require(all(isinstance(pair, (list, tuple)) and len(pair) == 2 for pair in weights), "INVALID_FINALIZED_WEIGHTS")
    values = tuple(sorted((_number(uid), _number(weight)) for uid, weight in weights))
    require(values == tuple(zip(proposal.uids, proposal.weights, strict=True)), "FINALIZED_WEIGHTS_MISMATCH")
    return WeightObservation(framed_hash("weight-proposal", asdict(proposal)), proposal.intent_id, proposal.report_id,
                             head.block, head.height, values, weights_set_index, confirmations[0])


def observe_report_weights(reader: FinalizedReader, proposal: WeightProposal, trust: PinnedRoundTrust,
                           intent: Envelope, report: Envelope, validator: str, seat_hotkeys: dict[str, str],
                           *, now: int, max_age: int, block: str | None = None,
                           history: tuple[ArchivedRound, ...] = ()) -> WeightObservation:
    require((proposal.subnet, proposal.intent_id, proposal.report_id) == (trust.core.subnet, intent.id, report.id),
            "FOREIGN_WEIGHT_PROPOSAL")
    head = _observation_head(reader, proposal, now, max_age)
    origin = _subnet_at(reader, proposal.subnet, proposal.observed_block)
    expected = _weight_proposal(reader, origin, trust, intent, report, validator, seat_hotkeys, max_age, history=history)
    require(expected == proposal, "FOREIGN_WEIGHT_PROPOSAL")
    evaluated = verify_report(trust, intent, report).evaluated_at
    return _observe_weights(reader, proposal, head, block, evaluated)
