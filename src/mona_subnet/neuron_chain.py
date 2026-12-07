from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass
from hashlib import blake2b
from importlib.metadata import version
import json
import os
from pathlib import Path

from .capacity import CapacityReceipt
from .chain import (CapacityMiner, SubstrateReader, WeightProposal, finalized_subnet, observe_capacity_weights,
                    observe_report_weights, propose_capacity_weights, propose_weights)
from .incentives import ArchivedRound
from .protocol import IncentiveIntent, SubnetInstance
from .scoring import verify_report
from .wire import Envelope, canonical, decode_record, digest, hex_bytes, identifier, require
from .worker import persist_once


TESTNET = "wss://test.finney.opentensor.ai:443"
GENESIS = "8f9cf856bf558a14440e75569c9e58594757048d7b3a84b5d25f6bd978263105"
SDK_VERSION = "11.3.8"
CORE_VERSION = "0.1.15"
MAX_HEAD_AGE = 180
SCAN_BLOCKS = 32
MIN_CAPACITY_VALIDATORS = 2


@dataclass(frozen=True, slots=True)
class ChainEnrollment:
    validator: str
    seats: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        identifier(self.validator)
        for pair in self.seats:
            require(len(pair) == 2, "INVALID_CHAIN_ENROLLMENT")
            identifier(pair[0])
            identifier(pair[1])
        require(len(dict(self.seats)) == len(self.seats), "DUPLICATE_CHAIN_SEAT")


@dataclass(frozen=True, slots=True)
class Submission:
    proposal: WeightProposal
    extrinsic: str
    ciphertext: str
    reveal_round: int

    def __post_init__(self) -> None:
        hex_bytes(self.extrinsic, 32)
        if self.proposal.commit_reveal:
            hex_bytes(self.ciphertext, 32)
            require(self.reveal_round > 0, "INVALID_DRAND_ROUND")
        else:
            require(self.ciphertext == "" and self.reveal_round == 0, "UNEXPECTED_DRAND_ROUND")


@dataclass(frozen=True, slots=True)
class CapacityApplication:
    submission: Submission
    inclusion_block: str
    application_block: str

    def __post_init__(self) -> None:
        digest(self.inclusion_block)
        digest(self.application_block)


def verify_capacity_agreement(reader: SubstrateReader, subnet: SubnetInstance, receipt: CapacityReceipt,
                              miners: tuple[CapacityMiner, ...], validators: tuple[str, ...],
                              applications: tuple[CapacityApplication, ...], *, now: int) -> dict:
    require(subnet.genesis == GENESIS and subnet.netuid == 677, "MONA_TESTNET_ONLY")
    for validator in validators:
        identifier(validator)
    enrolled = set(validators)
    signers = {item.submission.proposal.validator_hotkey for item in applications}
    require(MIN_CAPACITY_VALIDATORS <= len(signers) == len(applications) <= len(enrolled) == len(validators) <= 8
            and signers <= enrolled,
            "INSUFFICIENT_OR_UNENROLLED_CAPACITY_VALIDATORS")
    blocks = {item.application_block for item in applications}
    require(len(blocks) == 1, "CAPACITY_APPLICATIONS_DIFFER_IN_BLOCK")
    block = next(iter(blocks))
    head = finalized_subnet(reader, subnet, now, MAX_HEAD_AGE)
    height = reader.block_number(block)
    require(height <= head.height and reader.block_hash(height) == block, "WEIGHT_BLOCK_NOT_FINALIZED")
    permits = reader.value("SubtensorModule", "ValidatorPermit", (subnet.netuid,), block)
    updates = reader.value("SubtensorModule", "LastUpdate", (subnet.netuid,), block)
    expected_rows = set()
    verified = []
    for item in sorted(applications, key=lambda application: application.submission.proposal.validator_hotkey):
        record = item.submission
        proposal = record.proposal
        uid = proposal.validator_uid
        inclusion_height = reader.block_number(item.inclusion_block)
        require(proposal.commit_reveal and proposal.observed_height < inclusion_height < height
                and reader.block_hash(inclusion_height) == item.inclusion_block, "CAPACITY_COMMIT_NOT_FINALIZED")
        require(isinstance(permits, (list, tuple)) and uid < len(permits) and permits[uid] is True,
                "VALIDATOR_NOT_PERMITTED_AT_APPLICATION")
        require(isinstance(updates, (list, tuple)) and uid < len(updates) and updates[uid] == inclusion_height,
                "WEIGHT_APPLICATION_NOT_ATTRIBUTABLE")
        indexes = [index for index, extrinsic in enumerate(reader.extrinsics(item.inclusion_block))
                   if blake2b(bytes.fromhex(extrinsic.removeprefix("0x")), digest_size=32).hexdigest() == record.extrinsic]
        require(len(indexes) == 1, "CAPACITY_COMMIT_EXTRINSIC_UNCONFIRMED")
        events = [event for event in reader.events(item.inclusion_block) if event.extrinsic == indexes[0]]
        results = [event.name for event in events if event.pallet == "System"
                   and event.name in ("ExtrinsicSuccess", "ExtrinsicFailed")]
        commits = [event.attributes for event in events if event.pallet == "SubtensorModule"
                   and event.name == "TimelockedWeightsCommitted"]
        require(results == ["ExtrinsicSuccess"] and commits == [(proposal.validator_hotkey, subnet.netuid,
                f"0x{record.ciphertext}", record.reveal_round)], "COMMIT_EVENT_MISMATCH")
        observation = observe_capacity_weights(reader, proposal, subnet, receipt, proposal.validator_hotkey, miners,
                                               now=now, max_age=MAX_HEAD_AGE, block=block)
        expected_rows.add((proposal.uids, proposal.hotkeys, proposal.weights, proposal.version_key))
        verified.append({"validator": proposal.validator_hotkey, "uid": uid, "extrinsic": record.extrinsic,
                         "inclusion_block": item.inclusion_block, "observation": asdict(observation)})
    require(len(expected_rows) == 1, "FINALIZED_CAPACITY_ROWS_DISAGREE")
    return {"source": "FINALIZED_CAPACITY_AGREEMENT", "receipt_id": receipt.id, "plan_id": receipt.plan_id,
            "application_block": block, "height": height, "applications": verified,
            "independent_control_verified": False, "clipping_verified": False}


class _CheckedCompose:
    def __init__(self, substrate, proposal: WeightProposal, reveal_version: int) -> None:
        self.substrate = substrate
        self.proposal = proposal
        self.reveal_version = reveal_version
        self.ciphertext = ""
        self.reveal_round = 0

    def __getattr__(self, name):
        return getattr(self.substrate, name)

    async def compose(self, call):
        module, function, params = call
        proposal = self.proposal
        require(module == "SubtensorModule" and params["netuid"] == proposal.subnet.netuid and params["mecid"] == 0,
                "SDK_WEIGHT_CALL_CHANGED")
        if proposal.commit_reveal:
            require(function == "commit_timelocked_mechanism_weights"
                    and params["commit_reveal_version"] == self.reveal_version, "SDK_COMMIT_MODE_CHANGED")
            self.ciphertext = blake2b(bytes(params["commit"]), digest_size=32).hexdigest()
            self.reveal_round = params["reveal_round"]
        else:
            require(function == "set_mechanism_weights" and params["version_key"] == proposal.version_key
                    and tuple(params["dests"]) == proposal.uids and tuple(params["weights"]) == proposal.weights,
                    "SDK_WEIGHTS_CHANGED")
        return await self.substrate.compose(call)


def validator_wallet(expected_hotkey: str):
    from bittensor import Wallet

    require(version("bittensor") == SDK_VERSION and version("bittensor-core") == CORE_VERSION, "WRONG_BITTENSOR_SDK")
    name = os.environ.get("MONA_BT_WALLET", "")
    hotkey = os.environ.get("MONA_BT_HOTKEY", "")
    wallet_root = Path(os.environ.get("MONA_BT_WALLET_DIR", ""))
    identifier(name)
    identifier(hotkey)
    require(wallet_root.is_absolute(), "MONA_BT_WALLET_DIR_MUST_BE_ABSOLUTE")
    wallet = Wallet(name, hotkey=hotkey, path=str(wallet_root))
    require(not wallet.hotkey_file.is_encrypted(), "UNATTENDED_HOTKEY_MUST_NOT_REQUIRE_PROMPT")
    require(wallet.hotkey.ss58_address == expected_hotkey, "WRONG_CHAIN_HOTKEY")
    return wallet


async def _submit(proposal: WeightProposal, path: Path, reveal_version: int, clock) -> None:
    from bittensor._substrate import RpcSubstrate
    from bittensor._transport.contract import SignedExtrinsic
    from bittensor.intents import SetWeights
    from bittensor.intents.base import BuiltCall

    sdk = RpcSubstrate(TESTNET, fallback_endpoints=[], archive_endpoints=[], retry_forever=False)
    try:
        await sdk.connect()
        require((await sdk.block_hash(0)).removeprefix("0x") == GENESIS, "WRONG_CHAIN_GENESIS")
        wallet = validator_wallet(proposal.validator_hotkey)
        signer = wallet.hotkey
        compose = _CheckedCompose(sdk, proposal, reveal_version)
        intent = SetWeights(netuid=proposal.subnet.netuid, uids=list(proposal.uids), weights=list(proposal.weights),
                            version_key=proposal.version_key)
        built = await intent.build(compose, wallet)
        call = built.call if isinstance(built, BuiltCall) else built
        nonce = await sdk.account_next_index(signer.ss58_address)
        require(clock() < proposal.expires_at, "WEIGHT_PROPOSAL_EXPIRED")
        payload, hashed = await sdk.sign_extrinsic(call, signer, nonce=nonce, period=16)
        require(clock() < proposal.expires_at, "WEIGHT_PROPOSAL_EXPIRED")
        record = Submission(proposal, hashed.removeprefix("0x"), compose.ciphertext, compose.reveal_round)
        persist_once(path, canonical(asdict(record)))
        await sdk.submit_signed(SignedExtrinsic(payload, hashed), signer, wait_for_inclusion=True,
                                wait_for_finalization=True)
    finally:
        await sdk.close()


def begin_submission(reader, trust, intent: Envelope, report: Envelope, enrollment: ChainEnrollment,
                     state: Path, clock, *, history: tuple[ArchivedRound, ...] = ()) -> str:
    if (state / "submission.json").exists():
        return "ALREADY_ATTEMPTED"
    verified = verify_report(trust, intent, report)
    if not verified.credits:
        return "NO_ELIGIBLE_WEIGHTS"
    if clock() >= verified.expires_at:
        return "WEIGHT_REPORT_EXPIRED"
    require(trust.core.subnet.genesis == GENESIS, "TESTNET_ONLY")
    archive = state / "history.json"
    if archive.exists():
        history = decode_record(tuple[ArchivedRound, ...], archive.read_bytes())
    proposal = propose_weights(reader, trust, intent, report, enrollment.validator, dict(enrollment.seats),
                               now=clock(), max_age=MAX_HEAD_AGE, history=history)
    reveal_version = _submission_version(reader, proposal)
    if reveal_version is None:
        return "WAITING_FOR_NEXT_EPOCH_OR_RATE_LIMIT"
    if trust.intent(intent).wire_type == IncentiveIntent.wire_type and not archive.exists():
        persist_once(archive, canonical([asdict(entry) for entry in history]))
    asyncio.run(asyncio.wait_for(_submit(proposal, state / "submission.json", reveal_version, clock), 75))
    return "SUBMITTED_AWAITING_FINALIZED_EVIDENCE"


def _submission_version(reader, proposal: WeightProposal) -> int | None:
    block, netuid = proposal.observed_block, proposal.subnet.netuid
    def read(name, *keys):
        return reader.value("SubtensorModule", name, keys, block)

    updates = read("LastUpdate", netuid)
    rate = read("WeightsSetRateLimit", netuid)
    epoch = read("LastEpochBlock", netuid)
    require(isinstance(updates, (list, tuple)) and len(updates) > proposal.validator_uid
            and type(rate) is int and rate >= 0 and type(epoch) is int and epoch >= 0
            and type(updates[proposal.validator_uid]) is int and updates[proposal.validator_uid] >= 0,
            "CHAIN_RATE_OR_EPOCH_UNAVAILABLE")
    previous = updates[proposal.validator_uid]
    if previous and (proposal.observed_height - previous < rate or previous >= epoch):
        return None
    reveal_version = read("CommitRevealWeightsVersion") if proposal.commit_reveal else 0
    if proposal.commit_reveal:
        require(reveal_version == 4, "UNSUPPORTED_COMMIT_REVEAL_VERSION")
        tempo, delay = read("Tempo", netuid), read("RevealPeriodEpochs", netuid)
        require(type(tempo) is int and tempo > 0 and type(delay) is int and delay > 0, "CHAIN_REVEAL_SCHEDULE_UNAVAILABLE")
    return reveal_version


def run_capacity_submission(reader, subnet: SubnetInstance, receipt: CapacityReceipt, validator: str,
                            miners: tuple[CapacityMiner, ...], state: Path, clock) -> str:
    require(subnet.genesis == GENESIS and subnet.netuid == 677, "MONA_TESTNET_ONLY")
    path = state / "submission.json"
    if path.exists():
        record = decode_record(Submission, path.read_bytes())
        proposal = record.proposal
        require((proposal.subnet, proposal.validator_hotkey, proposal.intent_id, proposal.report_id)
                == (subnet, validator, receipt.plan_id, receipt.id), "FOREIGN_WEIGHT_SUBMISSION")

        def observe(block):
            return observe_capacity_weights(reader, proposal, subnet, receipt, validator, miners,
                                            now=clock(), max_age=MAX_HEAD_AGE, block=block)

        return _scan_submission(reader, record, state, clock, observe)
    if not any(group.score > 0 for group in receipt.groups):
        return "NO_ELIGIBLE_WEIGHTS"
    proposal = propose_capacity_weights(reader, subnet, receipt, validator, miners, now=clock(), max_age=MAX_HEAD_AGE)
    permits = reader.value("SubtensorModule", "ValidatorPermit", (subnet.netuid,), proposal.observed_block)
    require(isinstance(permits, (list, tuple)) and sum(item is True for item in permits) >= MIN_CAPACITY_VALIDATORS,
            "INSUFFICIENT_VALIDATOR_PERMITS")
    for miner in miners:
        uid = reader.value("SubtensorModule", "Uids", (subnet.netuid, miner.hotkey), proposal.observed_block)
        require(type(uid) is int and 0 <= uid < len(permits) and permits[uid] is False
                and reader.value("SubtensorModule", "Keys", (subnet.netuid, uid), proposal.observed_block) == miner.hotkey,
                "CAPACITY_WITNESS_NOT_ENROLLED")
    version = _submission_version(reader, proposal)
    if version is None:
        return "WAITING_FOR_NEXT_EPOCH_OR_RATE_LIMIT"
    asyncio.run(asyncio.wait_for(_submit(proposal, path, version, clock), 75))
    return "SUBMITTED_AWAITING_FINALIZED_EVIDENCE"


def reconcile_submission(reader, trust, intent: Envelope, report: Envelope, enrollment: ChainEnrollment,
                         state: Path, clock) -> str:
    if (state / "application.json").exists():
        return "APPLIED"
    if (state / "rejected.json").exists():
        return "REJECTED_ON_CHAIN"
    record = decode_record(Submission, (state / "submission.json").read_bytes())
    proposal = record.proposal
    require((proposal.subnet, proposal.validator_hotkey, proposal.intent_id, proposal.report_id)
            == (trust.core.subnet, enrollment.validator, intent.id, report.id), "FOREIGN_WEIGHT_SUBMISSION")
    history = (decode_record(tuple[ArchivedRound, ...], (state / "history.json").read_bytes())
               if trust.intent(intent).wire_type == IncentiveIntent.wire_type else ())

    def observe(block):
        return observe_report_weights(reader, proposal, trust, intent, report, enrollment.validator,
                                      dict(enrollment.seats), now=clock(), max_age=MAX_HEAD_AGE, block=block,
                                      history=history)

    return _scan_submission(reader, record, state, clock, observe)


def _scan_submission(reader, record: Submission, state: Path, clock, observe) -> str:
    if (state / "application.json").exists():
        return "APPLIED"
    if (state / "rejected.json").exists():
        return "REJECTED_ON_CHAIN"
    proposal = record.proposal
    head = finalized_subnet(reader, proposal.subnet, clock(), MAX_HEAD_AGE)
    inclusion = state / "inclusion.json"
    cursor = state / "scan-height"
    start = int(cursor.read_text()) if cursor.exists() else proposal.observed_height + 1
    included = json.loads(inclusion.read_bytes()) if inclusion.exists() else None
    for height in range(start, min(start + SCAN_BLOCKS, head.height + 1)):
        block = reader.block_hash(height)
        events = reader.events(block)
        if included is None:
            raw = reader.extrinsics(block)
            matching = [index for index, extrinsic in enumerate(raw)
                        if blake2b(bytes.fromhex(extrinsic[2:]), digest_size=32).hexdigest() == record.extrinsic]
            require(len(matching) <= 1, "AMBIGUOUS_EXTRINSIC_HASH")
            if matching:
                index = matching[0]
                result = [event for event in events if event.pallet == "System" and event.extrinsic == index
                          and event.name in ("ExtrinsicSuccess", "ExtrinsicFailed")]
                require(len(result) == 1, "UNCONFIRMED_EXTRINSIC_RESULT")
                details = {"height": height, "block": block, "extrinsic": record.extrinsic, "index": index}
                if result[0].name == "ExtrinsicFailed":
                    persist_once(state / "rejected.json", canonical(details))
                    return "REJECTED_ON_CHAIN"
                if proposal.commit_reveal:
                    require(any(event.pallet == "SubtensorModule" and event.name == "TimelockedWeightsCommitted"
                                and event.extrinsic == index and event.attributes == (proposal.validator_hotkey,
                                    proposal.subnet.netuid, f"0x{record.ciphertext}", record.reveal_round)
                                for event in events), "COMMIT_EVENT_MISMATCH")
                persist_once(inclusion, canonical(details))
                included = details

        if included and any(event.pallet == "SubtensorModule" and event.name == "WeightsSet"
                            and event.attributes == (proposal.subnet.netuid, proposal.validator_uid) for event in events):
            updates = reader.value("SubtensorModule", "LastUpdate", (proposal.subnet.netuid,), block)
            require(isinstance(updates, (list, tuple)) and len(updates) > proposal.validator_uid
                    and updates[proposal.validator_uid] == included["height"], "WEIGHT_APPLICATION_NOT_ATTRIBUTABLE")
            if not proposal.commit_reveal:
                require(height == included["height"] and any(event.pallet == "SubtensorModule"
                        and event.name == "WeightsSet" and event.extrinsic == included["index"] for event in events),
                        "WEIGHT_APPLICATION_NOT_ATTRIBUTABLE")
            observed = observe(block)
            persist_once(state / "application.json", canonical({"application": asdict(observed), "inclusion": included}))
            return "APPLIED"
        temporary = cursor.with_suffix(".next")
        temporary.write_text(str(height + 1), encoding="ascii")
        temporary.replace(cursor)
    return "AWAITING_FINALIZED_APPLICATION" if included else "AWAITING_FINALIZED_INCLUSION"
