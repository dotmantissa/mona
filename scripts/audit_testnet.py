from __future__ import annotations

from argparse import ArgumentParser
from dataclasses import asdict
from datetime import UTC, datetime
from hashlib import blake2b
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from mona_subnet.chain import ChainUnavailable, SubstrateReader, WeightProposal, _subnet_at, finalized_subnet
from mona_subnet.neuron_chain import MIN_CAPACITY_VALIDATORS, Submission
from mona_subnet.wire import ProtocolError, canonical, decode_record, digest, framed_hash, require


ENDPOINT = "wss://test.finney.opentensor.ai:443"
GENESIS = "8f9cf856bf558a14440e75569c9e58594757048d7b3a84b5d25f6bd978263105"
NETUID = 677
QUICKNET_GENESIS = 1_692_803_367
QUICKNET_PERIOD = 3
SETTINGS = (
    "Tempo", "RevealPeriodEpochs", "CommitRevealWeightsEnabled", "WeightsVersionKey", "WeightsSetRateLimit",
    "MinAllowedWeights", "MaxWeightsLimit", "LastEpochBlock", "PendingEpochAt", "SubnetEpochIndex",
)


def preflight(reader, subnet, *, now, replacement=False, agreement_only=False):
    require(subnet.genesis == GENESIS and subnet.netuid == NETUID, "WRONG_TESTNET_SUBNET")
    head = finalized_subnet(reader, subnet, now, 180)

    def storage(name, keys=(NETUID,)):
        return reader.value("SubtensorModule", name, keys, head.block)

    seats = storage("SubnetworkN")
    permits = storage("ValidatorPermit")
    require(type(seats) is int and type(permits) is list and len(permits) == seats
            and all(type(value) is bool for value in permits), "INVALID_PERMIT_SNAPSHOT")
    settings = {name: storage(name) for name in SETTINGS}
    settings["CommitRevealWeightsVersion"] = storage("CommitRevealWeightsVersion", ())
    settings["StakeThreshold"] = reader.rpc.query("SubtensorModule", "StakeThreshold", [],
                                                   block_hash=f"0x{head.block}").value
    runtime = reader.rpc.rpc_request("state_getRuntimeVersion", [f"0x{head.block}"])["result"]["specVersion"]
    permitted_uids = [uid for uid, permit in enumerate(permits) if permit]
    witness_slots = seats - len(permitted_uids)
    required_witness_slots = 6 if replacement else 5
    required_validator_permits = MIN_CAPACITY_VALIDATORS if agreement_only else 3
    blockers = []
    if len(permitted_uids) < required_validator_permits:
        blockers.append({"code": "INSUFFICIENT_VALIDATOR_PERMITS", "missing": required_validator_permits - len(permitted_uids)})
    if witness_slots < required_witness_slots:
        blockers.append({"code": "INSUFFICIENT_NONVALIDATOR_UIDS", "missing": required_witness_slots - witness_slots})
    if any(settings[name] is None for name in ("Tempo", "MinAllowedWeights", "MaxWeightsLimit", "WeightsVersionKey",
                                               "WeightsSetRateLimit", "StakeThreshold", "CommitRevealWeightsEnabled")):
        blockers.append({"code": "MISSING_RUNTIME_SETTINGS"})
    if (settings["CommitRevealWeightsEnabled"] is not True or settings["CommitRevealWeightsVersion"] != 4
            or settings["RevealPeriodEpochs"] is None):
        blockers.append({"code": "UNSUPPORTED_COMMIT_REVEAL_CONFIGURATION"})
    return {"netuid": NETUID, "block": head.block, "height": head.height, "observed_at": head.observed_at,
            "runtime_spec_version": runtime, "permitted_uids": permitted_uids, "nonvalidator_uids": witness_slots,
            "required_witness_slots": required_witness_slots, "required_validator_permits": required_validator_permits,
            "settings": settings, "blockers": blockers, "topology_and_settings_present": not blockers,
            "acceptance_verified": False}


def epoch_snapshot(reader, subnet, block, *, now):
    require(subnet.genesis == GENESIS and subnet.netuid == NETUID, "WRONG_TESTNET_SUBNET")
    block = block.removeprefix("0x")
    digest(block)
    latest = finalized_subnet(reader, subnet, now, 180)
    height = reader.block_number(block)
    require(height <= latest.height and reader.block_hash(height) == block, "EPOCH_SNAPSHOT_NOT_FINALIZED")
    head = _subnet_at(reader, subnet, block)

    def storage(name, *keys):
        return reader.value("SubtensorModule", name, (NETUID, *keys), head.block)

    require(storage("LastEpochBlock") == height, "NOT_A_FINALIZED_EPOCH_BOUNDARY")
    count = storage("SubnetworkN")
    require(type(count) is int and 0 < count <= 64, "EPOCH_SNAPSHOT_UID_BOUND_EXCEEDED")
    names = ("ValidatorPermit", "Active", "StakeWeight", "Consensus", "Incentive", "ValidatorTrust", "LastUpdate")
    vectors = {name: storage(name) for name in names}
    require(all(type(value) is list and len(value) == count for value in vectors.values()), "INCOMPLETE_EPOCH_VECTORS")
    hotkeys = [storage("Keys", uid) for uid in range(count)]
    require(all(type(key) is str and key for key in hotkeys) and len(set(hotkeys)) == count, "INVALID_EPOCH_HOTKEY_MAPPING")
    rows = {uid: storage("Weights", uid) for uid, permit in enumerate(vectors["ValidatorPermit"]) if permit is True}
    runtime = reader.rpc.rpc_request("state_getRuntimeVersion", [f"0x{head.block}"])["result"]["specVersion"]
    return {"netuid": NETUID, "block": head.block, "height": height, "runtime_spec_version": runtime,
            "observed_at": head.observed_at, "hotkeys": hotkeys, "vectors": vectors, "validator_weight_rows": rows,
            "kappa": reader.rpc.query("SubtensorModule", "Kappa", [NETUID], block_hash=f"0x{head.block}").value,
            "source": "FINALIZED_CHAIN_EPOCH", "acceptance_verified": False}


def contrast_epochs(baseline, deviation, deviator, miner):
    common = ("netuid", "runtime_spec_version", "hotkeys", "kappa")
    require(all(baseline[name] == deviation[name] for name in common)
            and baseline["height"] < deviation["height"], "EPOCH_CONTROLS_DIFFER")
    first, second = baseline["vectors"], deviation["vectors"]
    require(all(first[name] == second[name] for name in ("ValidatorPermit", "Active", "StakeWeight")),
            "VALIDATOR_STAKE_OR_ELIGIBILITY_CHANGED")
    permitted = [uid for uid, enabled in enumerate(first["ValidatorPermit"]) if enabled]
    require(len(permitted) == 3 and deviator in permitted and miner not in permitted
            and type(miner) is int and 0 <= miner < len(first["Active"])
            and all(first["Active"][uid] and first["StakeWeight"][uid] > 0 for uid in permitted),
            "DEVIATION_EXPERIMENT_TOPOLOGY_MISSING")
    honest = [uid for uid in permitted if uid != deviator]
    original_rows, new_rows = baseline["validator_weight_rows"], deviation["validator_weight_rows"]
    require(all(original_rows[uid] == new_rows[uid] for uid in honest), "HONEST_VALIDATOR_ROW_CHANGED")
    require(len({tuple(tuple(pair) for pair in original_rows[uid]) for uid in permitted}) == 1,
            "NO_MATCHED_HONEST_BASELINE")
    all_stake = sum(first["StakeWeight"][uid] for uid in permitted)
    honest_stake = sum(first["StakeWeight"][uid] for uid in honest)
    require(honest_stake * 65535 > baseline["kappa"] * all_stake, "HONEST_STAKE_BELOW_CONSENSUS_THRESHOLD")
    raised = dict(new_rows[deviator])
    before = first["Consensus"][miner]
    after = second["Consensus"][miner]
    denominator = sum(raised.values())
    numerator = raised.get(miner, 0) * 65535
    require(denominator > 0 and numerator > (after + 1) * denominator, "DEVIATOR_DID_NOT_OVERRATE_TARGET")
    consistent = (abs(after - before) <= 1 and second["ValidatorTrust"][deviator] < first["ValidatorTrust"][deviator]
                  and second["Incentive"][miner] <= first["Incentive"][miner] + 1)
    return {"source": "FINALIZED_EPOCH_CONTRAST", "baseline": baseline, "deviation": deviation,
            "deviator_uid": deviator, "target_uid": miner, "deviator_input_u16_floor": numerator // denominator,
            "honest_stake_u16_units": honest_stake, "active_stake_u16_units": all_stake,
            "observed_consistent_with_clipping": consistent,
            "acceptance_verified": False}


def _extrinsic(reader, claim, name, event_name, attributes):
    block = reader.block_hash(claim["height"])
    require(block == claim["block"].removeprefix("0x"), "HISTORICAL_BLOCK_HASH_MISMATCH")
    entries = reader.rpc.get_block(block_hash=f"0x{block}")["extrinsics"]
    matches = [(index, entry.value) for index, entry in enumerate(entries)
               if entry.value.get("extrinsic_hash") == claim["extrinsic"]]
    require(len(matches) == 1, "EXTRINSIC_MISSING_OR_AMBIGUOUS")
    index, extrinsic = matches[0]
    call = extrinsic["call"]
    require(call["call_module"] == "SubtensorModule" and call["call_function"] == name, "WRONG_EXTRINSIC_CALL")
    events = reader.events(block)
    matching = [event for event in events if (event.pallet, event.name, event.extrinsic, event.attributes)
                == ("SubtensorModule", event_name, index, attributes)]
    require(len(matching) == 1, "EXPECTED_EXTRINSIC_EVENT_MISSING_OR_AMBIGUOUS")
    success = [event for event in events if (event.pallet, event.name, event.extrinsic)
               == ("System", "ExtrinsicSuccess", index)]
    require(len(success) == 1, "EXTRINSIC_NOT_SUCCESSFUL")
    return extrinsic, {**claim, "call": name, "event": asdict(matching[0]), "system_event": asdict(success[0])}


def _observe(bundle, block, max_age=120):
    with TemporaryDirectory(prefix="mona-testnet-audit-") as directory:
        work = Path(directory)
        proof = bundle["round"]
        proposal = proof["proposal"]
        core = json.loads(proof["intent"]["payload"])["body"]["core"]
        inputs = {**{name: proof[name] for name in ("intent", "report", "roster", "proposal")}, "core": core}
        for name, data in inputs.items():
            (work / f"{name}.json").write_bytes(canonical(data))
        sections = {
            "deployment": {},
            "authority": {},
            "round": {"candidate_embargoed": True, "core": "core.json", "roster": "roster.json"},
            "keys": proof["keys"],
            "documents": {name: f"{name}.json" for name in ("intent", "report")},
            "chain": {"url": ENDPOINT, "owner": "not-used-by-weights-command", "statement": "unused", "max_age": max_age},
            "weights": {"validator": proposal["validator_hotkey"]},
            "weights.seats": proof["seats"],
        }
        lines = ['id = "testnet-audit"', 'state = "state.sqlite"', 'wheelhouse = "incoming"']
        for section, values in sections.items():
            lines.extend([f"[{section}]", *(f"{key} = {json.dumps(value)}" for key, value in values.items())])
        profile = work / "ops.toml"
        profile.write_text("\n".join(lines), encoding="utf-8")
        command = [sys.executable, "-m", "mona.cli", "weights", "--profile", str(profile), "observe", "--proposal",
                   str(work / "proposal.json"), "--block", block]
        result = subprocess.run(command, capture_output=True, text=True, timeout=90)
        output = json.loads(result.stdout)
        if output.get("error") in {"CHAIN_READ_UNAVAILABLE", "CHAIN_HEAD_NOT_FRESH", "CHAIN_CLIENT_UNAVAILABLE"}:
            raise ChainUnavailable(output["error"])
        return {"exit_code": result.returncode, "output": output}


def audit(bundle, snapshot_height, application_block):
    proof = bundle["round"]
    proposal = decode_record(WeightProposal, canonical(proof["proposal"]))
    require(proposal.subnet.genesis == GENESIS and proposal.subnet.netuid == NETUID, "WRONG_TESTNET_SUBNET")
    reader = SubstrateReader(ENDPOINT)
    try:
        head = finalized_subnet(reader, proposal.subnet, int(time.time()), 120)
        height = head.height if snapshot_height is None else snapshot_height
        require(head.height >= height >= bundle["commit"]["height"], "SNAPSHOT_NOT_FINALIZED_OR_TOO_EARLY")
        block = reader.block_hash(height)

        def storage(item, *keys, at=block):
            return reader.rpc.query("SubtensorModule", item, list(keys), block_hash=f"0x{at}").value

        registration, registration_receipt = _extrinsic(reader, bundle["registration"], "register_network_with_identity",
                                                        "NetworkAdded", (NETUID, 1))
        activation, activation_receipt = _extrinsic(reader, bundle["activation"], "start_call",
                                                    "FirstEmissionBlockNumberSet", (NETUID, bundle["activation"]["height"] + 1))
        owner = storage("SubnetOwner", NETUID)
        require(owner == head.owner == registration["address"] == activation["address"], "SUBNET_OWNER_CHANGED_OR_WRONG_SIGNER")
        require(storage("NetworkRegisteredAt", NETUID) == bundle["registration"]["height"]
                and storage("FirstEmissionBlockNumber", NETUID) == bundle["activation"]["height"] + 1
                and storage("SubtokenEnabled", NETUID) is True, "SUBNET_LIFECYCLE_STORAGE_MISMATCH")
        identity = storage("SubnetIdentitiesV3", NETUID)
        require(identity["subnet_name"] == "Mona" and identity["github_repo"] == "https://github.com/dotmantissa/mona",
                "SUBNET_IDENTITY_MISMATCH")
        targets = dict(zip((proposal.validator_uid, *proposal.uids), (proposal.validator_hotkey, *proposal.hotkeys), strict=True))
        require(proposal.validator_uid == 0 and proposal.uids == (1, 2)
                and storage("SubnetOwnerHotkey", NETUID) == proposal.validator_hotkey, "WRONG_SUBNET_OWNER_HOTKEY")
        for uid, hotkey in targets.items():
            require(storage("Keys", NETUID, uid) == hotkey and storage("Uids", NETUID, hotkey) == uid, "UID_MAPPING_CHANGED")
        witnesses = [_extrinsic(reader, claim, "register_limit", "NeuronRegistered", (NETUID, uid, targets[uid]))[1]
                     for uid, claim in zip(proposal.uids, bundle["witnesses"], strict=True)]
        committed = bundle["commit"]
        extrinsic, commit_receipt = _extrinsic(reader, committed, "commit_timelocked_mechanism_weights",
                                               "TimelockedWeightsCommitted",
                                               (proposal.validator_hotkey, NETUID, committed["ciphertext_hash"], committed["drand_round"]))
        require(extrinsic["address"] == proposal.validator_hotkey, "COMMIT_SIGNER_MISMATCH")
        commit_block = committed["block"].removeprefix("0x")
        epoch = storage("SubnetEpochIndex", NETUID, at=commit_block)
        commit_parameters = {name: storage(name, NETUID, at=commit_block) for name in SETTINGS}
        commit_parameters.update({name: storage(name, at=commit_block) for name in ("CommitRevealWeightsVersion", "StakeThreshold")})
        commit_parameters["ValidatorPermit"] = storage("ValidatorPermit", NETUID, at=commit_block)[proposal.validator_uid]
        arguments = extrinsic["call"]["call_args"]
        if isinstance(arguments, list):
            arguments = {item["name"]: item["value"] for item in arguments}
        require(arguments["commit_reveal_version"] == commit_parameters["CommitRevealWeightsVersion"]
                and arguments["netuid"] == NETUID and arguments["mecid"] == 0
                and arguments["reveal_round"] == committed["drand_round"], "COMMIT_PARAMETERS_MISMATCH")
        queue = storage("TimelockedWeightCommits", NETUID, epoch, at=commit_block)
        entries = [(commit_height, encrypted, reveal_round) for hotkey, commit_height, encrypted, reveal_round in queue
                   if hotkey == proposal.validator_hotkey]
        require(len(entries) == 1, "COMMIT_QUEUE_ENTRY_MISSING_OR_AMBIGUOUS")
        commit_height, ciphertext, reveal = entries[0]
        digest = "0x" + blake2b(bytes.fromhex(ciphertext[2:]), digest_size=32).hexdigest()
        require((commit_height, digest, reveal) == (committed["height"], committed["ciphertext_hash"], committed["drand_round"]),
                "COMMIT_QUEUE_ENTRY_MISMATCH")
        parent_block = reader.block_hash(commit_height - 1)
        previous_update = storage("LastUpdate", NETUID, at=parent_block)[proposal.validator_uid]
        require(previous_update == 0 or commit_height - previous_update >= commit_parameters["WeightsSetRateLimit"],
                "COMMIT_RATE_LIMIT_HISTORY_MISMATCH")
        observed = _observe(bundle, committed["block"])
        require(observed == {"exit_code": 2, "output": {"error": "WEIGHTS_APPLICATION_UNCONFIRMED"}}, "COMMIT_IS_NOT_APPLICATION")
        settings = {name: storage(name, NETUID) for name in SETTINGS}
        settings.update({name: storage(name) for name in ("CommitRevealWeightsVersion", "StakeThreshold")})
        settings["ValidatorPermit"] = storage("ValidatorPermit", NETUID)[proposal.validator_uid]
        prior_row = storage("Weights", NETUID, proposal.validator_uid, at=commit_block)
        seconds = QUICKNET_GENESIS + (reveal - 1) * QUICKNET_PERIOD
        runtime = reader.rpc.rpc_request("state_getRuntimeVersion", [f"0x{block}"])["result"]
        result = {"network": "Bittensor public testnet", "genesis": GENESIS, "netuid": NETUID,
                  "snapshot": {"height": height, "block": block, "observed_at": reader.value("Timestamp", "Now", (), block) // 1000,
                               "spec_version": runtime["specVersion"]},
                  "registration": registration_receipt, "activation": activation_receipt, "witnesses": witnesses,
                  "owner_consistent_with_registration_and_activation": True, "hotkeys_by_uid": targets,
                  "settings": settings, "commitment": commit_receipt, "drand_not_before_utc": datetime.fromtimestamp(seconds, UTC).isoformat(),
                  "commit_settings": commit_parameters, "last_validator_update_before_commit": previous_update,
                  "stored_row_at_snapshot": storage("Weights", NETUID, proposal.validator_uid),
                  "stored_row_at_commit": prior_row,
                  "report_id": proposal.report_id, "proposal_id": framed_hash("weight-proposal", asdict(proposal)),
                  "commit_only_observation": observed}
        if application_block:
            applied = _observe(bundle, application_block)
            require(applied["exit_code"] == 0, f"APPLICATION_OBSERVATION_FAILED: {applied['output']}")
            observation = applied["output"]
            require(commit_height < observation["height"] <= height and observation["report_id"] == proposal.report_id,
                    "APPLICATION_OUTSIDE_AUDIT")
            parent = reader.block_hash(observation["height"] - 1)
            require(all(storage("LastUpdate", NETUID, at=at)[proposal.validator_uid] == commit_height
                        for at in (parent, observation["block"])),
                    "ANOTHER_WEIGHT_UPDATE_PRECEDED_APPLICATION")
            events = reader.events(observation["block"])
            result["application"] = {"observation": applied,
                                     "events": [asdict(events[observation[index]]) for index in ("weights_set_event", "confirmation_event")]}
        else:
            result["application"] = None
        return result
    finally:
        reader.close()


def audit_neuron_commit(evidence, application_block=None):
    submission = decode_record(Submission, canonical(evidence["submission"]))
    proposal = submission.proposal
    require(proposal.subnet.genesis == GENESIS and proposal.subnet.netuid == NETUID and proposal.commit_reveal,
            "WRONG_TESTNET_SUBNET")
    claim = evidence["inclusion"]
    reader = SubstrateReader(ENDPOINT)
    try:
        head = finalized_subnet(reader, proposal.subnet, int(time.time()), 180)
        require(head.height >= claim["height"] > proposal.observed_height
                and claim["extrinsic"] == submission.extrinsic, "NEURON_SUBMISSION_NOT_FINALIZED")
        extrinsic, receipt = _extrinsic(reader, {**claim, "extrinsic": f"0x{submission.extrinsic}"},
                                        "commit_timelocked_mechanism_weights", "TimelockedWeightsCommitted",
                                        (proposal.validator_hotkey, NETUID, f"0x{submission.ciphertext}", submission.reveal_round))
        require(extrinsic["address"] == proposal.validator_hotkey, "COMMIT_SIGNER_MISMATCH")
        require(receipt["event"]["extrinsic"] == claim["index"], "COMMIT_INDEX_MISMATCH")
        block = claim["block"]
        epoch = reader.value("SubtensorModule", "SubnetEpochIndex", (NETUID,), block)
        queue = reader.value("SubtensorModule", "TimelockedWeightCommits", (NETUID, epoch), block)
        matching = [(height, blake2b(bytes.fromhex(ciphertext[2:]), digest_size=32).hexdigest(), pulse)
                    for hotkey, height, ciphertext, pulse in queue if hotkey == proposal.validator_hotkey]
        require(matching == [(claim["height"], submission.ciphertext, submission.reveal_round)], "COMMIT_QUEUE_ENTRY_MISMATCH")
        require(not any(event.pallet == "SubtensorModule" and event.name == "WeightsSet" and event.extrinsic == claim["index"]
                        for event in reader.events(block)), "UNEXPECTED_WEIGHT_APPLICATION_IN_COMMIT_EXTRINSIC")
        seconds = QUICKNET_GENESIS + (submission.reveal_round - 1) * QUICKNET_PERIOD
        result = {"netuid": NETUID, "status": "FINALIZED_COMMIT_ONLY", "commitment": receipt, "epoch": epoch,
                  "drand_not_before_utc": datetime.fromtimestamp(seconds, UTC).isoformat(), "finalized_height": head.height}
        if application_block:
            proof = {**evidence["round"], "proposal": asdict(proposal)}
            observation = _observe({"round": proof}, application_block, max_age=180)
            require(observation["exit_code"] == 0, f"APPLICATION_OBSERVATION_FAILED: {observation['output']}")
            applied = observation["output"]
            require(claim["height"] < applied["height"] <= head.height, "APPLICATION_OUTSIDE_AUDIT")
            parent = reader.block_hash(applied["height"] - 1)
            require(all(reader.value("SubtensorModule", "LastUpdate", (NETUID,), at)[proposal.validator_uid]
                        == claim["height"] for at in (parent, applied["block"])), "ANOTHER_WEIGHT_UPDATE_PRECEDED_APPLICATION")
            events = reader.events(applied["block"])
            result.update(status="FINALIZED_APPLICATION", application={"observation": observation, "events": [
                asdict(events[applied[index]]) for index in ("weights_set_event", "confirmation_event")]})
        return result
    finally:
        reader.close()


def main():
    parser = ArgumentParser(description="Reproduce Mona's public NetUID 677 evidence without a wallet")
    current = parser.add_mutually_exclusive_group()
    current.add_argument("--preflight", action="store_true", help="read the finalized testnet experiment prerequisites once")
    parser.add_argument("--replacement", action="store_true", help="require a sixth witness UID in --preflight")
    parser.add_argument("--agreement-only", action="store_true", help="require two permits in --preflight, without a clipping diagnostic")
    current.add_argument("--epoch-block", help="capture rows, consensus and incentives at a finalized epoch boundary")
    current.add_argument("--contrast-epochs", nargs=2, metavar=("CONTROL", "DEVIATION"))
    parser.add_argument("--deviator-uid", type=int)
    parser.add_argument("--target-uid", type=int)
    parser.add_argument("--bundle", type=Path, default=Path("evidence/testnet-677-round.json"))
    parser.add_argument("--snapshot-height", type=int)
    parser.add_argument("--application-block")
    parser.add_argument("--neuron-commit", type=Path, help="verify the SDK daemon's finalized commitment and optional application")
    args = parser.parse_args()
    if args.replacement and not args.preflight:
        parser.error("--replacement requires --preflight")
    if args.agreement_only and not args.preflight:
        parser.error("--agreement-only requires --preflight")
    if args.contrast_epochs and (args.deviator_uid is None or args.target_uid is None):
        parser.error("--contrast-epochs requires --deviator-uid and --target-uid")
    if ((args.preflight or args.epoch_block or args.contrast_epochs)
            and (args.snapshot_height is not None or args.application_block or args.neuron_commit)):
        parser.error("--preflight and --epoch-block cannot be combined with a commitment audit")
    if args.neuron_commit and args.snapshot_height is not None:
        parser.error("--snapshot-height is not applicable to --neuron-commit")
    try:
        from websocket import WebSocketException
    except ImportError:
        print(json.dumps({"error": "CHAIN_EXTRAS_REQUIRED", "acceptance_verified": False}))
        return 2
    if args.preflight or args.epoch_block or args.contrast_epochs:
        reader = None
        try:
            bundle = json.loads(args.bundle.read_text())
            proposal = decode_record(WeightProposal, canonical(bundle["round"]["proposal"]))
            reader = SubstrateReader(ENDPOINT)
            now = int(time.time())
            if args.contrast_epochs:
                first, second = (epoch_snapshot(reader, proposal.subnet, block, now=now) for block in args.contrast_epochs)
                result = contrast_epochs(first, second, args.deviator_uid, args.target_uid)
            else:
                result = (preflight(reader, proposal.subnet, now=now, replacement=args.replacement,
                                    agreement_only=args.agreement_only) if args.preflight
                          else epoch_snapshot(reader, proposal.subnet, args.epoch_block, now=now))
        except ProtocolError as error:
            result = {"netuid": NETUID, "error": str(error), "acceptance_verified": False}
        except (OSError, WebSocketException, KeyError, TypeError, ValueError):
            result = {"netuid": NETUID, "error": "PREFLIGHT_READ_FAILED", "acceptance_verified": False}
        finally:
            if reader is not None:
                reader.close()
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if (result.get("topology_and_settings_present") or result.get("source") == "FINALIZED_CHAIN_EPOCH"
                     or result.get("observed_consistent_with_clipping")) else 2
    bundle = json.loads((args.neuron_commit or args.bundle).read_text())
    for delay in (2, 5, None):
        try:
            receipt = (audit_neuron_commit(bundle, args.application_block) if args.neuron_commit
                       else audit(bundle, args.snapshot_height, args.application_block))
        except (ChainUnavailable, OSError, WebSocketException):
            if delay is None:
                raise
            time.sleep(delay)
        else:
            print(json.dumps(receipt, indent=2, sort_keys=True))
            return


if __name__ == "__main__":
    raise SystemExit(main())
