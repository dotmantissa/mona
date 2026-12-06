from __future__ import annotations

from argparse import ArgumentParser
import csv
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mona_subnet.authorization import endorse_report, issue_report, sign_weight_approval, verify_journal
from mona_subnet.build_runner import BuildSpec
from mona_subnet.journal import replay_snapshot
from mona_subnet.neuron_chain import GENESIS, validator_wallet
from mona_subnet.scoring import verify_report
from mona_subnet.verdict import Outcome
from mona_subnet.chain import WeightProposal, observe_report_weights, propose_weights
from mona_subnet.experiment import Study, compare
from mona_subnet.incentives import ArchivedRound
from mona_subnet.shared_receipts import SharedPolicy, SharedReceipt, SharedTranscript, attest_transcript, verify_receipt
from mona_subnet.simulation import simulate
from mona_subnet.wire import Envelope, ProtocolError, canonical, decode_record, hex_bytes, require, sign

from .config import Profile, bounded_read
from .deployment import launch
from .doctor import diagnose
from .models import InstallPlan
from .recall import Match, recall, snapshot
from .revocations import RevocationBundle
from .wheels import inspect_plan, wheel_paths, wheel_sha256


def _parser() -> ArgumentParser:
    parser = ArgumentParser(prog="mona", description="Witness-backed Python wheel release admission")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "upgrade", "doctor", "recall", "inventory", "reconcile", "revocations", "weights", "endorse"):
        command = commands.add_parser(name)
        command.add_argument("--profile", type=Path, required=name != "doctor")
        command.add_argument("--json", action="store_true")
        if name in {"check", "upgrade", "doctor"}:
            command.add_argument("--lock", type=Path, required=name != "doctor")
        if name == "doctor":
            command.add_argument("--pm2", type=Path)
            command.add_argument("--build-spec", type=Path)
        if name == "upgrade":
            mode = command.add_mutually_exclusive_group(required=True)
            mode.add_argument("--promote", action="store_true")
            mode.add_argument("--dry-run", action="store_true")
        if name == "recall":
            command.add_argument("--inventory", type=Path, required=True)
            command.add_argument("--csv", action="store_true")
            command.add_argument("--notify", action="store_true")
        if name == "inventory":
            command.add_argument("action", choices=("export",))
            command.add_argument("--key", type=Path, required=True)
        if name == "revocations":
            command.add_argument("action", choices=("import",))
            command.add_argument("--feed", type=Path, required=True)
        if name == "weights":
            command.add_argument("action", choices=("propose", "observe"))
            command.add_argument("--proposal", type=Path)
            command.add_argument("--block", help="finalized application block hash (observe only)")
            command.add_argument("--history", type=Path, help="canonical signed round archive used by the weight proposal")
        if name == "endorse":
            command.add_argument("--journal", type=Path, required=True)
            mode = command.add_mutually_exclusive_group(required=True)
            mode.add_argument("--issuer")
            mode.add_argument("--proposal", type=Path)
            command.add_argument("--key", type=Path)
            command.add_argument("--block")
            command.add_argument("--issue-at", type=int, help="issue a report from a closed journal at this evaluation time")
    study = commands.add_parser("compare")
    study.add_argument("--study", type=Path, required=True)
    simulator = commands.add_parser("simulate")
    simulator.add_argument("--seed", type=int, default=677)
    simulator.add_argument("--rounds", type=int, default=500)
    simulator.add_argument("--false-allow-bonus", type=int, default=10_000)
    receipt = commands.add_parser("receipt", help="prepare or verify a shared build receipt without deploying")
    receipt.add_argument("--policy", type=Path, required=True)
    receipt_actions = receipt.add_subparsers(dest="action", required=True)
    for name in ("prepare", "attest"):
        journal = receipt_actions.add_parser(name)
        journal.add_argument("--intent", type=Path, required=True)
        journal.add_argument("--journal", type=Path, required=True)
        if name == "attest":
            journal.add_argument("--issuer", required=True)
            journal.add_argument("--key", type=Path, required=True)
    assembly = receipt_actions.add_parser("assemble")
    assembly.add_argument("--transcript", type=Path, required=True)
    assembly.add_argument("--attestation", type=Path, action="append", required=True)
    assembly.add_argument("--build-key", required=True)
    verification = receipt_actions.add_parser("verify")
    verification.add_argument("--receipt", type=Path, required=True)
    verification.add_argument("--build-key", required=True)
    verification.add_argument("--wheel", type=Path, required=True)
    launcher = commands.add_parser("launch")
    launcher.add_argument("--root", type=Path, required=True)
    return parser


def _signing_key(path: Path) -> Ed25519PrivateKey:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "r", encoding="ascii") as source:
        info = os.fstat(source.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                "UNSAFE_RECEIPT_SIGNING_KEY")
        raw = source.read(66).strip()
    hex_bytes(raw, 32)
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw))


def _print(value: object) -> None:
    print(json.dumps(value, sort_keys=True))


def _shared_receipt(args) -> int:
    policy = decode_record(SharedPolicy, bounded_read(args.policy))
    now = int(time.time())
    if args.action in ("prepare", "attest"):
        envelope = Envelope.from_bytes(bounded_read(args.intent))
        intent = policy.intent(envelope)
        snapshot = replay_snapshot(args.journal, envelope, policy, intent.core.reveal_close)
        transcript = SharedTranscript.from_snapshot(envelope, snapshot)
        if args.action == "prepare":
            sys.stdout.buffer.write(canonical(asdict(transcript)))
        else:
            signer = _signing_key(args.key)
            attestation = attest_transcript(policy, transcript, snapshot, args.issuer, signer.sign, now=now)
            sys.stdout.buffer.write(attestation.to_bytes())
        return 0
    if args.action == "assemble":
        require(3 <= len(args.attestation) <= 4, "NOTARY_QUORUM_REQUIRED")
        transcript = decode_record(SharedTranscript, bounded_read(args.transcript))
        attestations = (Envelope.from_bytes(bounded_read(path)) for path in args.attestation)
        receipt = SharedReceipt(transcript, tuple(sorted(attestations, key=lambda attestation: attestation.issuer)))
        verify_receipt(policy, receipt, expected_build_key=args.build_key, now=now)
        sys.stdout.buffer.write(canonical(asdict(receipt)))
        return 0
    receipt = decode_record(SharedReceipt, bounded_read(args.receipt))
    evaluation = verify_receipt(policy, receipt, expected_build_key=args.build_key, now=now)
    if evaluation.status == "MATCH":
        if args.wheel.name != evaluation.filename:
            evaluation = replace(evaluation, status="MISMATCH", reason="STAGED_FILENAME_MISMATCH")
        elif wheel_sha256(args.wheel) != evaluation.candidate_digest:
            evaluation = replace(evaluation, status="MISMATCH", reason="STAGED_DIGEST_MISMATCH")
    _print(asdict(evaluation))
    return {"MATCH": 0, "MISMATCH": 10, "UNKNOWN": 11}[evaluation.status]


def _endorse(profile: Profile, args) -> bytes:
    config = profile.authorization()
    require(config is not None, "REPORT_AUTHORIZATION_MISSING")
    trust = profile.round_trust()
    intent = profile.document("intent")
    now = int(time.time())
    if args.issuer is not None:
        require(config["mode"] == "endorsements" and args.key is not None and args.block is None,
                "ENDORSEMENT_SIGNER_REQUIRED")
        keys = profile.endorsement_keys(config)
        signer = _signing_key(args.key).sign
        if args.issue_at is not None:
            snapshot = replay_snapshot(args.journal, intent, trust, args.issue_at)
            return issue_report(trust, intent, snapshot, keys, args.issuer, signer, now=now).to_bytes()
        report = profile.document("report")
        evaluated = verify_report(trust, intent, report, alternate_keys=keys).evaluated_at
        snapshot = replay_snapshot(args.journal, intent, trust, evaluated)
        return endorse_report(trust, intent, report, snapshot, keys, args.issuer, signer, now=now).to_bytes()
    require(config["mode"] == "chain-weights" and args.block is not None and args.key is None and args.issue_at is None,
            "WEIGHT_APPROVAL_BLOCK_REQUIRED")
    report = profile.document("report")
    evaluated = verify_report(trust, intent, report).evaluated_at
    snapshot = replay_snapshot(args.journal, intent, trust, evaluated)
    verify_journal(trust, intent, report, snapshot, now=now)
    proposal = decode_record(WeightProposal, bounded_read(args.proposal))
    validator = proposal.validator_hotkey
    require(trust.core.subnet.genesis == GENESIS and validator in config["validators"], "UNENROLLED_TESTNET_VALIDATOR")
    with profile.chain() as (reader, chain):
        proof = observe_report_weights(reader, proposal, trust, intent, report, validator, config["seats"], now=now,
                                       max_age=chain["max_age"], block=args.block, history=profile.weight_history(config))
    try:
        signer = validator_wallet(validator).hotkey.sign
    except ImportError as error:
        raise ProtocolError("BITTENSOR_SDK_UNAVAILABLE") from error
    return canonical(asdict(sign_weight_approval(proposal, proof.block, signer)))


def _preflight(args) -> int:
    require((args.profile is None) == (args.lock is None), "DOCTOR_REQUIRES_PROFILE_AND_LOCK_TOGETHER")
    spec = decode_record(BuildSpec, bounded_read(args.build_spec)) if args.build_spec else None
    pm2 = args.pm2.absolute() if args.pm2 else None
    settings = {"expected_epoch": spec.source_date_epoch if spec else None}
    if args.profile is None:
        result = diagnose(None, {}, None, pm2=pm2, **settings)
    else:
        profile = Profile.read(args.profile)
        plan = decode_record(InstallPlan, bounded_read(args.lock))
        source = profile.path(profile.data["wheelhouse"])
        core = profile.round_trust().core
        require(spec is None or spec.source_bundle == core.source_bundle, "UNAPPROVED_BUILD_SPEC")
        result = diagnose(plan, inspect_plan(plan, wheel_paths(plan, source)), profile.data.get("sdk_major"),
                          core=core, pm2=pm2 or Path(profile.deployment.pm2), **settings)
    _print(result)
    return 10 if result["issues"] else 0


def _ingest(profile: Profile, path: Path) -> None:
    signed = Envelope.from_bytes(bounded_read(path))
    bundle = profile.authority.verify(signed, RevocationBundle)
    state = profile.state
    state.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    result = state.import_revocations(profile.data["id"], bundle, signed.id, int(time.time()), persist=True)
    _print({"version": result.version, "active": [item.id for item in result.active]})


def _recall(profile: Profile, directory: Path, *, notify: bool, csv_output: bool) -> int:
    roster = profile.fleet
    require(bool(roster), "INVENTORY_ROSTER_MISSING")
    inventories: dict[str, Envelope] = {}
    invalid: set[str] = set()
    for alias in roster:
        try:
            inventories[alias] = Envelope.from_bytes(bounded_read(directory / f"{alias}.json"))
        except FileNotFoundError:
            pass
        except (OSError, ProtocolError):
            invalid.add(alias)
    state = profile.state
    now = int(time.time())
    scope = profile.data["id"]
    revocations = state.revocations(scope)
    findings = tuple(Match(item.deployment, "UNKNOWN", reason="INVALID_INVENTORY_ENVELOPE")
                     if item.deployment in invalid else item for item in recall(
                         scope, revocations, roster, inventories, now=now, max_age=profile.data.get("inventory_max_age", 3600)))
    if csv_output:
        writer = csv.DictWriter(sys.stdout, fieldnames=list(Match.__dataclass_fields__))
        writer.writeheader()
        writer.writerows(asdict(item) for item in findings)
    else:
        _print({"revocation_version": revocations.version, "feed_fresh": now < revocations.expires_at,
                "findings": [asdict(item) for item in findings]})
    if notify:
        for item in findings:
            if item.notification_id and state.claim_alert(scope, item.notification_id):
                print(f"Mona recall {item.revocation_id}: {item.deployment} {item.position}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "launch":
            launch(args.root.absolute())
            return 0
        if args.command == "compare":
            _print(compare(decode_record(Study, bounded_read(args.study))))
            return 0
        if args.command == "simulate":
            _print(simulate(args.seed, args.rounds, args.false_allow_bonus))
            return 0
        if args.command == "doctor":
            return _preflight(args)
        if args.command == "receipt":
            return _shared_receipt(args)
        profile = Profile.read(args.profile)
        if args.command == "endorse":
            sys.stdout.buffer.write(_endorse(profile, args))
            return 0
        if args.command == "weights":
            now = int(time.time())
            with profile.chain() as (reader, config):
                trust = profile.round_trust()
                intent, report = profile.document("intent"), profile.document("report")
                settings = profile.data["weights"]
                history = decode_record(tuple[ArchivedRound, ...], bounded_read(args.history)) if args.history else ()
                if args.action == "propose":
                    require(args.block is None, "BLOCK_FOR_OBSERVE_ONLY")
                    proposal = propose_weights(reader, trust, intent, report,
                                               settings["validator"], settings["seats"], now=now,
                                               max_age=config["max_age"], history=history)
                    sys.stdout.buffer.write(canonical(asdict(proposal)))
                else:
                    require(args.proposal is not None, "WEIGHT_PROPOSAL_MISSING")
                    proposal = decode_record(WeightProposal, bounded_read(args.proposal))
                    _print(asdict(observe_report_weights(
                        reader, proposal, trust, intent, report,
                        settings["validator"], settings["seats"], now=now, max_age=config["max_age"], block=args.block,
                        history=history,
                    )))
            return 0
        if args.command == "revocations":
            _ingest(profile, args.feed)
            return 0
        if args.command == "recall":
            return _recall(profile, args.inventory, notify=args.notify, csv_output=args.csv)
        if args.command == "inventory":
            operator = profile.operator()
            authority = profile.fleet.get(operator.deployment.alias)
            key = _signing_key(args.key)
            require(authority is not None and key.public_key().public_bytes_raw() == authority.key.public_bytes_raw(),
                    "UNAUTHORIZED_RECEIPT_SIGNER")
            sys.stdout.buffer.write(sign(snapshot(operator), authority.issuer, key.sign).to_bytes())
            return 0
        if args.command == "reconcile":
            observed = profile.operator().reconcile()
            _print(asdict(observed) if observed else {"status": "UNCONFIRMED"})
            return 0 if observed else 11
        plan = decode_record(InstallPlan, bounded_read(args.lock))
        source = profile.path(profile.data["wheelhouse"])
        operator = profile.operator()
        if args.command == "upgrade" and args.promote:
            result = operator.upgrade(plan, source)
            decision = result.decision
            _print(asdict(result))
        else:
            decision = operator.check(plan, source)
            _print(asdict(decision))
        return {Outcome.ALLOW: 0, Outcome.HOLD: 10, Outcome.UNKNOWN: 11}[decision.outcome]
    except ProtocolError as error:
        _print({"error": str(error)})
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error):
        _print({"error": "LOCAL_INPUT_OR_STATE_ERROR"})
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
