from __future__ import annotations

from argparse import ArgumentParser
import csv
from dataclasses import asdict
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mona_subnet.verdict import Outcome
from mona_subnet.chain import WeightProposal, observe_weights, propose_weights
from mona_subnet.experiment import Study, compare
from mona_subnet.scoring import QuorumReport
from mona_subnet.wire import Envelope, ProtocolError, canonical, decode_record, hex_bytes, require, sign

from .config import Profile, bounded_read
from .deployment import launch
from .doctor import diagnose
from .models import InstallPlan
from .recall import Match, recall, snapshot
from .revocations import RevocationBundle
from .wheels import inspect_plan, wheel_paths


def _parser() -> ArgumentParser:
    parser = ArgumentParser(prog="mona", description="Witness-backed Python wheel release admission")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "upgrade", "doctor", "recall", "inventory", "reconcile", "revocations", "weights"):
        command = commands.add_parser(name)
        command.add_argument("--profile", type=Path, required=True)
        command.add_argument("--json", action="store_true")
        if name in {"check", "upgrade", "doctor"}:
            command.add_argument("--lock", type=Path, required=True)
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
    study = commands.add_parser("compare")
    study.add_argument("--study", type=Path, required=True)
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
        profile = Profile.read(args.profile)
        if args.command == "weights":
            now = int(time.time())
            with profile.chain() as (reader, config):
                if args.action == "propose":
                    require(args.block is None, "BLOCK_FOR_OBSERVE_ONLY")
                    operator = profile.operator()
                    evidence = profile.evidence()
                    require(evidence.report is not None, "REPORT_MISSING")
                    settings = profile.data["weights"]
                    proposal = propose_weights(reader, operator.gate.trust, evidence.intent, evidence.report,
                                               settings["validator"], settings["seats"], now=now, max_age=config["max_age"])
                    sys.stdout.buffer.write(canonical(asdict(proposal)))
                else:
                    require(args.proposal is not None, "WEIGHT_PROPOSAL_MISSING")
                    proposal = decode_record(WeightProposal, bounded_read(args.proposal))
                    operator = profile.operator()
                    evidence = profile.evidence()
                    trust = operator.gate.trust
                    trust.intent(evidence.intent)
                    require(evidence.report is not None and (proposal.subnet, proposal.intent_id, proposal.report_id)
                            == (trust.core.subnet, evidence.intent.id, evidence.report.id), "FOREIGN_WEIGHT_PROPOSAL")
                    report = trust.verify(evidence.report, QuorumReport, issuer=trust.roster.validator)
                    settings = profile.data["weights"]
                    require(report.intent_id == proposal.intent_id and proposal.validator_hotkey == settings["validator"]
                            and set(proposal.hotkeys) == {settings["seats"][credit.seat_id] for credit in report.credits},
                            "FOREIGN_WEIGHT_PROPOSAL")
                    _print(asdict(observe_weights(reader, proposal, now=now, max_age=config["max_age"], block=args.block)))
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
        if args.command == "doctor":
            result = diagnose(plan, inspect_plan(plan, wheel_paths(plan, source)), profile.data.get("sdk_major"))
            _print(result)
            return 10 if result["issues"] else 0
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
