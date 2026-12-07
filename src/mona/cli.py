from __future__ import annotations

from argparse import ArgumentParser
import csv
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
from secrets import token_hex
import sqlite3
import stat
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mona_subnet.allocation import MODES, TimingTrial, allocate, compare_allocation
from mona_subnet.authorization import endorse_report, issue_report, sign_weight_approval, verify_journal
from mona_subnet.booking import FleetDemand, book_capacity, quote_id
from mona_subnet.build_runner import BuildSpec
from mona_subnet.capacity import Assignment, CapacityPlan, CapacityProof, settle_capacity
from mona_subnet.journal import replay_snapshot
from mona_subnet.neuron_chain import (GENESIS, TESTNET, CapacityApplication, run_capacity_submission, validator_wallet,
                                   verify_capacity_agreement)
from mona_subnet.neurons import _exclusive
from mona_subnet.pilot import PilotFinance, PilotRelease, PilotRun, PilotTerms, pilot_receipt_id, replay_pilot
from mona_subnet.protocol import CandidateOpening, ReleaseCore, candidate_commitment
from mona_subnet.replacement import ReplacementBundle, replay_replacement
from mona_subnet.scoring import verify_report
from mona_subnet.verdict import Outcome
from mona_subnet.chain import (CapacityMiner, SubstrateReader, WeightProposal, observe_capacity_weights,
                               observe_report_weights, propose_capacity_weights, propose_weights)
from mona_subnet.experiment import Study, compare
from mona_subnet.incentives import ArchivedRound
from mona_subnet.shared_receipts import (KeyPin, SharedIntent, SharedPolicy, SharedReceipt, SharedTranscript, attest_transcript,
                                        build_key, canonical_transcript, verify_receipt)
from mona_subnet.shared_status import CertifiedStatus, StatusCheckpoint, extend_status, status_lineage
from mona_subnet.shared_study import DESIGN, DESIGN_ID, compare_shared
from mona_subnet.worker import persist_once
from mona_subnet.simulation import simulate
from mona_subnet.wire import Envelope, ProtocolError, canonical, decode_record, hex_bytes, require, sign

from .config import Profile, bounded_read
from .deployment import launch
from .doctor import diagnose
from .models import InstallPlan
from .recall import Match, recall, snapshot
from .revocations import RevocationBundle
from .shared_gate import merge_recall_status
from .state import State
from .wheels import inspect_plan, wheel_paths, wheel_sha256


def _capacity_inputs(command) -> None:
    command.add_argument("--policy", type=Path, required=True)
    command.add_argument("--plan", type=Path, required=True)
    command.add_argument("--plan-id", required=True)
    command.add_argument("--proofs", type=Path, required=True)
    command.add_argument("--proofs-id", required=True)
    command.add_argument("--epoch", type=int, required=True)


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
    paired = commands.add_parser("compare-shared", help="replay the preregistered three-arm study")
    mode = paired.add_mutually_exclusive_group(required=True)
    mode.add_argument("--describe", action="store_true")
    mode.add_argument("--trials", type=Path)
    paired.add_argument("--observers", type=Path)
    paired.add_argument("--artifacts", type=Path)
    simulator = commands.add_parser("simulate")
    simulator.add_argument("--seed", type=int, default=677)
    simulator.add_argument("--rounds", type=int, default=500)
    simulator.add_argument("--false-allow-bonus", type=int, default=10_000)
    receipt = commands.add_parser("receipt", help="prepare or verify a shared build receipt without deploying")
    receipt.add_argument("--policy", type=Path, required=True)
    receipt_actions = receipt.add_subparsers(dest="action", required=True)
    seal = receipt_actions.add_parser("seal", help="publish a signed intent and hold its opening until after commit close")
    seal.add_argument("--core", type=Path, required=True)
    seal.add_argument("--wheel", type=Path, required=True)
    seal.add_argument("--opening-state", type=Path, required=True)
    seal.add_argument("--key", type=Path, required=True)
    opening = receipt_actions.add_parser("open", help="release the previously sealed candidate in the reveal window")
    opening.add_argument("--opening-state", type=Path, required=True)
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
    status_attestation = receipt_actions.add_parser("status-attest")
    status_attestation.add_argument("--checkpoint", type=Path, required=True)
    status_attestation.add_argument("--history", type=Path)
    status_attestation.add_argument("--state", type=Path, required=True)
    status_attestation.add_argument("--issuer", required=True)
    status_attestation.add_argument("--key", type=Path, required=True)
    status_assembly = receipt_actions.add_parser("status-assemble")
    status_assembly.add_argument("--history", type=Path)
    status_assembly.add_argument("--declaration", type=Path, action="append", required=True)
    capacity = commands.add_parser("capacity", help="replay an approved capacity plan without paying or broadcasting")
    _capacity_inputs(capacity)
    capacity.add_argument("--validator", help="validator hotkey for a read-only testnet weights proposal")
    capacity.add_argument("--miners", type=Path, help="canonical group/hotkey enrollment for testnet weights")
    capacity.add_argument("--proposal", type=Path, help="verify a previously prepared capacity weight row")
    capacity.add_argument("--block", help="finalized weight application block (requires --proposal)")
    capacity.add_argument("--submit-state", type=Path, help="opt in to testnet submission or reconcile an existing attempt")
    capacity.add_argument("--agreement", type=Path, help="replay finalized applications from multiple testnet validators")
    capacity.add_argument("--validators", type=Path, help="trusted hotkey allowlist for --agreement")
    allocation = commands.add_parser("allocation", help="replay history and freeze or compare witness launch orders")
    _capacity_inputs(allocation)
    allocation.add_argument("--target", type=Path, required=True)
    allocation.add_argument("--target-id", required=True)
    allocation.add_argument("--reserve-delay", type=int, required=True)
    control = allocation.add_mutually_exclusive_group(required=True)
    control.add_argument("--mode", choices=MODES)
    control.add_argument("--trace", type=Path, help="compare both arms on the same timing model input")
    replacement = commands.add_parser("replacement", help="replay a pre-pinned standby handoff in shadow mode")
    replacement.add_argument("--parent", type=Path, required=True)
    replacement.add_argument("--bundle", type=Path, required=True)
    replacement.add_argument("--intent", type=Path, required=True)
    replacement.add_argument("--window-id", required=True)
    replacement.add_argument("--child-policy-id", required=True)
    pilot = commands.add_parser("pilot", help="sign and replay reviewed pilot evidence without collecting payments")
    actions = pilot.add_subparsers(dest="action", required=True)
    terms_id = actions.add_parser("terms-id")
    terms_id.add_argument("--terms", type=Path, required=True)
    release = actions.add_parser("pin-release")
    release.add_argument("--policy", type=Path, required=True)
    release.add_argument("--receipt", type=Path, required=True)
    attest = actions.add_parser("sign")
    attest.add_argument("--kind", choices=("run", "finance"), required=True)
    attest.add_argument("--document", type=Path, required=True)
    attest.add_argument("--issuer", required=True)
    attest.add_argument("--key", type=Path, required=True)
    replay = actions.add_parser("replay")
    for option in ("policy", "terms", "releases", "receipts", "runs"):
        replay.add_argument(f"--{option}", type=Path, required=True)
    replay.add_argument("--terms-id", required=True)
    replay.add_argument("--finance", type=Path)
    booking = commands.add_parser("booking", help="authorize and replay pilot capacity bookings without payment")
    booking.add_argument("--policy", type=Path, required=True)
    booking.add_argument("--cutoff", type=int, required=True)
    booking_actions = booking.add_subparsers(dest="action", required=True)
    quote = booking_actions.add_parser("quote", help="derive a live quote from a pinned publisher's signed intent")
    quote.add_argument("--intent", type=Path, required=True)
    quote.add_argument("--epoch", type=int, required=True)
    quote.add_argument("--unit-price", type=int, required=True)
    demand = booking_actions.add_parser("sign", help="sign demand for one exact live quote")
    demand.add_argument("--quote", type=Path, required=True)
    demand.add_argument("--fleet", required=True)
    demand.add_argument("--key", type=Path, required=True)
    book = booking_actions.add_parser("plan", help="freeze budgeted bookings for capacity replay")
    book.add_argument("--quotes", type=Path, required=True)
    book.add_argument("--fleets", type=Path, required=True)
    book.add_argument("--requests", type=Path, required=True)
    book.add_argument("--epoch-budget", type=int, required=True)
    book.add_argument("--publisher-quota", type=int, required=True)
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


def _pilot(args) -> None:
    if args.action == "terms-id":
        print(decode_record(PilotTerms, bounded_read(args.terms)).id)
    elif args.action == "sign":
        raw = bounded_read(args.document)
        body = decode_record(PilotRun, raw) if args.kind == "run" else decode_record(PilotFinance, raw)
        sys.stdout.buffer.write(sign(body, args.issuer, _signing_key(args.key).sign).to_bytes())
    else:
        policy = decode_record(SharedPolicy, bounded_read(args.policy))
        if args.action == "pin-release":
            receipt = decode_record(SharedReceipt, bounded_read(args.receipt))
            key = build_key(policy, policy.intent(receipt.transcript.intent))
            result = verify_receipt(policy, receipt, expected_build_key=key, now=receipt.transcript.evaluated_at)
            require(result.status == "MATCH", "PILOT_REQUIRES_MATCHING_RECEIPT")
            sys.stdout.buffer.write(canonical(asdict(PilotRelease(pilot_receipt_id(receipt), key))))
        else:
            result = replay_pilot(decode_record(PilotTerms, bounded_read(args.terms)), policy,
                                  decode_record(tuple[PilotRelease, ...], bounded_read(args.releases)),
                                  decode_record(tuple[SharedReceipt, ...], bounded_read(args.receipts)),
                                  decode_record(tuple[Envelope, ...], bounded_read(args.runs)),
                                  Envelope.from_bytes(bounded_read(args.finance)) if args.finance else None,
                                  expected_terms_id=args.terms_id, now=int(time.time()))
            _print(result)


def _shared_receipt(args) -> int:
    policy = decode_record(SharedPolicy, bounded_read(args.policy))
    now = int(time.time())
    if args.action in ("seal", "open"):
        return _publish_shared(args, policy, now)
    if args.action in ("status-attest", "status-assemble"):
        history = (decode_record(tuple[CertifiedStatus, ...], bounded_read(args.history)) if args.history else ())
        known = status_lineage(policy, history, now=now)
        if args.action == "status-attest":
            require(args.issuer in policy.notaries, "UNAUTHORIZED_NOTARY")
            checkpoint = decode_record(StatusCheckpoint, bounded_read(args.checkpoint))
            extend_status(policy, known[-1] if known else None, checkpoint, now=now)
            require(now < checkpoint.expires_at and len(known) < 256, "SHARED_STATUS_STALE_OR_FULL")
            attestation = sign(checkpoint, args.issuer, _signing_key(args.key).sign)
            policy.verify(attestation, StatusCheckpoint, args.issuer)
            State(args.state).floor_status(f"signer:{args.issuer}:{policy.id}",
                                           (*[item.id for item in known], checkpoint.id), persist=True)
            sys.stdout.buffer.write(attestation.to_bytes())
        else:
            require(3 <= len(args.declaration) <= 4, "STATUS_NOTARY_QUORUM_REQUIRED")
            declarations = (Envelope.from_bytes(bounded_read(path)) for path in args.declaration)
            merged = (*history, CertifiedStatus(tuple(sorted(declarations, key=lambda item: item.issuer))))
            head = status_lineage(policy, merged, now=now)[-1]
            require(now < head.expires_at, "SHARED_STATUS_STALE")
            sys.stdout.buffer.write(canonical(tuple(asdict(item) for item in merged)))
        return 0
    if args.action in ("prepare", "attest"):
        envelope = Envelope.from_bytes(bounded_read(args.intent))
        intent = policy.intent(envelope)
        snapshot = replay_snapshot(args.journal, envelope, policy, intent.core.reveal_close)
        transcript = canonical_transcript(policy, envelope, snapshot)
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


def _publish_shared(args, policy: SharedPolicy, now: int) -> int:
    generated = None
    if args.action == "seal":
        core = decode_record(ReleaseCore, bounded_read(args.core))
        require(now < core.commit_close, "COMMIT_CLOSED")
        require(args.wheel.name == core.target.filename, "STAGED_FILENAME_MISMATCH")
        artifact = wheel_sha256(args.wheel)
        try:
            raw = bounded_read(args.opening_state)
        except FileNotFoundError:
            signer = _signing_key(args.key).sign
            nonce = token_hex(32)
            intent = sign(SharedIntent(core, candidate_commitment(core, artifact, nonce)), policy.publisher, signer)
            opening = sign(CandidateOpening(intent.id, artifact, nonce), policy.publisher, signer)
            generated = raw = canonical((asdict(intent), asdict(opening)))
    else:
        raw = bounded_read(args.opening_state)
    pair = decode_record(tuple[Envelope, ...], raw)
    require(len(pair) == 2, "INVALID_PUBLISHER_OPENING_STATE")
    intent, opening = pair
    release = policy.intent(intent)
    body = policy.verify(opening, CandidateOpening, policy.publisher)
    require(body.intent_id == intent.id
            and candidate_commitment(release.core, body.artifact_digest, body.nonce) == release.candidate_commitment,
            "INVALID_PUBLISHER_OPENING_STATE")
    if args.action == "seal":
        require(release.core == core and body.artifact_digest == artifact, "PUBLISHER_ALREADY_SEALED_DIFFERENT_CANDIDATE")
        if generated is not None:
            try:
                persist_once(args.opening_state, generated)
            except FileExistsError:
                return _publish_shared(args, policy, now)
        sys.stdout.buffer.write(intent.to_bytes())
    else:
        require(release.core.commit_close <= now < release.core.reveal_close, "REVEAL_NOT_OPEN")
        sys.stdout.buffer.write(opening.to_bytes())
    return 0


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
    if "shared_release" in profile.data:
        try:
            revocations = merge_recall_status(revocations, profile.shared_status(now, persist=notify))
        except (ProtocolError, OSError):
            revocations = replace(revocations, expires_at=0)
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
        if args.command == "compare-shared":
            if args.describe:
                _print({"design_id": DESIGN_ID, **DESIGN})
            else:
                require(args.observers is not None and args.artifacts is not None, "MISSING_STUDY_OBSERVERS_OR_ARTIFACTS")
                observers = decode_record(tuple[KeyPin, ...], bounded_read(args.observers))
                trials = decode_record(tuple[Envelope, ...], bounded_read(args.trials))
                _print(compare_shared(observers, trials, args.artifacts))
            return 0
        if args.command == "simulate":
            _print(simulate(args.seed, args.rounds, args.false_allow_bonus))
            return 0
        if args.command == "doctor":
            return _preflight(args)
        if args.command == "receipt":
            return _shared_receipt(args)
        if args.command == "pilot":
            _pilot(args)
            return 0
        if args.command == "replacement":
            parent = decode_record(SharedPolicy, bounded_read(args.parent))
            bundle = decode_record(ReplacementBundle, bounded_read(args.bundle))
            intent = Envelope.from_bytes(bounded_read(args.intent))
            result = replay_replacement(parent, bundle, intent, expected_window_id=args.window_id,
                                        expected_child_id=args.child_policy_id)
            sys.stdout.buffer.write(canonical({"mode": "SHADOW_ONLY", **asdict(result)}))
            return 0
        if args.command == "booking":
            policy = decode_record(SharedPolicy, bounded_read(args.policy))
            now = int(time.time())
            if args.action == "quote":
                signed = Envelope.from_bytes(bounded_read(args.intent))
                release = policy.intent(signed)
                require(now < args.cutoff <= release.core.frozen_at, "QUOTE_REQUIRES_CUTOFF_BEFORE_RELEASE")
                quote = Assignment(build_key(policy, release), signed.id, policy.publisher, args.epoch,
                                   release.core.reveal_close, "live", args.unit_price, "")
                sys.stdout.buffer.write(canonical(asdict(quote)))
            elif args.action == "sign":
                quote = decode_record(Assignment, bounded_read(args.quote))
                require(quote.kind == "live" and quote.publisher == policy.publisher
                        and now < args.cutoff < quote.deadline, "QUOTE_NOT_OPEN_FOR_FLEET_DEMAND")
                demand = FleetDemand(policy.id, quote_id(quote), args.cutoff)
                sys.stdout.buffer.write(sign(demand, args.fleet, _signing_key(args.key).sign).to_bytes())
            else:
                report = book_capacity(policy, decode_record(tuple[Assignment, ...], bounded_read(args.quotes)),
                                       decode_record(tuple[KeyPin, ...], bounded_read(args.fleets)),
                                       decode_record(tuple[Envelope, ...], bounded_read(args.requests)),
                                       cutoff=args.cutoff, now=now, epoch_budget=args.epoch_budget,
                                       publisher_quota=args.publisher_quota)
                sys.stdout.buffer.write(canonical(asdict(report)))
            return 0
        if args.command in ("capacity", "allocation"):
            policy = decode_record(SharedPolicy, bounded_read(args.policy))
            ledger = decode_record(CapacityPlan, bounded_read(args.plan))
            proofs = decode_record(tuple[CapacityProof, ...], bounded_read(args.proofs))
            now = int(time.time())
            result = settle_capacity(policy, ledger, proofs, expected_plan_id=args.plan_id,
                                     expected_proofs_id=args.proofs_id, epoch=args.epoch, now=now)
            if args.command == "allocation":
                target = decode_record(CapacityPlan, bounded_read(args.target))
                require(target.policy_id == policy.id and target.id == args.target_id, "UNAPPROVED_ALLOCATION_TARGET")
                if args.trace:
                    _print(compare_allocation(target, result, decode_record(tuple[TimingTrial, ...], bounded_read(args.trace)),
                                              reserve_delay=args.reserve_delay))
                else:
                    schedule = allocate(target, result, mode=args.mode, reserve_delay=args.reserve_delay)
                    sys.stdout.buffer.write(canonical({"allocation_id": schedule.id, "allocation": asdict(schedule)}))
                return 0
            require(bool(args.agreement) == bool(args.validators), "CAPACITY_AGREEMENT_AND_VALIDATORS_REQUIRED")
            if args.agreement:
                require(args.miners is not None and not any((args.validator, args.proposal, args.block, args.submit_state))
                        and policy.subnet.genesis == GENESIS and policy.subnet.netuid == 677, "INVALID_CAPACITY_AGREEMENT_MODE")
                reader = SubstrateReader(TESTNET)
                try:
                    report = verify_capacity_agreement(reader, policy.subnet, result,
                                decode_record(tuple[CapacityMiner, ...], bounded_read(args.miners)),
                                decode_record(tuple[str, ...], bounded_read(args.validators)),
                                decode_record(tuple[CapacityApplication, ...], bounded_read(args.agreement)), now=now)
                    _print(report)
                finally:
                    reader.close()
                return 0
            require(bool(args.proposal) == bool(args.block), "CAPACITY_OBSERVATION_REQUIRES_BLOCK_AND_PROPOSAL")
            require(not (args.proposal and args.submit_state), "CAPACITY_SUBMISSION_CONFLICTS_WITH_OBSERVATION")
            if args.validator or args.miners or args.proposal or args.submit_state:
                require(bool(args.validator and args.miners) and policy.subnet.genesis == GENESIS,
                        "CAPACITY_TESTNET_ENROLLMENT_REQUIRED")
                miners = decode_record(tuple[CapacityMiner, ...], bounded_read(args.miners))
                reader = SubstrateReader(TESTNET)
                try:
                    if args.submit_state:
                        lock = _exclusive(args.submit_state)
                        try:
                            status = run_capacity_submission(reader, policy.subnet, result, args.validator, miners,
                                                             args.submit_state, lambda: int(time.time()))
                        finally:
                            os.close(lock)
                        _print({"status": status, "capacity_receipt_id": result.id})
                    elif args.proposal:
                        proposal = decode_record(WeightProposal, bounded_read(args.proposal))
                        _print(asdict(observe_capacity_weights(reader, proposal, policy.subnet, result, args.validator,
                                                              miners, now=now, max_age=180, block=args.block)))
                    else:
                        proposal = propose_capacity_weights(reader, policy.subnet, result, args.validator, miners,
                                                            now=now, max_age=180)
                        sys.stdout.buffer.write(canonical(asdict(proposal)))
                finally:
                    reader.close()
            else:
                _print(asdict(result))
            return 0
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
