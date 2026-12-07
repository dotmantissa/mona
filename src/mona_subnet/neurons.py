from __future__ import annotations

from argparse import ArgumentParser
from collections.abc import Callable
from dataclasses import asdict, dataclass
from hashlib import file_digest
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .allocation import Allocation
from .authorization import verify_journal
from .booking import require_booked_intent
from .build_runner import BuildSpec, isolated_build
from .capacity import CapacityPlan
from .incentives import ArchivedRound, HORIZON, feed_key
from .journal import Channel, RoundJournal, replay_snapshot
from .protocol import BuildEvidence, IncentiveIntent, ReferenceChallenge, ReferenceResult, ReleaseCore, WitnessReveal
from .round_runtime import RoundVerifier, WitnessRound
from .round_transport import RoundClient, RoundServer, TransportUnavailable
from .scoring import QUORUM, QuorumReport, verify_report
from .shared_receipts import SharedIntent, SharedPolicy, SharedRoundTrust, attest_transcript, canonical_transcript
from .trust import AdjudicatedRoster, PinnedRoundTrust, decode_roster
from .wire import Envelope, ProtocolError, canonical, decode_record, framed_hash, hex_bytes, identifier, require, sign
from .worker import persist_once


Clock = Callable[[], int]
Sign = Callable[[bytes], bytes]
RoundTrust = PinnedRoundTrust | SharedRoundTrust
Signer = Callable[[str, RoundTrust], Sign]
MAX_DOCUMENT = 512 * 1024


def epoch_seconds() -> int:
    return int(time.time())


def read_document(path: Path) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(MAX_DOCUMENT + 1)
    require(len(data) <= MAX_DOCUMENT, "ROUND_DOCUMENT_TOO_LARGE")
    return data


def external_signer(issuer: str, trust: RoundTrust) -> Sign:
    identifier(issuer)
    directory = Path(os.environ.get("MONA_SIGNER_DIR", ""))
    require(directory.is_absolute(), "MONA_SIGNER_DIR_MUST_BE_ABSOLUTE")
    descriptor = os.open(directory / issuer, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        details = os.fstat(handle.fileno())
        require(stat.S_ISREG(details.st_mode) and details.st_uid == os.getuid() and details.st_mode & 0o077 == 0,
                "UNSAFE_PROTOCOL_SIGNER")
        raw = handle.read(66).strip().decode("ascii")
    hex_bytes(raw, 32)
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw))
    require(key.public_key().public_bytes_raw() == trust.keys[issuer].public_bytes_raw(), "WRONG_PROTOCOL_SIGNER")
    return key.sign


@dataclass(frozen=True, slots=True)
class RoundPlan:
    trust: RoundTrust
    input: Path

    @classmethod
    def read(cls, directory: Path, shared_policy: SharedPolicy | None = None) -> RoundPlan:
        core = decode_record(ReleaseCore, read_document(directory / "core.json"))
        signed = Envelope.from_bytes(read_document(directory / "intent.json")) if shared_policy is not None else None
        if shared_policy is not None and signed is not None and signed.kind == "mona/shared-release-intent":
            trust = SharedRoundTrust(core, shared_policy)
            trust.intent(signed)
            return cls(trust, directory)
        roster = decode_roster(read_document(directory / "roster.json"))
        raw = json.loads(read_document(directory / "keys.json"))
        require(type(raw) is dict, "INVALID_ROUND_KEYS")
        keys = {}
        for issuer, encoded in raw.items():
            hex_bytes(encoded, 32)
            keys[issuer] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(encoded))
        return cls(PinnedRoundTrust(core, roster, keys, True), directory)

    def envelope(self, name: str) -> Envelope:
        return Envelope.from_bytes(read_document(self.input / f"{name}.json"))


def _state(root: Path, name: str) -> Path:
    destination = root / name
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(destination.is_dir() and not destination.is_symlink(), "UNSAFE_NEURON_STATE")
    return destination


def witness_round(endpoint: RoundClient, plan: RoundPlan, intent: Envelope, seat_id: str, state: Path,
                  *, clock: Clock, signer: Signer, build_timeout: float, capacity: CapacityPlan | None = None,
                  allocation: Allocation | None = None) -> None:
    trust, core = plan.trust, plan.trust.core
    release = trust.intent(intent)
    seat = trust.roster.seat(seat_id)
    require(allocation is None or capacity is not None, "ALLOCATION_REQUIRES_CAPACITY_PLAN")
    if capacity is not None:
        if not isinstance(trust, SharedRoundTrust) or not isinstance(release, SharedIntent):
            raise ProtocolError("CAPACITY_DISPATCH_REQUIRES_SHARED_INTENT")
        require_booked_intent(trust.roster, capacity, intent.id, release)
        if allocation is not None:
            start = allocation.start_at(capacity, intent.id, core, seat.group,
                                        frozenset(item.group for item in trust.roster.seats))
            if clock() < start:
                return
    path = _state(state, intent.id)
    delivery = (_state(path, framed_hash("delivery-endpoint", endpoint.endpoint))
                if isinstance(trust, SharedRoundTrust) else path)
    if not core.frozen_at <= clock() < core.reveal_close or (path / "challenge-complete").exists():
        return
    witness = WitnessRound(trust, intent, seat_id, path / "opening.json", clock)
    if clock() < core.commit_close:
        if (delivery / "committed").exists():
            return

        with TemporaryDirectory(dir=path, prefix="build-") as workspace:
            def rebuild():
                spec = decode_record(BuildSpec, read_document(plan.input / "build.json"))
                budget = min(build_timeout, core.commit_close - clock())
                require(budget > 0, "COMMIT_CLOSED")
                wheel = isolated_build(spec, core, plan.input / "source", Path(workspace), timeout=budget)
                with wheel.open("rb") as artifact:
                    digest = file_digest(artifact, "sha256").hexdigest()
                proof = BuildEvidence(intent.id, seat_id, core.source_bundle, core.recipe, core.build_inputs,
                                      core.toolchain, core.target, digest, core.expires_at)
                return wheel, sign(proof, seat.workflow, signer(seat.workflow, trust))

            commitment = witness.commit(rebuild, signer(seat.participant, trust))
        endpoint.send(Channel.COMMIT, commitment)
        persist_once(delivery / "committed", commitment.id.encode("ascii"))
    elif witness.spool.exists():
        revealed = delivery / "revealed"
        if revealed.exists() and not isinstance(release, IncentiveIntent):
            return
        opening, evidence = witness.reveal()
        if not revealed.exists():
            endpoint.send(Channel.REVEAL, opening, evidence)
            persist_once(revealed, opening.id.encode("ascii"))
        if (not isinstance(trust, PinnedRoundTrust) or not isinstance(release, IncentiveIntent)
                or (reference := endpoint.reference()) is None):
            return
        provisional = trust.verify(reference, ReferenceResult, issuer=trust.roster.reference)
        require(provisional.intent_id == intent.id, "FOREIGN_REFERENCE")
        output = trust.verify(opening, WitnessReveal, issuer=seat.participant)
        if provisional.rebuild_digest != output.rebuild_digest:
            challenge = sign(ReferenceChallenge(intent.id, seat_id, reference.id, opening.id), seat.participant,
                             signer(seat.participant, trust))
            endpoint.send(Channel.CHALLENGE, challenge)
        persist_once(path / "challenge-complete", reference.id.encode("ascii"))


def _collect_round(plan: RoundPlan, intent: Envelope, path: Path, *, port: int, clock: Clock) -> RoundVerifier:
    trust, core = plan.trust, plan.trust.core
    trust.intent(intent)
    require(clock() >= core.frozen_at, "INTENT_NOT_OPEN")
    journal = RoundJournal(path / "journal.sqlite3", intent, trust, clock)
    verifier = RoundVerifier(trust, intent, journal, clock)
    delivered: set[Channel] = set()
    if clock() < core.reveal_close:
        with RoundServer(verifier, port) as server:
            while clock() < core.reveal_close:
                verifier.advance()
                if clock() >= core.commit_close:
                    channels = (Channel.CANDIDATE,)
                    if isinstance(trust, PinnedRoundTrust):
                        channels += (Channel.REFERENCE,)
                    if isinstance(trust.roster, AdjudicatedRoster):
                        channels += (Channel.ARBITRATION,)
                    for channel in channels:
                        if channel in delivered:
                            continue
                        try:
                            message = plan.envelope(channel.value)
                            evidence = plan.envelope(f"{channel.value}-evidence") if channel is not Channel.CANDIDATE else None
                        except FileNotFoundError:
                            continue
                        verifier.receive(channel, message, evidence)
                        delivered.add(channel)
                server.handle_request()
    return verifier


def validator_round(plan: RoundPlan, intent: Envelope, path: Path, *, port: int, clock: Clock,
                    signer: Signer) -> Envelope:
    trust = plan.trust
    if not isinstance(trust, PinnedRoundTrust):
        raise ProtocolError("LEGACY_REPORT_NOT_ENABLED")
    return _collect_round(plan, intent, path, port=port, clock=clock).finalize(
        path / "report.json", signer(trust.roster.validator, trust))


def shared_notary_round(plan: RoundPlan, intent: Envelope, path: Path, *, port: int, clock: Clock,
                        signer: Signer, notary: str) -> Envelope:
    trust = plan.trust
    if not isinstance(trust, SharedRoundTrust):
        raise ProtocolError("SHARED_PLAN_REQUIRED")
    policy = trust.roster
    require(notary in policy.notaries, "UNAUTHORIZED_NOTARY")
    verifier = _collect_round(plan, intent, path, port=port, clock=clock)
    snapshot = verifier.journal.snapshot()
    transcript = canonical_transcript(policy, intent, snapshot)
    attestation = attest_transcript(policy, transcript, snapshot, notary, signer(notary, trust), now=clock())
    for name, payload in (("transcript.json", canonical(asdict(transcript))), ("attestation.json", attestation.to_bytes())):
        target = path / name
        try:
            persist_once(target, payload)
        except FileExistsError:
            require(read_document(target) == payload, "NOTARY_TRANSCRIPT_CONFLICT")
    return attestation


def release_signal(report: QuorumReport) -> str:
    if report.reason == "BAD_CANDIDATE_OPENING":
        return "HOLD_EVIDENCE"
    if report.reason == "QUORUM_PRESENT" and report.quorum_count >= QUORUM:
        return "ALLOW_EVIDENCE" if report.candidate_digest == report.reference_digest else "HOLD_EVIDENCE"
    return "UNKNOWN_EVIDENCE"


def _emit(event: str, **fields: object) -> None:
    print(canonical({"event": event, **fields}).decode("ascii"), flush=True)


def _exclusive(state: Path) -> int:
    from fcntl import LOCK_EX, LOCK_NB, flock

    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(state.is_dir() and not state.is_symlink(), "UNSAFE_NEURON_STATE")
    descriptor = os.open(state / "neuron.lock", os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        flock(descriptor, LOCK_EX | LOCK_NB)
    except OSError:
        os.close(descriptor)
        raise ProtocolError("NEURON_STATE_IN_USE") from None
    return descriptor


def _archived_rounds(inbox: Path, state: Path, trust: PinnedRoundTrust, envelope: Envelope) -> tuple[ArchivedRound, ...]:
    intent = trust.intent(envelope)
    if not isinstance(intent, IncentiveIntent):
        return ()
    history = []
    for report in sorted(state.glob("*/report.json")):
        if report.parent.name == envelope.id:
            continue
        plan = RoundPlan.read(inbox / report.parent.name)
        if (not isinstance(plan.trust, PinnedRoundTrust) or feed_key(plan.trust.core) != feed_key(intent.core)
                or plan.trust.core.frozen_at > intent.core.frozen_at):
            continue
        signed = plan.envelope("intent")
        previous = plan.trust.intent(signed)
        if not isinstance(previous, IncentiveIntent) or intent.slot - previous.slot > HORIZON:
            continue
        history.append(ArchivedRound(signed, Envelope.from_bytes(read_document(report))))
    return tuple(history)


def _chain_loop(inbox: Path, state: Path, stop: Event) -> None:
    from .chain import SubstrateReader
    from .neuron_chain import ChainEnrollment, TESTNET, begin_submission, reconcile_submission

    last: dict[str, str] = {}
    backoff = 6
    while not stop.is_set():
        pending = []
        for path in state.iterdir():
            if not (path / "report.json").is_file() or (path / "application.json").exists() or (path / "rejected.json").exists():
                continue
            active = (path / "submission.json").exists()
            if active or (inbox / path.name / "chain.json").is_file():
                pending.append((not active, path))
        for not_active, path in sorted(pending):
            if stop.is_set():
                return
            try:
                plan = RoundPlan.read(inbox / path.name)
                if not isinstance(plan.trust, PinnedRoundTrust):
                    continue
                enrollment = decode_record(ChainEnrollment, read_document(plan.input / "chain.json"))
                intent = plan.envelope("intent")
                report = Envelope.from_bytes(read_document(path / "report.json"))
                verified = verify_report(plan.trust, intent, report)
                if not_active and (not verified.credits or epoch_seconds() >= verified.expires_at):
                    continue
                if not_active:
                    snapshot = replay_snapshot(path / "journal.sqlite3", intent, plan.trust, verified.evaluated_at)
                    verify_journal(plan.trust, intent, report, snapshot, now=epoch_seconds())
                reader = SubstrateReader(TESTNET)
                try:
                    arguments = (reader, plan.trust, intent, report, enrollment, path, epoch_seconds)
                    if not_active:
                        history = () if (path / "history.json").exists() else _archived_rounds(inbox, state, plan.trust, intent)
                        result = begin_submission(*arguments, history=history)
                    else:
                        result = reconcile_submission(*arguments)
                finally:
                    reader.close()
            except Exception as error:
                result = str(error) if isinstance(error, ProtocolError) else type(error).__name__
                backoff = min(backoff * 2, 60)
            else:
                backoff = 6
            if last.get(path.name) != result:
                _emit("chain_status", intent_id=path.name, status=result)
                last[path.name] = result
            if not not_active or (path / "submission.json").exists():
                break
        stop.wait(backoff)


def witness_main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(prog="mona-witness")
    parser.add_argument("--endpoint", action="append", required=True)
    parser.add_argument("--shared-policy", type=Path)
    parser.add_argument("--capacity-plan", type=Path, help="only build intents from this pinned capacity plan")
    parser.add_argument("--capacity-plan-id", help="independently approved digest for --capacity-plan")
    parser.add_argument("--allocation", type=Path, help="opt in to a pinned witness launch order")
    parser.add_argument("--allocation-id", help="independently replayed digest for --allocation")
    parser.add_argument("--seat", required=True)
    parser.add_argument("--inbox", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--build-timeout", type=float, default=60)
    args = parser.parse_args(argv)
    try:
        identifier(args.seat)
        require(0 < args.build_timeout <= 90, "INVALID_BUILD_TIMEOUT")
        require(1 <= len(args.endpoint) <= 4 and len(set(args.endpoint)) == len(args.endpoint), "INVALID_ROUND_ENDPOINTS")
        policy = decode_record(SharedPolicy, read_document(args.shared_policy)) if args.shared_policy else None
        require(policy is not None or len(args.endpoint) == 1, "SHARED_POLICY_REQUIRED")
        require(bool(args.capacity_plan) == bool(args.capacity_plan_id), "CAPACITY_PLAN_AND_PIN_REQUIRED")
        capacity = decode_record(CapacityPlan, read_document(args.capacity_plan)) if args.capacity_plan else None
        if capacity is not None:
            require(policy is not None and (capacity.id, capacity.policy_id) == (args.capacity_plan_id, policy.id),
                    "UNAPPROVED_CAPACITY_PLAN")
        require(bool(args.allocation) == bool(args.allocation_id), "ALLOCATION_AND_PIN_REQUIRED")
        allocation = decode_record(Allocation, read_document(args.allocation)) if args.allocation else None
        if allocation is not None:
            require(capacity is not None and (allocation.id, allocation.plan_id) == (args.allocation_id, capacity.id),
                    "UNAPPROVED_ALLOCATION")
        clients = tuple(RoundClient(endpoint) for endpoint in args.endpoint)
        lock = _exclusive(args.state)
        try:
            failures = 0
            last = None
            while True:
                delay = 0.25
                try:
                    for client in clients:
                        try:
                            intent = client.intent()
                            plan = RoundPlan.read(args.inbox / intent.id, policy)
                            witness_round(client, plan, intent, args.seat, args.state, clock=epoch_seconds,
                                          signer=external_signer, build_timeout=args.build_timeout, capacity=capacity,
                                          allocation=allocation)
                        except (TransportUnavailable, FileNotFoundError, ProtocolError):
                            if len(clients) == 1:
                                raise
                            continue
                except (TransportUnavailable, FileNotFoundError):
                    failures = min(failures + 1, 4)
                    delay = 0.25 * (2 ** failures)
                except (ProtocolError, OSError, ValueError) as error:
                    reason = str(error) if isinstance(error, ProtocolError) else type(error).__name__
                    if reason != last:
                        _emit("witness_deferred", reason=reason)
                    last = reason
                    delay = 1
                else:
                    last, failures = None, 0
                time.sleep(delay)
        finally:
            os.close(lock)
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError) as error:
        print(str(error) if isinstance(error, ProtocolError) else type(error).__name__, file=sys.stderr)
        return 2


def validator_main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(prog="mona-validator")
    parser.add_argument("--inbox", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--submit-testnet", action="store_true")
    parser.add_argument("--shared-policy", type=Path)
    parser.add_argument("--notary")
    args = parser.parse_args(argv)
    try:
        require(0 < args.port <= 65535, "INVALID_ROUND_PORT")
        require(args.inbox.is_dir(), "ROUND_INBOX_MISSING")
        policy = decode_record(SharedPolicy, read_document(args.shared_policy)) if args.shared_policy else None
        require((policy is None and args.notary is None) or (policy is not None and args.notary in policy.notaries),
                "UNAUTHORIZED_NOTARY")
        lock = _exclusive(args.state)
        stop = Event()
        worker = Thread(target=_chain_loop, args=(args.inbox, args.state, stop)) if args.submit_testnet else None
        try:
            if worker:
                worker.start()
            while True:
                pending = []
                for item in args.inbox.iterdir():
                    if not item.is_dir() or len(item.name) != 64 or item.name.startswith("."):
                        continue
                    path = _state(args.state, item.name)
                    if (path / "completed").exists():
                        continue
                    plan = RoundPlan.read(item, policy)
                    pending.append((plan.trust.core.frozen_at, item.name, plan, path))
                for start, intent_id, plan, path in sorted(pending):
                    if start > epoch_seconds():
                        break
                    intent = plan.envelope("intent")
                    require(intent.id == intent_id, "ROUND_DIRECTORY_ID_MISMATCH")
                    try:
                        if isinstance(plan.trust, SharedRoundTrust):
                            report = shared_notary_round(plan, intent, path, port=args.port, clock=epoch_seconds,
                                                         signer=external_signer, notary=args.notary)
                        else:
                            report = validator_round(plan, intent, path, port=args.port, clock=epoch_seconds,
                                                     signer=external_signer)
                    except ProtocolError as error:
                        result = {"intent_id": intent_id, "signal": "UNKNOWN_EVIDENCE", "reason": str(error)}
                    except (OSError, sqlite3.OperationalError) as error:
                        _emit("validator_deferred", intent_id=intent_id, reason=type(error).__name__)
                        continue
                    else:
                        if isinstance(plan.trust, SharedRoundTrust):
                            result = {"intent_id": intent_id, "signal": "ATTESTED_TRANSCRIPT", "attestation_id": report.id}
                        else:
                            verified = verify_report(plan.trust, intent, report)
                            result = {"intent_id": intent_id, "report_id": report.id, "signal": release_signal(verified),
                                      "reason": verified.reason, "groups": verified.quorum_count}
                    persist_once(path / "completed", canonical(result))
                    _emit("round_completed", **result)
                time.sleep(0.25)
        finally:
            stop.set()
            if worker:
                worker.join()
            os.close(lock)
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError) as error:
        print(str(error) if isinstance(error, ProtocolError) else type(error).__name__, file=sys.stderr)
        return 2
