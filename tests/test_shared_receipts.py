from dataclasses import asdict, replace
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from conftest import Clock, ORIGINAL, hashed
from mona.models import Artifact, InstallPlan
from mona.shared_gate import merge_recall_status, refresh_status, verify_shared_plan
from mona.state import State
from mona.revocations import RevocationState
from mona_subnet.build_runner import FIXTURE_SOURCE_EPOCH, RECIPE, BuildSpec, SourceFile, toolchain_id
from mona_subnet.capacity import Assignment, CapacityPlan, CapacityProof, CapacityReceipt, GroupCapacity, audit_seal, capacity_proofs_id, settle_capacity
from mona_subnet.chain import CapacityMiner, SubnetHead, RuntimeEvent, observe_capacity_weights, propose_capacity_weights
from mona_subnet.journal import Channel, RoundJournal, replay_snapshot
from mona_subnet.neurons import RoundPlan, shared_notary_round, witness_round
from mona_subnet.protocol import (BuildEvidence, CandidateOpening, WitnessCommit, WitnessReveal, WitnessSeat,
                                 candidate_commitment, witness_commitment)
from mona_subnet.shared_receipts import (KeyPin, SharedIntent, SharedPolicy, SharedReceipt, SharedTranscript,
                                        attest_transcript, build_key, verify_receipt)
from mona_subnet.shared_status import CertifiedStatus, StatusCheckpoint, status_lineage
from mona_subnet.verdict import Decision, Outcome
from mona_subnet.wire import ProtocolError, canonical, decode_record, sign
from mona_subnet.round_transport import RoundClient
from test_neurons import wait_for_intent


WHEEL_BYTES = b"receipt byte-check fixture"
CANDIDATE = sha256(WHEEL_BYTES).hexdigest()
DIFFERENT = hashed("other wheel")


@pytest.fixture
def shared(actors, tmp_path):
    roles = tuple("abcde")
    seats = tuple(WitnessSeat(f"seat-{role}", f"group-{role}", f"builder-{role}", f"workflow-{role}") for role in roles)
    notaries = tuple(f"notary-{role}" for role in "abcd")
    issuers = sorted(("publisher", *notaries, *(seat.participant for seat in seats), *(seat.workflow for seat in seats)))
    keys = {issuer: Ed25519PrivateKey.generate() for issuer in issuers}
    pins = tuple(KeyPin(issuer, keys[issuer].public_key().public_bytes_raw().hex()) for issuer in issuers)
    policy = SharedPolicy(actors.trust.core.subnet, 1, "publisher", seats, notaries, pins, 1800)
    start = int(time.time()) - 300
    core = replace(actors.trust.core, roster_id=policy.roster_id, policy_digest=policy.id, frozen_at=start,
                   commit_close=start + 100, reveal_close=start + 200, expires_at=start + 1200)

    def round_receipt(outputs=(CANDIDATE,) * 3, *, wrong_toolchain=False, bad_opening=False, revision=""):
        def signed(message, issuer):
            return sign(message, issuer, keys[issuer].sign)

        publisher_nonce = hashed("publisher secret")
        release = replace(core, round_id=revision, source_bundle=hashed(revision)) if revision else core
        intent = SharedIntent(release, candidate_commitment(release, CANDIDATE, publisher_nonce))
        intent_envelope = signed(intent, "publisher")
        path = tmp_path / (f"{revision}.sqlite3" if revision else "shared.sqlite3")
        clock = Clock(start)
        journal = RoundJournal(path, intent_envelope, policy, clock)
        reveals = []
        for seat, output in zip(seats, outputs):
            nonce = hashed(seat.seat_id)
            commitment = witness_commitment(intent_envelope.id, seat, output, nonce)
            journal.submit(Channel.COMMIT, signed(WitnessCommit(intent_envelope.id, seat.seat_id, commitment),
                                                  seat.participant))
            toolchain = hashed("drift") if wrong_toolchain and seat == seats[0] else core.toolchain
            evidence = signed(BuildEvidence(intent_envelope.id, seat.seat_id, release.source_bundle, core.recipe,
                                            core.build_inputs, toolchain, core.target, output, start + 500), seat.workflow)
            reveal = signed(WitnessReveal(intent_envelope.id, seat.seat_id, output, nonce, evidence.id), seat.participant)
            reveals.append((reveal, evidence))
        clock.now = core.commit_close
        journal.freeze_commits()
        opening = CandidateOpening(intent_envelope.id, DIFFERENT if bad_opening else CANDIDATE, publisher_nonce)
        journal.submit(Channel.CANDIDATE, signed(opening, "publisher"))
        for reveal, evidence in reveals:
            journal.submit(Channel.REVEAL, reveal, evidence)
        clock.now = core.reveal_close
        journal.snapshot()
        snapshot = replay_snapshot(path, intent_envelope, policy, clock.now)
        transcript = SharedTranscript.from_snapshot(intent_envelope, snapshot)
        attestations = tuple(attest_transcript(policy, transcript, snapshot, issuer, keys[issuer].sign, now=clock.now)
                             for issuer in notaries[1:])
        return SharedReceipt(transcript, attestations), build_key(policy, intent), snapshot

    return policy, core, keys, round_receipt


@pytest.mark.parametrize("outputs,options,status,reason", [
    ((CANDIDATE,) * 3, {}, "MATCH", "INDEPENDENT_DIGEST_QUORUM"),
    ((CANDIDATE,) * 3 + (DIFFERENT,) * 2, {}, "MATCH", "INDEPENDENT_DIGEST_QUORUM"),
    ((DIFFERENT,) * 3, {}, "MISMATCH", "QUORUM_DIGEST_DIFFERS"),
    ((CANDIDATE,) * 2 + (DIFFERENT,) * 2, {}, "UNKNOWN", "NO_DIGEST_QUORUM"),
    ((CANDIDATE,) * 3, {"wrong_toolchain": True}, "UNKNOWN", "NO_DIGEST_QUORUM"),
    ((CANDIDATE,) * 3, {"bad_opening": True}, "MISMATCH", "CANDIDATE_OPENING_CONFLICT"),
])
def test_replay_is_fail_closed_without_a_reference(shared, outputs, options, status, reason):
    policy, core, _, issue = shared
    receipt, key, _ = issue(outputs, **options)
    observation = verify_receipt(policy, receipt, expected_build_key=key, now=core.reveal_close)
    assert (observation.status, observation.reason) == (status, reason)


def test_notaries_are_distinct_and_bound_to_closed_journal(shared):
    policy, core, keys, issue = shared
    receipt, key, snapshot = issue()
    notary = policy.notaries[0]
    with pytest.raises(ProtocolError, match="NOTARY_QUORUM_REQUIRED"):
        replace(receipt, attestations=receipt.attestations[:2])
    with pytest.raises(ProtocolError, match="NOTARY_QUORUM_REQUIRED"):
        replace(receipt, attestations=(receipt.attestations[0],) * 3)
    changed = replace(receipt.transcript, evaluated_at=receipt.transcript.evaluated_at + 1)
    with pytest.raises(ProtocolError, match="TRANSCRIPT_JOURNAL_MISMATCH"):
        attest_transcript(policy, changed, snapshot, notary, keys[notary].sign, now=core.reveal_close + 1)
    with pytest.raises(ProtocolError, match="WRONG_ATTESTED_TRANSCRIPT"):
        verify_receipt(policy, replace(receipt, transcript=changed), expected_build_key=key, now=core.reveal_close + 1)
    first, *rest = receipt.attestations
    with pytest.raises(ProtocolError, match="BAD_SIGNATURE"):
        corrupt = replace(receipt, attestations=(replace(first, signature="00" * 64), *rest))
        verify_receipt(policy, corrupt, expected_build_key=key, now=core.reveal_close)


def test_build_key_binds_inputs_not_the_round_or_candidate(shared):
    policy, core, _, issue = shared
    receipt, key, _ = issue()
    intent = policy.intent(receipt.transcript.intent)
    assert build_key(policy, replace(intent, core=replace(core, round_id="retry"),
                                     candidate_commitment=hashed("new seal"))) == key
    for field in ("source_bundle", "recipe", "build_inputs", "toolchain"):
        assert build_key(policy, replace(intent, core=replace(core, **{field: hashed("other")}))) != key
    with pytest.raises(ProtocolError, match="UNEXPECTED_BUILD_KEY"):
        verify_receipt(policy, receipt, expected_build_key=hashed("unrequested build"), now=core.reveal_close)
    with pytest.raises(ProtocolError, match="BAD_SHARED_TRANSCRIPT_WINDOW"):
        verify_receipt(policy, receipt, expected_build_key=key, now=core.reveal_close - 1)
    assert verify_receipt(policy, receipt, expected_build_key=key, now=core.frozen_at + 500).status == "UNKNOWN"
    with pytest.raises(ProtocolError, match="SHARED_RECEIPT_EXPIRED"):
        verify_receipt(policy, receipt, expected_build_key=key, now=core.expires_at)


def test_cloned_groups_and_signing_keys_cannot_enroll(shared):
    policy, _, _, _ = shared
    other, *seats = policy.seats
    with pytest.raises(ProtocolError, match="EXPECTED_FIVE_DISTINCT_GROUPS"):
        replace(policy, seats=(other, replace(seats[0], group=other.group), *seats[1:]))
    first, second, *pins = policy.keys
    with pytest.raises(ProtocolError, match="SHARED_ROLE_KEY"):
        replace(policy, keys=(first, replace(second, public_key=first.public_key), *pins))


def test_two_fleets_verify_same_receipt_and_tampered_wheel_fails(shared, tmp_path):
    policy, core, _, issue = shared
    receipt, key, _ = issue()
    transit = tmp_path / "published.json"
    public_intent = tmp_path / "intent.json"
    public_intent.write_bytes(receipt.transcript.intent.to_bytes())
    publisher_policy = tmp_path / "publisher-policy.json"
    publisher_policy.write_bytes(canonical(asdict(policy)))
    transcript = tmp_path / "transcript.json"
    verifier = [sys.executable, "-m", "mona.cli", "receipt", "--policy"]
    env = {"PYTHONPATH": str(Path.cwd() / "src")}
    journal_args = ["--intent", str(public_intent), "--journal", str(tmp_path / "shared.sqlite3")]
    result = subprocess.run([*verifier, str(publisher_policy), "prepare", *journal_args], env=env,
                            capture_output=True, timeout=15)
    assert result.returncode == 0, result.stdout
    transcript.write_bytes(result.stdout)
    attestation_args = []
    for attestation in reversed(receipt.attestations):
        path = tmp_path / f"{attestation.issuer}.json"
        path.write_bytes(attestation.to_bytes())
        attestation_args.extend(("--attestation", str(path)))
    result = subprocess.run([*verifier, str(publisher_policy), "assemble", "--transcript", str(transcript),
                             "--build-key", key, *attestation_args], env=env, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stdout
    transit.write_bytes(result.stdout)
    for fleet in ("east", "west"):
        directory = tmp_path / fleet
        directory.mkdir()
        pins = directory / "pins.json"
        pins.write_bytes(canonical(asdict(policy)))
        wheel = directory / core.target.filename
        wheel.write_bytes(WHEEL_BYTES)
        command = [*verifier, str(pins), "verify", "--receipt", str(transit), "--build-key", key, "--wheel", str(wheel)]
        result = subprocess.run(command, cwd=directory, env=env, capture_output=True, timeout=15)
        assert result.returncode == 0, result.stdout
        assert json.loads(result.stdout)["transcript_id"] == receipt.transcript.id
    wheel.write_bytes(WHEEL_BYTES + b"changed")
    result = subprocess.run(command, cwd=directory, env=env, capture_output=True, timeout=15)
    assert result.returncode == 10
    assert json.loads(result.stdout)["reason"] == "STAGED_DIGEST_MISMATCH"


def test_attest_cli_checks_a_local_closed_journal(shared, tmp_path, monkeypatch, capsysbinary):
    from mona import cli

    policy, _, keys, issue = shared
    receipt, _, _ = issue()
    intent = tmp_path / "intent.json"
    intent.write_bytes(receipt.transcript.intent.to_bytes())
    pins = tmp_path / "pins.json"
    pins.write_bytes(canonical(asdict(policy)))
    issuer = receipt.attestations[0].issuer
    monkeypatch.setattr(cli, "_signing_key", lambda path: keys[issuer])
    assert cli.main(["receipt", "--policy", str(pins), "attest", "--issuer", issuer, "--intent", str(intent),
                     "--journal", str(tmp_path / "shared.sqlite3"), "--key", "unused"]) == 0
    assert capsysbinary.readouterr().out == receipt.attestations[0].to_bytes()


def test_publisher_seal_is_durable_and_opening_is_embargoed(shared, tmp_path, monkeypatch, capsysbinary):
    from mona import cli

    policy, core, keys, _ = shared
    clock = Clock(core.frozen_at)
    monkeypatch.setattr(cli.time, "time", clock)
    monkeypatch.setattr(cli, "_signing_key", lambda path: keys[policy.publisher])
    policy_file = tmp_path / "policy.json"
    policy_file.write_bytes(canonical(asdict(policy)))
    core_file = tmp_path / "core.json"
    core_file.write_bytes(canonical(asdict(core)))
    original = tmp_path / core.target.filename
    original.write_bytes(WHEEL_BYTES)
    private_state = tmp_path / "local-seal.json"
    base = ["receipt", "--policy", str(policy_file)]
    seal = [*base, "seal", "--core", str(core_file), "--wheel", str(original), "--key", "unused",
            "--opening-state", str(private_state)]
    opening = [*base, "open", "--opening-state", str(private_state)]
    assert cli.main(seal) == 0
    first = capsysbinary.readouterr().out
    assert CANDIDATE.encode() not in first and private_state.stat().st_mode & 0o077 == 0
    assert cli.main(seal) == 0 and capsysbinary.readouterr().out == first
    assert cli.main(opening) == 2 and b"REVEAL_NOT_OPEN" in capsysbinary.readouterr().out
    clock.now = core.commit_close
    assert cli.main(opening) == 0 and CANDIDATE.encode() in capsysbinary.readouterr().out


def test_three_notaries_collect_and_replay_one_shared_round(shared, tmp_path, monkeypatch):
    policy, core, keys, _ = shared
    source = Path(__file__).resolve().parents[1] / "examples" / "rebuild-proof"
    inputs = ("mona_release_fixture/__init__.py", "pyproject.toml")
    spec = BuildSpec(tuple(SourceFile(name, sha256((source / name).read_bytes()).hexdigest()) for name in inputs),
                     FIXTURE_SOURCE_EPOCH)
    actual = os.environ.get("MONA_TEST_SHARED_REAL") == "1"
    artifact = ORIGINAL if actual else CANDIDATE
    core = replace(core, source_bundle=spec.source_bundle, recipe=RECIPE, build_inputs=spec.build_inputs,
                   toolchain=toolchain_id())
    nonce = hashed("replicated-publisher")
    intent = SharedIntent(core, candidate_commitment(core, artifact, nonce))
    envelope = sign(intent, policy.publisher, keys[policy.publisher].sign)
    opening = sign(CandidateOpening(envelope.id, artifact, nonce), policy.publisher, keys[policy.publisher].sign)
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    (plan_dir / "source").symlink_to(source, target_is_directory=True)
    for name, data in (("core", canonical(asdict(core))), ("build", canonical(asdict(spec))),
                       ("intent", envelope.to_bytes()), ("candidate", opening.to_bytes())):
        (plan_dir / f"{name}.json").write_bytes(data)
    plan = RoundPlan.read(plan_dir, policy)

    def signer(issuer, trust):
        return keys[issuer].sign

    def fixture_build(spec, core, source, workspace, *, timeout):
        wheel = workspace / core.target.filename
        wheel.write_bytes(WHEEL_BYTES)
        return wheel

    if not actual:
        monkeypatch.setattr("mona_subnet.neurons.isolated_build", fixture_build)
    clocks = [Clock(core.frozen_at + offset) for offset in (1, 2, 3)]
    witness_clock = Clock(core.frozen_at)
    listeners = [socket.socket() for _ in clocks]
    ports = []
    for listener in listeners:
        listener.bind(("127.0.0.1", 0))
        ports.append(listener.getsockname()[1])
    for listener in listeners:
        listener.close()
    clients = [RoundClient(f"http://127.0.0.1:{port}") for port in ports]
    directories = [tmp_path / notary for notary in policy.notaries[:3]]
    for directory in directories:
        directory.mkdir()

    def deliver():
        for seat in policy.seats[:3]:
            for client in clients:
                witness_round(client, plan, envelope, seat.seat_id, tmp_path / seat.seat_id,
                              clock=witness_clock, signer=signer, build_timeout=20)

    with ThreadPoolExecutor(max_workers=3) as threads:
        rounds = [threads.submit(shared_notary_round, plan, envelope, directory, port=port,
                                 clock=clock, signer=signer, notary=notary)
                  for directory, port, clock, notary in zip(directories, ports, clocks, policy.notaries)]
        try:
            assert all(wait_for_intent(client) == envelope for client in clients)
            deliver()
            witness_clock.now = core.commit_close
            for offset, clock in enumerate(clocks):
                clock.now = core.commit_close + offset
            time.sleep(0.35)
            deliver()
        finally:
            for clock in clocks:
                clock.now = core.reveal_close
        attestations = tuple(completed.result(timeout=5) for completed in rounds)
    raw = [(directory / "transcript.json").read_bytes() for directory in directories]
    assert raw[0] == raw[1] == raw[2]
    receipt = SharedReceipt(decode_record(SharedTranscript, raw[0]), attestations)
    assert verify_receipt(policy, receipt, expected_build_key=build_key(policy, intent), now=core.reveal_close).status == "MATCH"
    assert shared_notary_round(plan, envelope, directories[0], port=ports[0], clock=clocks[0], signer=signer,
                               notary=policy.notaries[0]) == attestations[0]


def status_certificate(policy, keys, checkpoint):
    return CertifiedStatus(tuple(sign(checkpoint, issuer, keys[issuer].sign) for issuer in policy.notaries[:3]))


def test_status_floor_rejects_rollback_and_persists_a_certified_fork(shared, tmp_path):
    policy, core, keys, _ = shared
    now = core.reveal_close + 10
    first = StatusCheckpoint(policy.id, 1, "", now - 10, now + 10, ())
    second = StatusCheckpoint(policy.id, 2, first.id, now - 2, now + 20, (CANDIDATE,))
    fork = replace(second, revoked=(DIFFERENT,))
    initial, latest, divergent = (status_certificate(policy, keys, item) for item in (first, second, fork))
    store = State(tmp_path / "fleet.sqlite3")
    assert refresh_status(policy, (initial, latest), store, "pilot", now=now, persist=True) == second
    with pytest.raises(ProtocolError, match="SHARED_STATUS_ROLLBACK"):
        refresh_status(policy, (initial,), store, "pilot", now=now, persist=False)
    with pytest.raises(ProtocolError, match="SHARED_STATUS_FORK"):
        refresh_status(policy, (initial, divergent), store, "pilot", now=now, persist=True)
    with pytest.raises(ProtocolError, match="SHARED_STATUS_FORK"):
        refresh_status(policy, (initial, latest), State(store.path), "pilot", now=now, persist=True)
    with pytest.raises(ProtocolError, match="SHARED_STATUS_STALE"):
        refresh_status(policy, (initial, latest), store, "another-fleet", now=second.expires_at, persist=False)
    removal = replace(fork, revision=3, parent=second.id, revoked=())
    with pytest.raises(ProtocolError, match="SHARED_REVOCATION_REMOVED"):
        status_lineage(policy, (initial, latest, status_certificate(policy, keys, removal)), now=now)


def test_shared_guard_rechecks_exact_lock_and_passes_status_to_recall(shared):
    policy, core, _, issue = shared
    receipt, key, _ = issue()
    now = core.reveal_close
    plan = InstallPlan(1, core.target.package, (Artifact("staged", core.target, CANDIDATE),),
                       "mona_release_fixture", hashed("test adapter"))
    decision = Decision(plan.id, Outcome.ALLOW, "LEGACY_OK", 1, 1, None, now, now + 100)
    head = StatusCheckpoint(policy.id, 1, "", now, now + 60, ())
    allowed = verify_shared_plan(plan, decision, policy, receipt, head, key, now=now)
    assert allowed.outcome == Outcome.ALLOW and allowed.expires_at == head.expires_at
    amended = replace(plan, artifacts=(replace(plan.app, sha256=DIFFERENT),))
    assert verify_shared_plan(amended, decision, policy, receipt, head, key, now=now).outcome == Outcome.HOLD
    revoked = replace(head, revoked=(CANDIDATE,))
    assert verify_shared_plan(plan, decision, policy, receipt, revoked, key, now=now).reason == "SHARED_ARTIFACT_REVOKED"
    active = merge_recall_status(RevocationState(expires_at=now + 120), revoked)
    assert active.view(plan).active_digests == {CANDIDATE}
    assert not active.view(amended).active_digests


def test_status_signer_replays_identically_but_cannot_sign_sibling(shared, tmp_path, monkeypatch, capsysbinary):
    from mona import cli

    policy, core, keys, _ = shared
    now = core.reveal_close
    monkeypatch.setattr(cli.time, "time", lambda: now)
    issuer = policy.notaries[0]
    monkeypatch.setattr(cli, "_signing_key", lambda path: keys[issuer])
    pins = tmp_path / "policy.json"
    pins.write_bytes(canonical(asdict(policy)))
    head = StatusCheckpoint(policy.id, 1, "", now, now + 60, ())
    proposal = tmp_path / "checkpoint.json"
    proposal.write_bytes(canonical(asdict(head)))
    command = ["receipt", "--policy", str(pins), "status-attest", "--checkpoint", str(proposal),
               "--state", str(tmp_path / "notary.sqlite3"), "--issuer", issuer, "--key", "unused"]
    assert cli.main(command) == 0
    first = capsysbinary.readouterr().out
    assert cli.main(command) == 0 and capsysbinary.readouterr().out == first
    proposal.write_bytes(canonical(asdict(replace(head, revoked=(CANDIDATE,)))))
    assert cli.main(command) == 2 and b"SHARED_STATUS_FORK" in capsysbinary.readouterr().out


def test_capacity_scores_from_frozen_reservations_and_replay_is_idempotent(shared):
    policy, core, _, issue = shared
    jobs, proofs = [], []
    nonce = hashed("private audit nonce")
    for suffix, epoch, work in (("qualify", 1, "audit"), ("ship", 2, "live"), ("probe", 2, "audit"),
                                 ("miss", 2, "live"), ("wrong-audit", 2, "audit")):
        receipt, key, _ = issue(revision=suffix)
        seal = audit_seal(key, DIFFERENT if suffix == "wrong-audit" else CANDIDATE, nonce) if work == "audit" else ""
        jobs.append(Assignment(key, receipt.transcript.intent.id, policy.publisher, epoch, core.reveal_close, work, 10, seal))
        if suffix != "miss":
            proofs.append(CapacityProof(key, receipt, nonce if work == "audit" else ""))
    jobs = tuple(sorted(jobs, key=lambda job: (job.epoch, job.deadline, job.build_key)))
    ledger = CapacityPlan(policy.id, 200, 4, jobs)
    proofs = tuple(proofs)

    def settle(items, *, approved=None):
        return settle_capacity(policy, ledger, items, expected_plan_id=ledger.id,
                               expected_proofs_id=approved or capacity_proofs_id(items), epoch=2, now=core.reveal_close)

    results = settle(proofs)
    assert results == settle(tuple(reversed(proofs)))
    assert (results.reserved_units, results.delivered_units) == (200, 60)
    assert [group.score for group in results.groups] == [500_000] * 3 + [0, 0]
    assert len({payment.id for payment in results.payables}) == 6
    with pytest.raises(ProtocolError, match="DUPLICATE_CAPACITY_ASSIGNMENT"):
        replace(ledger, assignments=(jobs[0], *jobs))
    with pytest.raises(ProtocolError, match="CAPACITY_BUDGET_EXCEEDED"):
        replace(ledger, epoch_budget=199)
    with pytest.raises(ProtocolError, match="UNASSIGNED_OR_DUPLICATE_PROOF"):
        settle((*proofs, proofs[0]))
    with pytest.raises(ProtocolError, match="UNAPPROVED_CAPACITY_PROOFS"):
        settle(proofs[1:], approved=capacity_proofs_id(proofs))


def test_capacity_weights_reconstruct_finalized_rows(shared, monkeypatch):
    from mona_subnet import chain

    policy, core, _, _ = shared
    now = core.reveal_close + 1
    original, application = hashed("preparation block"), hashed("application block")
    start = SubnetHead(policy.subnet, "owner", original, 100, now)
    end = SubnetHead(policy.subnet, "owner", application, 101, now + 10)
    strengths = (100, 50, 25, 0, 0)
    addresses = {"validator": 0, **{f"hotkey-{seat.group}": uid for uid, seat in enumerate(policy.seats, 1)}}
    reverse = {uid: hotkey for hotkey, uid in addresses.items()}
    approvals = [True, False, False, False, False, False]
    expected_weights = ((1, 65535), (2, 32768), (3, 16384))

    class Reader:
        def value(self, pallet, item, keys, block):
            assert (pallet, keys[0]) == ("SubtensorModule", policy.subnet.netuid)
            if item == "Uids":
                return addresses[keys[1]]
            if item == "Keys":
                return reverse[keys[1]]
            if item == "Weights":
                return expected_weights
            return {"ValidatorPermit": approvals, "MinAllowedWeights": 1, "MaxWeightsLimit": 65535,
                    "WeightsVersionKey": 99, "CommitRevealWeightsEnabled": True}[item]

        def block_hash(self, block):
            return {100: original, 101: application}[block]

        def block_number(self, block):
            return {original: 100, application: 101}[block]

        def events(self, block):
            assert block == application
            return (RuntimeEvent("SubtensorModule", "WeightsSet", (policy.subnet.netuid, 0), None),
                    RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (policy.subnet.netuid, "validator"), None))

    monkeypatch.setattr(chain, "finalized_subnet", lambda reader, subnet, clock, max_age: start)
    monkeypatch.setattr(chain, "_subnet_at", lambda reader, subnet, block: {original: start, application: end}[block])
    receipt = CapacityReceipt(hashed("approved plan"), hashed("approved proofs"), 1, now, 50, 30,
                              tuple(GroupCapacity(seat.group, 1, 1, 1, 1, 1, rank)
                                    for seat, rank in zip(policy.seats, strengths)), ())
    miners = tuple(CapacityMiner(seat.group, f"hotkey-{seat.group}") for seat in policy.seats)
    reader = Reader()
    proposal = propose_capacity_weights(reader, policy.subnet, receipt, "validator", miners, now=now, max_age=180)
    assert tuple(zip(proposal.uids, proposal.weights)) == expected_weights
    assert proposal.report_id == receipt.id and proposal.version_key == 99
    monkeypatch.setattr(chain, "finalized_subnet", lambda reader, subnet, clock, max_age: end)
    observation = observe_capacity_weights(reader, proposal, policy.subnet, receipt, "validator", miners,
                                           now=now + 10, max_age=180, block=application)
    assert observation.height == 101
    with pytest.raises(ProtocolError, match="FOREIGN_WEIGHT_PROPOSAL"):
        observe_capacity_weights(reader, proposal, policy.subnet, replace(receipt, delivered_units=0), "validator",
                                 miners, now=now + 10, max_age=180, block=application)
    empty = replace(receipt, groups=tuple(replace(group, score=0) for group in receipt.groups))
    with pytest.raises(ProtocolError, match="NO_CURRENT_CAPACITY_WEIGHTS"):
        propose_capacity_weights(reader, policy.subnet, empty, "validator", miners, now=now, max_age=180)
