from dataclasses import asdict, replace
from concurrent.futures import ThreadPoolExecutor
from hashlib import blake2b, sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from conftest import Clock, ORIGINAL, hashed
from mona.models import Artifact, InstallPlan
from mona.shared_gate import merge_recall_status, refresh_status, verify_shared_plan
from mona.state import State
from mona.revocations import RevocationState
from mona_subnet import neuron_chain, neurons
from mona_subnet.allocation import Allocation, TimingTrial, WorkerTiming, allocate, compare_allocation
from mona_subnet.booking import FleetDemand, book_capacity, quote_id
from mona_subnet.build_runner import FIXTURE_SOURCE_EPOCH, RECIPE, BuildSpec, SourceFile, isolated_build, toolchain_id
from mona_subnet.capacity import Assignment, CapacityPlan, CapacityProof, CapacityReceipt, GroupCapacity, audit_seal, capacity_proofs_id, settle_capacity
from mona_subnet.chain import CapacityMiner, SubnetHead, RuntimeEvent, observe_capacity_weights, propose_capacity_weights
from mona_subnet.federation import FederationApproval, approved_payables
from mona_subnet.journal import Channel, RoundJournal, replay_snapshot
from mona_subnet.neurons import RoundPlan, shared_notary_round, witness_round
from mona_subnet.pilot import (COST_CATEGORIES, PilotCost, PilotFinance, PilotRelease, PilotRun, PilotTerms,
                               pilot_receipt_id, replay_pilot)
from mona_subnet.protocol import (BuildEvidence, CandidateOpening, WitnessCommit, WitnessReveal, WitnessSeat,
                                 candidate_commitment, witness_commitment)
from mona_subnet.replacement import (GroupControl, ReplacementBundle, ReplacementClaim, ShadowWindow, StandbyOffer,
                                     Withdrawal, replay_replacement, shadow_child)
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

    def round_receipt(outputs=(CANDIDATE,) * 3, *, wrong_toolchain=False, bad_opening=False, revision="",
                      roster=policy, sealed=None, candidate=CANDIDATE, journal_name=""):
        def signed(message, issuer):
            return sign(message, issuer, keys[issuer].sign)

        publisher_nonce = hashed("replicated-publisher" if sealed else "publisher secret")
        release = roster.intent(sealed).core if sealed else (
            replace(core, round_id=revision, source_bundle=hashed(revision)) if revision else core)
        intent_envelope = sealed or signed(SharedIntent(release, candidate_commitment(release, candidate,
                                                                                      publisher_nonce)), "publisher")
        intent = roster.intent(intent_envelope)
        path = tmp_path / f"{journal_name or revision or 'shared'}.sqlite3"
        clock = Clock(release.frozen_at)
        journal = RoundJournal(path, intent_envelope, roster, clock)
        reveals = []
        for seat, output in zip(roster.seats, outputs):
            nonce = hashed(seat.seat_id)
            commitment = witness_commitment(intent_envelope.id, seat, output, nonce)
            journal.submit(Channel.COMMIT, signed(WitnessCommit(intent_envelope.id, seat.seat_id, commitment),
                                                  seat.participant))
            toolchain = hashed("drift") if wrong_toolchain and seat == roster.seats[0] else release.toolchain
            evidence = signed(BuildEvidence(intent_envelope.id, seat.seat_id, release.source_bundle, release.recipe,
                                            release.build_inputs, toolchain, release.target, output,
                                            release.frozen_at + 500), seat.workflow)
            reveal = signed(WitnessReveal(intent_envelope.id, seat.seat_id, output, nonce, evidence.id), seat.participant)
            reveals.append((reveal, evidence))
        clock.now = release.commit_close
        journal.freeze_commits()
        opening = CandidateOpening(intent_envelope.id, DIFFERENT if bad_opening else candidate, publisher_nonce)
        journal.submit(Channel.CANDIDATE, signed(opening, "publisher"))
        for reveal, evidence in reveals:
            journal.submit(Channel.REVEAL, reveal, evidence)
        clock.now = release.reveal_close
        journal.snapshot()
        snapshot = replay_snapshot(path, intent_envelope, roster, clock.now)
        transcript = SharedTranscript.from_snapshot(intent_envelope, snapshot)
        attestations = tuple(attest_transcript(roster, transcript, snapshot, issuer, keys[issuer].sign, now=clock.now)
                             for issuer in notaries[1:])
        return SharedReceipt(transcript, attestations), build_key(roster, intent), snapshot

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


def shadow_handoff(parent, core, keys, *, missed=False, artifact=CANDIDATE, change_offer=None, change_claim=None):
    standby = WitnessSeat("00-standby", "group-f", "builder-f", "workflow-f")
    for issuer in (standby.participant, standby.workflow):
        if issuer not in keys:
            keys[issuer] = Ed25519PrivateKey.generate()

    def pin(issuer):
        return KeyPin(issuer, keys[issuer].public_key().public_bytes_raw().hex())

    departing = parent.seats[0]
    core = replace(core, round_id="release-after-withdrawal")
    controls = tuple(GroupControl(seat.group, f"domain-{seat.group}", f"hotkey-{seat.group}") for seat in parent.seats)
    window = ShadowWindow(parent.id, core.round_id, build_key(parent, SharedIntent(core, CANDIDATE)),
                          core.frozen_at - 10, core.frozen_at, core.reveal_close, 100, controls)
    offer = StandbyOffer(window.id, standby, GroupControl(standby.group, "standby-domain", "standby-hotkey"),
                         pin(standby.participant), pin(standby.workflow), core.frozen_at - 20, core.reveal_close,
                         25, 75, hashed("isolated audit reference"))
    if change_offer:
        offer = change_offer(offer, window)
    child = shadow_child(parent, window, offer, departing.seat_id)
    core = replace(core, policy_version=child.version, roster_id=child.roster_id, policy_digest=child.id)
    sealed = candidate_commitment(core, artifact, hashed("replicated-publisher"))
    intent = sign(SharedIntent(core, sealed), child.publisher, keys[child.publisher].sign)
    observed = window.readiness_deadline
    withdrawal = sign(Withdrawal(window.id, departing.seat_id, observed), departing.participant,
                      keys[departing.participant].sign)
    trigger = ("", hashed("readiness journal")) if missed else (withdrawal.id, "")
    claim = ReplacementClaim(window.id, offer.id, departing.seat_id, *trigger, child.id, intent.id, observed + 1)
    if change_claim:
        claim = change_claim(claim, window)
    approvals = tuple(sign(claim, notary, keys[notary].sign) for notary in parent.notaries[:3])
    bundle = ReplacementBundle(window, offer, sign(offer, standby.participant, keys[standby.participant].sign),
                               sign(offer, standby.workflow, keys[standby.workflow].sign),
                               () if missed else (withdrawal,), approvals)
    return bundle, child, core, intent


def test_signed_standby_withdrawal_is_bound_to_one_intent(shared):
    parent, core, keys, _ = shared
    bundle, child, new_core, intent = shadow_handoff(parent, core, keys)
    pins = {"expected_window_id": bundle.window.id, "expected_child_id": child.id}
    replay = replay_replacement(parent, bundle, intent, **pins)
    assert replay.intent_id == intent.id and replay.policy == child
    sibling = sign(SharedIntent(new_core, DIFFERENT), child.publisher, keys[child.publisher].sign)
    with pytest.raises(ProtocolError, match="WRONG_REPLACEMENT_INTENT"):
        replay_replacement(parent, bundle, sibling, **pins)


@pytest.mark.parametrize("fault,reason", [
    ("standby-expired", "STANDBY_RESERVATION_NOT_LIVE"),
    ("late-approval", "STANDBY_RESERVATION_NOT_LIVE"),
    ("over-budget", "STANDBY_BUDGET_EXCEEDED"),
    ("same-control", "STANDBY_CONTROL_REUSED"),
    ("readiness-not-due", "READINESS_DEADLINE_NOT_MISSED"),
    ("replayed-release", "WRONG_REPLACEMENT_INTENT"),
    ("replayed-withdrawal", "WRONG_SEAT_WITHDRAWAL"),
    ("missing-workflow", "STANDBY_ROLE_MISMATCH"),
    ("standby-forgery", "BAD_SIGNATURE"),
    ("two-notaries", "NOTARY_QUORUM_REQUIRED"),
    ("notary-disagreement", "REPLACEMENT_NOTARY_DISAGREEMENT"),
    ("foreign-child-pin", "UNAPPROVED_REPLACEMENT_POLICY"),
])
def test_standby_handoff_refuses_unapproved_or_unavailable_capacity(shared, fault, reason):
    parent, core, keys, _ = shared
    changes = {
        "standby-expired": lambda offer, window: replace(offer, reserved_until=window.reveal_close - 1),
        "over-budget": lambda offer, window: replace(offer, work_micros=76),
        "same-control": lambda offer, window: replace(offer, control=replace(offer.control,
                                                                            domain=window.controls[0].domain)),
    }
    claim_changes = {
        "late-approval": lambda claim, window: replace(claim, certified_at=window.frozen_at),
        "readiness-not-due": lambda claim, window: replace(claim, certified_at=window.readiness_deadline - 1),
    }
    with pytest.raises(ProtocolError, match=reason):
        bundle, child, new_core, intent = shadow_handoff(parent, core, keys, missed=fault == "readiness-not-due",
                                                         change_offer=changes.get(fault), change_claim=claim_changes.get(fault))
        if fault == "replayed-release":
            new_core = replace(new_core, round_id="different-release")
            intent = sign(SharedIntent(new_core, CANDIDATE), child.publisher, keys[child.publisher].sign)
        if fault == "missing-workflow":
            bundle = replace(bundle, workflow=bundle.participant)
        if fault == "standby-forgery":
            bundle = replace(bundle, workflow=replace(bundle.workflow, signature=bundle.participant.signature))
        if fault == "two-notaries":
            bundle = replace(bundle, approvals=bundle.approvals[:2])
        if fault in ("notary-disagreement", "replayed-withdrawal"):
            delegates = bundle.approvals
            claim = parent.verify(delegates[0], ReplacementClaim)
            if fault == "replayed-withdrawal":
                seat = parent.seats[0]
                old = Withdrawal(hashed("previous-window"), seat.seat_id, claim.certified_at - 1)
                withdrawal = sign(old, seat.participant, keys[seat.participant].sign)
                claim = replace(claim, withdrawal_id=withdrawal.id)
                changed = tuple(sign(claim, item.issuer, keys[item.issuer].sign) for item in delegates)
                bundle = replace(bundle, withdrawals=(withdrawal,), approvals=changed)
            else:
                issuer = delegates[-1].issuer
                altered = sign(replace(claim, certified_at=claim.certified_at + 1), issuer, keys[issuer].sign)
                bundle = replace(bundle, approvals=(*delegates[:-1], altered))
        child_id = DIFFERENT if fault == "foreign-child-pin" else child.id
        replay_replacement(parent, bundle, intent, expected_window_id=bundle.window.id, expected_child_id=child_id)


@pytest.mark.parametrize("replacement", [False, True], ids=["fixed-roster", "standby-handoff"])
def test_three_notaries_collect_and_replay_one_shared_round(shared, tmp_path, monkeypatch, capsysbinary, replacement):
    from mona import cli

    policy, core, keys, _ = shared
    source = Path(__file__).resolve().parents[1] / "examples" / "rebuild-proof"
    inputs = ("mona_release_fixture/__init__.py", "pyproject.toml")
    spec = BuildSpec(tuple(SourceFile(name, sha256((source / name).read_bytes()).hexdigest()) for name in inputs),
                     FIXTURE_SOURCE_EPOCH)
    actual = os.environ.get("MONA_TEST_SHARED_REAL") == "1"
    artifact = ORIGINAL if actual else CANDIDATE
    core = replace(core, source_bundle=spec.source_bundle, recipe=RECIPE, build_inputs=spec.build_inputs,
                   toolchain=toolchain_id())
    parent = policy
    if replacement:
        bundle, policy, core, certified_intent = shadow_handoff(parent, core, keys, missed=True, artifact=artifact)
    nonce = hashed("replicated-publisher")
    intent = SharedIntent(core, candidate_commitment(core, artifact, nonce))
    envelope = sign(intent, policy.publisher, keys[policy.publisher].sign)
    if replacement:
        assert envelope == certified_intent
        for name, data in (("parent", canonical(asdict(parent))), ("replacement", canonical(asdict(bundle))),
                           ("child-intent", envelope.to_bytes())):
            (tmp_path / name).write_bytes(data)
        command = ["replacement", "--parent", str(tmp_path / "parent"), "--bundle", str(tmp_path / "replacement"),
                   "--intent", str(tmp_path / "child-intent"), "--window-id", bundle.window.id,
                   "--child-policy-id", policy.id]
        outputs = []
        for fleet in ("fleet-a", "fleet-b"):
            assert cli.main(command) == 0
            outputs.append(capsysbinary.readouterr().out)
            (tmp_path / f"{fleet}.json").write_bytes(canonical(json.loads(outputs[-1])["policy"]))
        assert outputs[0] == outputs[1]
        shadow = json.loads(outputs[0])
        assert (shadow["mode"], shadow["maximum_micros"], shadow["reservation_id"]) == ("SHADOW_ONLY", 100, bundle.offer.id)
        assert policy.seats[0] == bundle.offer.seat and parent.seats[0] not in policy.seats
        parent_head = StatusCheckpoint(parent.id, 1, "", core.frozen_at, core.expires_at, (artifact,))
        with pytest.raises(ProtocolError, match="WRONG_SHARED_STATUS_POLICY"):
            status_lineage(policy, (status_certificate(parent, keys, parent_head),), now=core.reveal_close)
    opening = sign(CandidateOpening(envelope.id, artifact, nonce), policy.publisher, keys[policy.publisher].sign)
    plan_dir = tmp_path / "plan"
    plan_dir.mkdir()
    (plan_dir / "source").symlink_to(source, target_is_directory=True)
    for name, data in (("core", canonical(asdict(core))), ("build", canonical(asdict(spec))),
                       ("intent", envelope.to_bytes()), ("candidate", opening.to_bytes())):
        (plan_dir / f"{name}.json").write_bytes(data)
    plan = RoundPlan.read(plan_dir, policy)
    key = build_key(policy, intent)
    quote = Assignment(key, envelope.id, policy.publisher, 1, core.reveal_close, "live", 10, "")
    cutoff = core.frozen_at - 1
    pins, requests = fleet_demand(policy, quote, cutoff, 25)
    booked = book_capacity(policy, (quote,), pins, requests, cutoff=cutoff, now=core.frozen_at,
                           epoch_budget=50, publisher_quota=1)
    capacity = booked.plan
    assert capacity is not None and capacity.assignments == (quote,)
    ranking = allocate(capacity, allocation_history(policy, cutoff - 1, epoch=0), mode="performance", reserve_delay=5)

    def signer(issuer, trust):
        return keys[issuer].sign

    def fixture_build(spec, core, source, workspace, *, timeout):
        wheel = workspace / core.target.filename
        wheel.write_bytes(WHEEL_BYTES)
        return wheel

    runner = neurons.isolated_build if actual else fixture_build
    built_wheels = []

    def counted_build(*args, **kwargs):
        wheel = runner(*args, **kwargs)
        built_wheels.append(wheel.read_bytes())
        return wheel

    monkeypatch.setattr(neurons, "isolated_build", counted_build)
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

    for invalid_quote in (replace(quote, build_key=DIFFERENT), replace(quote, intent_id=DIFFERENT),
                          replace(quote, deadline=quote.deadline + 1)):
        with pytest.raises(ProtocolError, match="UNBOOKED_CAPACITY_INTENT"):
            witness_round(clients[0], plan, envelope, policy.seats[0].seat_id, tmp_path / "refuse",
                          clock=witness_clock, signer=signer, build_timeout=20,
                          capacity=replace(capacity, assignments=(invalid_quote,)))
    witness_round(clients[0], plan, envelope, policy.seats[3].seat_id, tmp_path / "reserve",
                  clock=witness_clock, signer=signer, build_timeout=20, capacity=capacity, allocation=ranking)
    assert not (tmp_path / "reserve").exists()
    assert not built_wheels and not (tmp_path / "refuse").exists()

    def deliver():
        for seat in policy.seats[:3]:
            for client in clients:
                witness_round(client, plan, envelope, seat.seat_id, tmp_path / seat.seat_id,
                              clock=witness_clock, signer=signer, build_timeout=20, capacity=capacity, allocation=ranking)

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
    assert len(built_wheels) == 3
    assert verify_receipt(policy, receipt, expected_build_key=key, now=core.reveal_close).status == "MATCH"
    if replacement:
        assert not (tmp_path / parent.seats[0].seat_id).exists()
        assert (tmp_path / bundle.offer.seat.seat_id).exists()
        receipt_path = tmp_path / "receipt.json"
        receipt_path.write_bytes(canonical(asdict(receipt)))
        for fleet in ("fleet-a", "fleet-b"):
            wheel = tmp_path / fleet / core.target.filename
            wheel.parent.mkdir()
            wheel.write_bytes(built_wheels[0])
            command = ["receipt", "--policy", str(tmp_path / f"{fleet}.json"), "verify", "--receipt", str(receipt_path),
                       "--build-key", key, "--wheel", str(wheel)]
            assert cli.main(command) == 0
            assert json.loads(capsysbinary.readouterr().out)["transcript_id"] == receipt.transcript.id
        wheel.write_bytes(wheel.read_bytes() + b"changed")
        assert cli.main(command) == 10
        assert json.loads(capsysbinary.readouterr().out)["reason"] == "STAGED_DIGEST_MISMATCH"
    assert shared_notary_round(plan, envelope, directories[0], port=ports[0], clock=clocks[0], signer=signer,
                               notary=policy.notaries[0]) == attestations[0]


def status_certificate(policy, keys, checkpoint):
    return CertifiedStatus(tuple(sign(checkpoint, issuer, keys[issuer].sign) for issuer in policy.notaries[:3]))


def test_matched_adaptive_federation_shadow(shared, tmp_path, capsysbinary):
    from mona import cli

    parent, core, keys, issue = shared
    source = Path(__file__).resolve().parents[1] / "examples" / "rebuild-proof"
    inputs = ("mona_release_fixture/__init__.py", "pyproject.toml")
    spec = BuildSpec(tuple(SourceFile(name, sha256((source / name).read_bytes()).hexdigest()) for name in inputs),
                     FIXTURE_SOURCE_EPOCH)
    core = replace(core, source_bundle=spec.source_bundle, recipe=RECIPE, build_inputs=spec.build_inputs,
                   toolchain=toolchain_id())
    actual = os.environ.get("MONA_TEST_SHARED_REAL") == "1"
    published = ORIGINAL if actual else CANDIDATE
    captures = {}
    case_arms = (("turnover", ("adaptive-federation", "mona")), ("digest-mismatch", ("mona", "adaptive-federation")))
    for case, arms in case_arms:
        candidate = published if case == "turnover" else DIFFERENT
        window = core if case == "turnover" else replace(core, frozen_at=core.frozen_at + 1,
                                                         reveal_close=core.reveal_close + 1)
        bundle, child, release, intent = shadow_handoff(parent, window, keys, artifact=candidate)
        key = bundle.window.build_key
        quote = Assignment(key, intent.id, child.publisher, 1, release.reveal_close, "live", 10, "")
        plan = CapacityPlan(child.id, 50, 1, (quote,))
        history = allocation_history(child, release.frozen_at - 1, epoch=0)
        order = allocate(plan, history, mode="performance", reserve_delay=5).orders[0].groups
        captures[case] = {}
        for arm in arms:
            roster = replay_replacement(parent, bundle, intent, expected_window_id=bundle.window.id,
                                        expected_child_id=child.id).policy
            outputs = []
            for group in order[:3]:
                work = tmp_path / case / arm / group
                work.mkdir(parents=True)
                if actual:
                    wheel = isolated_build(spec, release, source, work, timeout=20)
                    outputs.append(sha256(wheel.read_bytes()).hexdigest())
                else:
                    outputs.append(CANDIDATE)
            assert outputs == [published] * 3
            assert order[:3] == tuple(seat.group for seat in roster.seats[:3])
            receipt, _, _ = issue(outputs, roster=roster, sealed=intent, candidate=candidate,
                                  journal_name=f"{case}-{arm}")
            proof = (CapacityProof(key, receipt, ""),)
            capacity = settle_capacity(roster, plan, proof, expected_plan_id=plan.id,
                                       expected_proofs_id=capacity_proofs_id(proof), epoch=1, now=release.reveal_close)
            if arm == "adaptive-federation":
                approval = FederationApproval(roster.id, capacity.id)
                votes = tuple(sign(approval, notary, keys[notary].sign) for notary in roster.notaries[:3])
                assert approved_payables(roster, capacity, votes) == capacity.payables
                with pytest.raises(ProtocolError, match="FEDERATION_QUORUM_REQUIRED"):
                    approved_payables(roster, capacity, (votes[0], votes[0], votes[2]))
                with pytest.raises(ProtocolError, match="FEDERATION_CAPACITY_RECEIPT_MISMATCH"):
                    approved_payables(roster, replace(capacity, reserved_units=capacity.reserved_units + 1), votes)
            verify_dir = tmp_path / case / arm
            policy_path, receipt_path = verify_dir / "policy.json", verify_dir / "receipt.json"
            policy_path.write_bytes(canonical(asdict(roster)))
            receipt_path.write_bytes(canonical(asdict(receipt)))
            returns = []
            for fleet in ("fleet-a", "fleet-b"):
                copy = verify_dir / fleet / release.target.filename
                copy.parent.mkdir()
                copy.write_bytes(wheel.read_bytes() if actual else WHEEL_BYTES)
                code = cli.main(["receipt", "--policy", str(policy_path), "verify", "--receipt", str(receipt_path),
                                 "--build-key", key, "--wheel", str(copy)])
                assert code == (0 if case == "turnover" else 10)
                returns.append(json.loads(capsysbinary.readouterr().out)["status"])
            captures[case][arm] = {
                "decision_statuses": returns, "builds": len(outputs), "reserved_units": capacity.reserved_units,
                "credited_units": capacity.delivered_units, "transcript_id": receipt.transcript.id,
            }
        assert captures[case]["adaptive-federation"] == captures[case]["mona"]
    capture = os.environ.get("MONA_ADAPTIVE_CAPTURE")
    if capture:
        assert actual, "capture requires real isolated builds"
        Path(capture).write_bytes(canonical({"scope": "SAME_HOST_ENGINEERING_ONLY", "chain_writes": False,
                                             "real_payments": False, "timed_service": False, "pairs": captures}))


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


def fleet_demand(policy, quote, cutoff, count):
    pins, requests = [], []
    for number in range(count):
        fleet = f"fleet-{number:02d}"
        key = Ed25519PrivateKey.generate()
        pins.append(KeyPin(fleet, key.public_key().public_bytes_raw().hex()))
        requests.append(sign(FleetDemand(policy.id, quote_id(quote), cutoff), fleet, key.sign))
    return tuple(pins), tuple(requests)


def allocation_history(policy, closed, *, epoch=1):
    groups = tuple(GroupCapacity(seat.group, 1, 1, 1, 1, 1, 100 - index)
                   for index, seat in enumerate(policy.seats))
    return CapacityReceipt(hashed("history plan"), hashed("history proofs"), epoch, closed, 50, 30, groups, ())


def test_allocation_preserves_matched_control_wins_losses_and_ties(shared):
    policy, core, _, _ = shared
    history = allocation_history(policy, core.frozen_at - 1)
    jobs = tuple(Assignment(hashed(f"build-{index}"), hashed(f"intent-{index}"), policy.publisher, 2,
                            core.reveal_close + index, "live", 10, "") for index in range(3))
    target = CapacityPlan(policy.id, 150, 3, jobs)
    ranked = allocate(target, history, mode="performance", reserve_delay=2)
    static = allocate(target, history, mode="static", reserve_delay=2)
    primary = {order.intent_id: set(order.groups[:3]) for order in static.orders}
    groups = frozenset(seat.group for seat in policy.seats)
    choices = (set(ranked.orders[0].groups[:3]), primary[jobs[1].intent_id], groups)
    trials = tuple(TimingTrial(job.intent_id, 5000, tuple(WorkerTiming(group, 4000, group in matches)
                                                      for group in sorted(groups)))
                   for job, matches in zip(jobs, choices))
    result = compare_allocation(target, history, trials, reserve_delay=2)
    assert (result["wins"], result["losses"], result["ties"], result["reserved_units_per_arm"]) == (1, 1, 1, 150)
    assert result["evidence"] == "TIMING_MODEL_ONLY"
    assert compare_allocation(target, history, trials[::-1], reserve_delay=2) == result
    assert ranked.start_at(target, jobs[0].intent_id, core, policy.seats[-1].group, groups) == core.frozen_at + 2
    assert decode_record(Allocation, canonical(asdict(ranked))).id == ranked.id
    with pytest.raises(ProtocolError, match="ALLOCATION_HISTORY_NOT_PRIOR"):
        allocate(target, replace(history, epoch=2), mode="performance", reserve_delay=2)
    with pytest.raises(ProtocolError, match="ALLOCATION_OUTSIDE_RELEASE_WINDOW"):
        replace(ranked, history_closed_at=core.frozen_at).start_at(target, jobs[0].intent_id, core, "group-a", groups)
    with pytest.raises(ProtocolError, match="UNMATCHED_ALLOCATION_TRIALS"):
        compare_allocation(target, history, trials[:-1], reserve_delay=2)


def test_pilot_replay_requires_two_distinct_signed_deliveries_and_reviewed_payment(shared, tmp_path, capsys):
    from mona import cli

    policy, core, _, issue = shared
    signers = {name: Ed25519PrivateKey.generate() for name in ("fleet-a", "fleet-b", "reviewer")}
    pins = {name: KeyPin(name, key.public_key().public_bytes_raw().hex()) for name, key in signers.items()}
    close = core.reveal_close + 20
    terms = PilotTerms(policy.id, "pilot-deal", (pins["fleet-a"], pins["fleet-b"]), pins["reviewer"], "fleet-b", 1000,
                       core.frozen_at, close)
    issued = [issue(revision=revision) for revision in ("pilot-one", "pilot-two")]
    receipts = tuple(receipt for receipt, _, _ in issued)
    releases = tuple(PilotRelease(pilot_receipt_id(receipt), key) for receipt, key, _ in issued)
    notes = [(fleet.issuer, PilotRun(terms.id, release.receipt_id, CANDIDATE, hashed(f"{fleet.issuer}:{index}"),
                                    core.reveal_close + index, 50, "shadow", "ALLOW"))
             for fleet in terms.fleets for index, release in enumerate(releases)]

    def signed(issuer, record):
        return sign(record, issuer, signers[issuer].sign)

    runs = tuple(signed(issuer, record) for issuer, record in notes)
    costs = tuple(PilotCost(category, 100, hashed(category)) for category in COST_CATEGORIES)
    review = PilotFinance(terms.id, close, hashed("order"), hashed("invoice"), hashed("settled"), 1100, 100, costs)
    finance = signed("reviewer", review)

    def replay(observations, payment):
        return replay_pilot(terms, policy, releases, receipts, observations, payment, expected_terms_id=terms.id, now=close)

    result = replay(runs, finance)
    assert result["paid_repeat_attested"] and result["repeat_delivery_attested"]
    assert not result["identity_and_settlement_independently_verified"]
    assert (result["net_revenue_usd_micros"], result["cost_usd_micros"], result["contribution_usd_micros"]) == (1000, 500, 500)
    assert not replay(runs[:-1], finance)["paid_repeat_attested"]
    assert not replay(runs, None)["paid_repeat_attested"]
    assert not replay(runs, signed("reviewer", replace(review, refunded_usd_micros=101)))["paid_repeat_attested"]
    with pytest.raises(ProtocolError, match="FOREIGN_OR_DUPLICATE_PILOT_RUN"):
        replay((*runs[:3], runs[0]), finance)
    with pytest.raises(ProtocolError, match="PILOT_ALLOW_DOES_NOT_MATCH_RECEIPT"):
        replay((signed(notes[0][0], replace(notes[0][1], wheel_digest=DIFFERENT)), *runs[1:]), finance)
    with pytest.raises(ProtocolError, match="PILOT_FINANCE_NOT_RECONCILED_AFTER_WINDOW"):
        replay(runs, signed("reviewer", replace(review, reviewed_at=close - 1)))

    def document(name, value):
        path = tmp_path / name
        path.write_bytes(canonical(value))
        return str(path)

    options = ["pilot", "replay", "--terms-id", terms.id]
    for name, value in (("terms", asdict(terms)), ("policy", asdict(policy)),
                        ("releases", [asdict(item) for item in releases]), ("receipts", [asdict(item) for item in receipts]),
                        ("runs", [asdict(item) for item in runs]), ("finance", asdict(finance))):
        options.extend((f"--{name}", document(f"{name}.json", value)))
    assert cli.main(options) == 0
    assert json.loads(capsys.readouterr().out) == result


@pytest.mark.parametrize("fleets", [1, 3, 10, 25])
def test_booking_coalesces_fleet_demand_at_a_fixed_reservation(shared, fleets):
    policy, core, _, _ = shared
    quote = Assignment(hashed("build"), hashed("intent"), policy.publisher, 1, core.reveal_close, "live", 10, "")
    cutoff = core.frozen_at
    pins, requests = fleet_demand(policy, quote, cutoff, fleets)
    limits = dict(cutoff=cutoff, now=cutoff, epoch_budget=50, publisher_quota=1)
    booking = book_capacity(policy, (quote,), pins, requests, **limits)
    assert booking == book_capacity(policy, (quote,), pins[::-1], (*requests[::-1], requests[0]), **limits)
    assert booking.plan == CapacityPlan(policy.id, 50, 1, (quote,))
    assert booking.plan_id == booking.plan.id
    epoch = booking.epochs[0]
    assert (epoch.booked_live_jobs, epoch.reserved_units, epoch.booked_fleet_requests) == (1, 50, fleets)
    assert (epoch.coalesced_requests, epoch.duplicate_reservation_units) == (fleets - 1, (fleets - 1) * 50)


def test_booking_preserves_audits_and_reports_holds(shared):
    policy, core, _, _ = shared
    cutoff = core.frozen_at
    quote = Assignment(hashed("build"), hashed("intent"), policy.publisher, 1, core.reveal_close, "live", 10, "")
    audit = replace(quote, build_key=hashed("audit build"), intent_id=hashed("audit intent"),
                    kind="audit", audit_commitment=hashed("seal"))
    unused = replace(quote, build_key=hashed("unused build"), intent_id=hashed("unused intent"))
    keys, signed = fleet_demand(policy, quote, cutoff, 1)
    read = dict(cutoff=cutoff, now=cutoff)
    for budget, quota, reason in ((50, 2, "EPOCH_BUDGET"), (100, 1, "PUBLISHER_QUOTA")):
        result = book_capacity(policy, (quote, audit, unused), keys, signed,
                               epoch_budget=budget, publisher_quota=quota, **read)
        assert result.plan == CapacityPlan(policy.id, budget, quota, (audit,))
        assert {item.build_key: item.status for item in result.decisions} == {
            audit.build_key: "BOOKED", quote.build_key: reason, unused.build_key: "NO_FLEET_DEMAND",
        }
    no_orders = book_capacity(policy, (quote,), keys, (), epoch_budget=50, publisher_quota=1, **read)
    assert no_orders.plan is None and no_orders.epochs[0].reserved_units == 0
    with pytest.raises(ProtocolError, match="AUDIT_RESERVATION_EXCEEDS_LIMITS"):
        book_capacity(policy, (audit,), keys, (), epoch_budget=49, publisher_quota=2, **read)


def test_booking_rejects_bad_pins_tampered_terms_and_future_cutoff(shared):
    policy, core, _, _ = shared
    cutoff = core.frozen_at
    quote = Assignment(hashed("build"), hashed("intent"), policy.publisher, 1, core.reveal_close, "live", 10, "")
    pins, requests = fleet_demand(policy, quote, cutoff, 1)
    limits = dict(epoch_budget=50, publisher_quota=1, now=cutoff, cutoff=cutoff)
    for quotes, keys, evidence, overrides, reason in (
        ((quote,), policy.keys[:1], requests, {}, "CONFLICTING_FLEET_PINS"),
        ((quote,), (*pins, replace(pins[0], issuer="other-fleet")), requests, {}, "CONFLICTING_FLEET_PINS"),
        ((quote,), (replace(pins[0], issuer="other-fleet"),), requests, {}, "UNENROLLED_FLEET"),
        ((replace(quote, unit_price=11),), pins, requests, {}, "FLEET_DEMAND_OUTSIDE_BOOKING"),
        ((quote,), pins, requests, {"cutoff": cutoff - 1}, "FLEET_DEMAND_OUTSIDE_BOOKING"),
        ((quote,), pins, requests, {"now": cutoff - 1}, "INVALID_BOOKING_LIMITS"),
        ((quote, quote), pins, requests, {}, "DUPLICATE_BOOKING_QUOTE"),
        ((quote,), pins, (replace(requests[0], signature="00" * 64),), {}, "BAD_SIGNATURE"),
    ):
        with pytest.raises(ProtocolError, match=reason):
            book_capacity(policy, quotes, keys, evidence, **(limits | overrides))


def test_booking_cli_signs_and_replays_canonical_capacity_plan(shared, tmp_path, monkeypatch, capsysbinary):
    from mona import cli

    policy, core, _, issue = shared
    cutoff = core.frozen_at
    receipt, build, _ = issue()
    signed = receipt.transcript.intent
    quote = Assignment(build, signed.id, policy.publisher, 1, core.reveal_close, "live", 10, "")
    key = Ed25519PrivateKey.generate()
    pin = KeyPin("fleet", key.public_key().public_bytes_raw().hex())

    def document(name, value):
        path = tmp_path / name
        path.write_bytes(canonical(value))
        return str(path)

    base = ["booking", "--policy", document("policy.json", asdict(policy)), "--cutoff", str(cutoff)]
    monkeypatch.setattr(cli.time, "time", lambda: cutoff - 1)
    monkeypatch.setattr(cli, "_signing_key", lambda path: key)
    assert cli.main([*base, "quote", "--intent", document("intent.json", asdict(signed)),
                     "--epoch", "1", "--unit-price", "10"]) == 0
    offered = capsysbinary.readouterr().out
    assert decode_record(Assignment, offered) == quote
    quote_file = tmp_path / "quote.json"
    quote_file.write_bytes(offered)
    assert cli.main([*base, "sign", "--quote", str(quote_file),
                     "--fleet", pin.issuer, "--key", "unused"]) == 0
    request = json.loads(capsysbinary.readouterr().out)
    monkeypatch.setattr(cli.time, "time", lambda: cutoff)
    assert cli.main([*base, "plan", "--quotes", document("quotes.json", [asdict(quote)]),
                     "--fleets", document("fleets.json", [asdict(pin)]), "--requests", document("requests.json", [request]),
                     "--epoch-budget", "50", "--publisher-quota", "1"]) == 0
    booking = json.loads(capsysbinary.readouterr().out)
    plan = decode_record(CapacityPlan, canonical(booking["plan"]))
    assert plan.assignments == (quote,) and booking["plan_id"] == plan.id


def test_witness_refuses_unpinned_capacity_plan_at_startup(shared, tmp_path, capsys):
    policy, core, _, _ = shared
    quote = Assignment(hashed("build"), hashed("intent"), policy.publisher, 1, core.reveal_close, "live", 10, "")
    policy_path = tmp_path / "policy.json"
    capacity_path = tmp_path / "capacity.json"
    policy_path.write_bytes(canonical(asdict(policy)))
    capacity_path.write_bytes(canonical(asdict(CapacityPlan(policy.id, 50, 1, (quote,)))))
    state = tmp_path / "state"
    command = ["--endpoint", "http://127.0.0.1:1", "--seat", policy.seats[0].seat_id,
               "--inbox", str(tmp_path / "inbox"), "--state", str(state),
               "--shared-policy", str(policy_path), "--capacity-plan", str(capacity_path)]
    assert neurons.witness_main(command) == 2 and "CAPACITY_PLAN_AND_PIN_REQUIRED" in capsys.readouterr().err
    assert neurons.witness_main([*command, "--capacity-plan-id", hashed("wrong")]) == 2
    assert "UNAPPROVED_CAPACITY_PLAN" in capsys.readouterr().err and not state.exists()


def test_capacity_scores_from_frozen_reservations_and_replay_is_idempotent(shared, tmp_path, capsysbinary):
    from mona import cli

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
    cutoff = core.frozen_at
    key = Ed25519PrivateKey.generate()
    pin = KeyPin("fleet", key.public_key().public_bytes_raw().hex())
    requests = tuple(sign(FleetDemand(policy.id, quote_id(job), cutoff), pin.issuer, key.sign)
                     for job in jobs if job.kind == "live")
    booking = book_capacity(policy, jobs, (pin,), requests, cutoff=cutoff, now=cutoff,
                            epoch_budget=200, publisher_quota=4)
    ledger = booking.plan
    assert ledger == CapacityPlan(policy.id, 200, 4, jobs)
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

    target = replace(ledger, assignments=(replace(jobs[1], epoch=3, deadline=core.reveal_close + 1),))
    command = ["allocation", "--plan-id", ledger.id, "--proofs-id", capacity_proofs_id(proofs), "--epoch", "2",
               "--target-id", target.id, "--mode", "performance", "--reserve-delay", "5"]
    for name, value in (("policy", asdict(policy)), ("plan", asdict(ledger)), ("target", asdict(target)),
                        ("proofs", [asdict(item) for item in proofs])):
        path = tmp_path / f"{name}.json"
        path.write_bytes(canonical(value))
        command.extend((f"--{name}", str(path)))
    assert cli.main(command) == 0
    output = json.loads(capsysbinary.readouterr().out)
    assert output["allocation_id"] == allocate(target, results, mode="performance", reserve_delay=5).id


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


@pytest.mark.parametrize("permits", [(True, False), (True, True)])
def test_capacity_submission_uses_agreement_permit_minimum(shared, tmp_path, monkeypatch, permits):
    policy, core, _, _ = shared
    subnet = replace(policy.subnet, genesis=neuron_chain.GENESIS, netuid=677)
    block = hashed("proposal origin")
    proposal = SimpleNamespace(observed_block=block)
    receipt = SimpleNamespace(groups=(SimpleNamespace(score=100),))
    miner = CapacityMiner("group-a", "witness-hotkey")
    reads = {"ValidatorPermit": (*permits, False), "Uids": 2, "Keys": miner.hotkey}
    reader = SimpleNamespace(value=lambda pallet, item, keys, at: reads[item])
    monkeypatch.setattr(neuron_chain, "propose_capacity_weights", lambda *args, **kwargs: proposal)
    monkeypatch.setattr(neuron_chain, "_submission_version", lambda *args: None)

    def reconcile():
        return neuron_chain.run_capacity_submission(reader, subnet, receipt, "validator-a", (miner,), tmp_path,
                                                    lambda: core.reveal_close)

    if permits[1]:
        assert reconcile() == "WAITING_FOR_NEXT_EPOCH_OR_RATE_LIMIT"
    else:
        with pytest.raises(ProtocolError, match="INSUFFICIENT_VALIDATOR_PERMITS"):
            reconcile()


def test_capacity_agreement_replays_two_attributed_finalized_rows(shared, monkeypatch):
    from mona_subnet import chain

    policy, core, _, _ = shared
    subnet = replace(policy.subnet, genesis=neuron_chain.GENESIS, netuid=677)
    validators = ("validator-a", "validator-b")
    miners = tuple(CapacityMiner(seat.group, f"miner-{seat.group}") for seat in policy.seats)
    keys = (*validators, *(miner.hotkey for miner in miners))
    heights = {height: hashed(f"block-{height}") for height in (100, 101, 102, 103)}
    commit_blocks = (heights[101], heights[102])
    application = heights[103]
    now = core.reveal_close + 5
    origin = SubnetHead(subnet, "owner", heights[100], 100, now - 5)
    end = SubnetHead(subnet, "owner", application, 103, now)
    receipt = allocation_history(policy, origin.observed_at)
    source = {commit_blocks[0]: b"a", commit_blocks[1]: b"b"}
    ciphertexts = (hashed("cipher-a"), hashed("cipher-b"))

    class Reader:
        head = origin
        updates = (101, 102, 0, 0, 0, 0, 0)
        rows = ()
        result = "ExtrinsicSuccess"

        def block_hash(self, height):
            return heights[height]

        def block_number(self, block):
            return next(height for height, known in heights.items() if known == block)

        def value(self, pallet, item, args, block):
            assert (pallet, args[0]) == ("SubtensorModule", 677)
            if item == "Keys":
                return keys[args[1]]
            if item == "Uids":
                return keys.index(args[1])
            return {"ValidatorPermit": (True, True, False, False, False, False, False), "LastUpdate": self.updates,
                    "MinAllowedWeights": 1, "MaxWeightsLimit": 65535, "WeightsVersionKey": 9,
                    "CommitRevealWeightsEnabled": True, "Weights": self.rows}[item]

        def events(self, block):
            if block in source:
                index = commit_blocks.index(block)
                return (RuntimeEvent("System", self.result, (), 0),
                        RuntimeEvent("SubtensorModule", "TimelockedWeightsCommitted",
                                     (validators[index], 677, f"0x{ciphertexts[index]}", 10), 0))
            assert block == application
            return tuple(event for uid, validator in enumerate(validators) for event in (
                RuntimeEvent("SubtensorModule", "WeightsSet", (677, uid), None),
                RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (677, validator), None),
            ))

        def extrinsics(self, block):
            return [f"0x{source[block].hex()}"]

    reader = Reader()
    monkeypatch.setattr(chain, "finalized_subnet", lambda reader, *args: reader.head)
    monkeypatch.setattr(neuron_chain, "finalized_subnet", lambda reader, *args: reader.head)
    monkeypatch.setattr(chain, "_subnet_at", lambda _reader, _net, block: {origin.block: origin, end.block: end}[block])
    proposals = tuple(propose_capacity_weights(reader, subnet, receipt, validator, miners, now=now, max_age=180)
                      for validator in validators)
    reader.head = end
    reader.rows = tuple(zip(proposals[0].uids, proposals[0].weights))
    evidence = tuple(neuron_chain.CapacityApplication(neuron_chain.Submission(
        proposal, blake2b(source[inclusion], digest_size=32).hexdigest(), ciphertext, 10), inclusion, application)
        for proposal, inclusion, ciphertext in zip(proposals, commit_blocks, ciphertexts))

    def check(items):
        return neuron_chain.verify_capacity_agreement(reader, subnet, receipt, miners, validators, items, now=now)

    result = check(evidence[::-1])
    assert [item["validator"] for item in result["applications"]] == list(validators)
    assert result["receipt_id"] == receipt.id and not result["clipping_verified"]
    with pytest.raises(ProtocolError, match="INSUFFICIENT_OR_UNENROLLED_CAPACITY_VALIDATORS"):
        check((evidence[0], evidence[0]))
    with pytest.raises(ProtocolError, match="CAPACITY_APPLICATIONS_DIFFER_IN_BLOCK"):
        check((evidence[0], replace(evidence[1], application_block=commit_blocks[1])))
    reader.result = "ExtrinsicFailed"
    with pytest.raises(ProtocolError, match="COMMIT_EVENT_MISMATCH"):
        check(evidence)
    reader.result = "ExtrinsicSuccess"
    reader.updates = (101, 101, 0, 0, 0, 0, 0)
    with pytest.raises(ProtocolError, match="WEIGHT_APPLICATION_NOT_ATTRIBUTABLE"):
        check(evidence)
