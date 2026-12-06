from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from conftest import Clock, hashed
from mona_subnet.journal import Channel, RoundJournal, replay_snapshot
from mona_subnet.protocol import (BuildEvidence, CandidateOpening, WitnessCommit, WitnessReveal, WitnessSeat,
                                 candidate_commitment, witness_commitment)
from mona_subnet.shared_receipts import (KeyPin, SharedIntent, SharedPolicy, SharedReceipt, SharedTranscript,
                                        attest_transcript, build_key, verify_receipt)
from mona_subnet.wire import ProtocolError, canonical, sign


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

    def round_receipt(outputs=(CANDIDATE,) * 3, *, wrong_toolchain=False, bad_opening=False):
        def signed(message, issuer):
            return sign(message, issuer, keys[issuer].sign)

        publisher_nonce = hashed("publisher secret")
        intent = SharedIntent(core, candidate_commitment(core, CANDIDATE, publisher_nonce))
        intent_envelope = signed(intent, "publisher")
        path = tmp_path / "shared.sqlite3"
        clock = Clock(start)
        journal = RoundJournal(path, intent_envelope, policy, clock)
        reveals = []
        for seat, output in zip(seats, outputs):
            nonce = hashed(seat.seat_id)
            commitment = witness_commitment(intent_envelope.id, seat, output, nonce)
            journal.submit(Channel.COMMIT, signed(WitnessCommit(intent_envelope.id, seat.seat_id, commitment),
                                                  seat.participant))
            toolchain = hashed("drift") if wrong_toolchain and seat == seats[0] else core.toolchain
            evidence = signed(BuildEvidence(intent_envelope.id, seat.seat_id, core.source_bundle, core.recipe,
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
