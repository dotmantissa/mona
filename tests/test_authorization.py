from dataclasses import replace

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from mona_subnet.authorization import endorse_report, issue_report, sign_weight_approval, verify_endorsements, verify_weight_approvals
from mona_subnet.chain import RuntimeEvent, propose_weights
from mona_subnet.journal import replay_snapshot
from mona_subnet.scoring import score
from mona_subnet.verdict import Outcome, decide
from mona_subnet.wire import ProtocolError

from conftest import hashed
from test_scoring import close, complete, policy_context
from test_subnet_integration import weight_round as weight_round


def test_report_threshold_requires_distinct_exact_approvals(actors):
    intent, journal = complete(actors)
    snapshot = close(actors, journal)
    report = score(actors.trust, intent, snapshot)
    signed = actors.sign(report, "validator")
    original = actors.path.read_bytes()
    replay = replay_snapshot(actors.path, intent, actors.trust, report.evaluated_at)
    assert (replay, actors.path.read_bytes()) == (snapshot, original)
    signers = {issuer: Ed25519PrivateKey.generate() for issuer in ("second", "third")}
    keys = {issuer: key.public_key() for issuer, key in signers.items()}

    def endorse(issuer, signed_report=signed):
        return endorse_report(actors.trust, intent, signed_report, replay, keys, issuer, signers[issuer].sign, now=301)

    def verdict(threshold, approvals, *, validators=keys, signed_report=signed):
        def authorize(release, quorum, now):
            return verify_endorsements(actors.trust, release, quorum, validators, threshold, approvals)

        return decide(*policy_context(actors, intent), actors.trust, intent, signed_report, now=301, authorize=authorize,
                      alternate_keys=validators)

    approval = endorse("second")
    assert verdict(1, (), validators={}).authority_mode == "VALIDATOR_QUORUM"
    assert verdict(2, ()).outcome is Outcome.UNKNOWN
    assert verdict(2, (approval,)).outcome is Outcome.ALLOW
    assert verdict(2, (endorse("third"),)).outcome is Outcome.ALLOW
    assert verdict(3, (approval,)).outcome is Outcome.UNKNOWN
    assert verdict(3, (approval, endorse("third"))).outcome is Outcome.ALLOW
    alternate = issue_report(actors.trust, intent, replay, keys, "second", signers["second"].sign, now=301)
    assert verdict(2, (), signed_report=alternate).outcome is Outcome.UNKNOWN
    assert verdict(2, (endorse("third", alternate),), signed_report=alternate).outcome is Outcome.ALLOW
    assert verdict(2, (approval,), signed_report=alternate).reason == "UNENROLLED_OR_DUPLICATE_VALIDATOR"
    assert decide(*policy_context(actors, intent), actors.trust, intent, alternate, now=301).outcome is Outcome.HOLD
    assert verdict(2, (approval, approval)).reason == "UNENROLLED_OR_DUPLICATE_VALIDATOR"
    assert verdict(2, (replace(approval, issuer="stranger"),)).outcome is Outcome.HOLD
    assert verdict(2, (approval,), validators={"second": keys["second"], "third": keys["second"]}).reason == (
        "SHARED_VALIDATOR_SIGNER"
    )
    conflict = actors.sign(replace(report, expires_at=report.expires_at - 1), "validator")
    assert verdict(2, (approval,), signed_report=conflict).reason == "VALIDATOR_REPORT_MISMATCH"
    with pytest.raises(ProtocolError, match="VALIDATOR_JOURNAL_DISAGREES"):
        endorse("second", conflict)


def test_weight_approvals_require_current_matching_finalized_rows(weight_round, monkeypatch):
    reader, actors, intent, report, seats = weight_round
    signed = actors.sign(report, "validator")
    validators = ("validator-hotkey", "validator-second")
    signers = {validator: Ed25519PrivateKey.generate() for validator in validators}

    def verify(validator, payload, signature):
        try:
            signers[validator].public_key().verify(bytes.fromhex(signature), payload)
        except InvalidSignature:
            return False
        return True

    monkeypatch.setattr(reader, "verify_owner", verify)
    reader.set("Uids", 3, validators[1])
    reader.set("Keys", validators[1], 3)
    reader.set("ValidatorPermit", [True, False, False, True])
    proposals = [propose_weights(reader, actors.trust, intent, signed, validator, seats, now=301, max_age=60)
                 for validator in validators]
    reader.advance()
    reader.block_events = tuple(event for proposal in proposals for event in (
        RuntimeEvent("SubtensorModule", "WeightsSet", (1, proposal.validator_uid), None),
        RuntimeEvent("SubtensorModule", "TimelockedWeightsRevealed", (1, proposal.validator_hotkey), None),
    ))
    for proposal in proposals:
        reader.set("Weights", list(zip(proposal.uids, proposal.weights, strict=True)), proposal.validator_uid)
    proofs = tuple(sign_weight_approval(proposal, reader.block, signers[proposal.validator_hotkey].sign)
                   for proposal in proposals)

    def check(approvals, signed_report=signed):
        return verify_weight_approvals(reader, actors.trust, intent, signed_report, validators, 2, seats,
                                       approvals, now=325, max_age=60)

    assert check(proofs).mode == "CHAIN_WEIGHTS"
    with pytest.raises(ProtocolError, match="INSUFFICIENT_CHAIN_APPROVALS"):
        check(proofs[:1])
    with pytest.raises(ProtocolError, match="UNENROLLED_OR_DUPLICATE_VALIDATOR"):
        check((proofs[0], proofs[0]))
    with pytest.raises(ProtocolError, match="FOREIGN_WEIGHT_PROPOSAL"):
        check(proofs, actors.sign(replace(report, expires_at=report.expires_at - 1), "validator"))
    with pytest.raises(ProtocolError, match="INVALID_WEIGHT_APPROVAL_SIGNATURE"):
        check((proofs[0], replace(proofs[1], application_block=hashed("foreign block"))))
    reader.advance(millis=324_000)
    reader.set("Weights", [(1, 65535), (2, 1000)], 3)
    with pytest.raises(ProtocolError, match="WEIGHT_APPROVAL_ROW_CHANGED"):
        check(proofs)
    reader.set("ValidatorPermit", [True, False, False, False])
    with pytest.raises(ProtocolError, match="VALIDATOR_NOT_PERMITTED"):
        check(proofs)
