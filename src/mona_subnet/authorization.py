from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .chain import ChainUnavailable, FinalizedReader, WeightProposal, finalized_subnet, observe_report_weights
from .incentives import ArchivedRound
from .journal import RoundSnapshot
from .scoring import score, verify_report
from .trust import PinnedRoundTrust
from .wire import Envelope, Message, ProtocolError, canonical, digest, hex_bytes, identifier, require, sign, verify


class ApprovalUnavailable(ProtocolError):
    pass


@dataclass(frozen=True, slots=True)
class Approval:
    mode: str
    expires_at: int | None = None
    chain_block: str | None = None


@dataclass(frozen=True, slots=True)
class ReportEndorsement(Message):
    wire_type = "mona/report-endorsement"
    intent_id: str
    report_id: str

    def __post_init__(self) -> None:
        digest(self.intent_id)
        digest(self.report_id)


def _validator_keys(trust: PinnedRoundTrust, validators: Mapping[str, Ed25519PublicKey]) -> dict[str, Ed25519PublicKey]:
    known_keys = {key.public_bytes_raw() for key in trust.keys.values()}
    encoded = {key.public_bytes_raw() for key in validators.values()}
    require(len(validators) <= 31 and len(encoded) == len(validators)
            and not (set(trust.keys) & set(validators) or known_keys & encoded), "SHARED_VALIDATOR_SIGNER")
    for issuer in validators:
        identifier(issuer)
    return {trust.roster.validator: trust.keys[trust.roster.validator], **validators}


def verify_endorsements(trust: PinnedRoundTrust, intent: Envelope, report: Envelope,
                        validators: Mapping[str, Ed25519PublicKey], threshold: int,
                        endorsements: tuple[Envelope, ...]) -> Approval:
    keys = _validator_keys(trust, validators)
    verify_report(trust, intent, report, alternate_keys=validators)
    require(type(threshold) is int and 1 <= threshold <= len(keys), "INVALID_VALIDATOR_THRESHOLD")
    require(len(endorsements) <= len(validators), "TOO_MANY_ENDORSEMENTS")
    seen = {report.issuer}
    expected = ReportEndorsement(intent.id, report.id)
    for envelope in endorsements:
        issuer = envelope.issuer
        require(issuer in keys and issuer not in seen, "UNENROLLED_OR_DUPLICATE_VALIDATOR")
        require(verify(envelope, ReportEndorsement, keys[issuer]) == expected, "VALIDATOR_REPORT_MISMATCH")
        seen.add(issuer)
    if len(seen) < threshold:
        raise ApprovalUnavailable("INSUFFICIENT_VALIDATOR_SIGNATURES")
    return Approval("VALIDATOR_QUORUM")


def endorse_report(trust: PinnedRoundTrust, intent: Envelope, report: Envelope, snapshot: RoundSnapshot,
                   validators: Mapping[str, Ed25519PublicKey], issuer: str, signer: Callable[[bytes], bytes],
                   *, now: int) -> Envelope:
    keys = _validator_keys(trust, validators)
    require(issuer in keys and issuer != report.issuer, "UNENROLLED_OR_DUPLICATE_VALIDATOR")
    verify_journal(trust, intent, report, snapshot, now=now, alternate_keys=validators)
    envelope = sign(ReportEndorsement(intent.id, report.id), issuer, signer)
    verify(envelope, ReportEndorsement, keys[issuer])
    return envelope


def issue_report(trust: PinnedRoundTrust, intent: Envelope, snapshot: RoundSnapshot,
                 validators: Mapping[str, Ed25519PublicKey], issuer: str, signer: Callable[[bytes], bytes],
                 *, now: int) -> Envelope:
    require(issuer in _validator_keys(trust, validators), "UNENROLLED_VALIDATOR")
    computed = score(trust, intent, snapshot)
    require(computed.evaluated_at <= now < computed.expires_at, "ENDORSEMENT_REPORT_NOT_FRESH")
    envelope = sign(computed, issuer, signer)
    verify_report(trust, intent, envelope, alternate_keys=validators)
    return envelope


def verify_journal(trust: PinnedRoundTrust, intent: Envelope, report: Envelope, snapshot: RoundSnapshot,
                   *, now: int, alternate_keys: Mapping[str, Ed25519PublicKey] | None = None) -> None:
    original = verify_report(trust, intent, report, alternate_keys=alternate_keys)
    require(snapshot.evaluated_at == original.evaluated_at and original.evaluated_at <= now < original.expires_at,
            "ENDORSEMENT_REPORT_NOT_FRESH")
    require(score(trust, intent, snapshot) == original, "VALIDATOR_JOURNAL_DISAGREES")


@dataclass(frozen=True, slots=True)
class SignedWeightApproval:
    proposal: WeightProposal
    application_block: str
    signature: str

    def __post_init__(self) -> None:
        digest(self.application_block)
        hex_bytes(self.signature, 64)

    def payload(self) -> bytes:
        return canonical({"type": "mona/validator-weight-approval", "version": 1,
                          "proposal": asdict(self.proposal), "application_block": self.application_block})


def sign_weight_approval(proposal: WeightProposal, block: str, signer: Callable[[bytes], bytes]) -> SignedWeightApproval:
    unsigned = SignedWeightApproval(proposal, block, "00" * 64)
    return SignedWeightApproval(proposal, block, signer(unsigned.payload()).hex())


def verify_weight_approvals(reader: FinalizedReader, trust: PinnedRoundTrust, intent: Envelope, report: Envelope,
                            validators: tuple[str, ...], threshold: int, seats: dict[str, str],
                            approvals: tuple[SignedWeightApproval, ...], *, now: int, max_age: int,
                            history: tuple[ArchivedRound, ...] = ()) -> Approval:
    require(type(threshold) is int and 2 <= threshold <= len(validators) <= 16
            and len(set(validators)) == len(validators), "INVALID_CHAIN_THRESHOLD")
    require(not set(validators) & set(seats.values()), "VALIDATOR_ASSIGNED_WITNESS_SEAT")
    if len(approvals) < threshold:
        raise ApprovalUnavailable("INSUFFICIENT_CHAIN_APPROVALS")
    require(len(approvals) <= len(validators), "TOO_MANY_CHAIN_APPROVALS")
    reported = verify_report(trust, intent, report)
    head = finalized_subnet(reader, trust.core.subnet, now, max_age)
    seen: set[str] = set()
    rows: set[tuple] = set()
    netuid = trust.core.subnet.netuid

    def read(item, *keys):
        return reader.value("SubtensorModule", item, (netuid, *keys), head.block)

    try:
        permits = read("ValidatorPermit")
        require(isinstance(permits, (list, tuple)), "VALIDATOR_PERMITS_UNAVAILABLE")
        for proof in approvals:
            proposal = proof.proposal
            validator = proposal.validator_hotkey
            require(validator in validators and validator not in seen, "UNENROLLED_OR_DUPLICATE_VALIDATOR")
            require(reader.verify_owner(validator, proof.payload(), proof.signature), "INVALID_WEIGHT_APPROVAL_SIGNATURE")
            uid = proposal.validator_uid
            require(uid < len(permits) and permits[uid] is True and read("Keys", uid) == validator,
                "VALIDATOR_NOT_PERMITTED")
            observed = observe_report_weights(reader, proposal, trust, intent, report, validator, seats,
                                              now=now, max_age=max_age, block=proof.application_block, history=history)
            require(observed.height <= head.height, "WEIGHT_APPROVAL_AHEAD_OF_HEAD")
            require(all(read("Keys", target) == hotkey for target, hotkey in
                        zip(proposal.uids, proposal.hotkeys, strict=True)), "UID_MAPPING_CHANGED")
            current = read("Weights", uid)
            require(isinstance(current, (list, tuple)) and tuple(sorted(tuple(pair) for pair in current))
                    == observed.weights, "WEIGHT_APPROVAL_ROW_CHANGED")
            rows.add(observed.weights)
            seen.add(validator)
    except (ProtocolError, ChainUnavailable):
        raise
    except Exception as error:
        raise ChainUnavailable("CHAIN_WEIGHT_APPROVALS_UNAVAILABLE") from error
    require(len(rows) == 1, "VALIDATOR_WEIGHTS_DISAGREE")
    return Approval("CHAIN_WEIGHTS", min(reported.expires_at, head.observed_at + max_age), head.block)
