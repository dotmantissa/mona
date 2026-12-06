from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path
import secrets

from .protocol import BuildEvidence, WitnessCommit, WitnessReveal, witness_commitment
from .trust import PinnedRoundTrust
from .wire import Envelope, canonical, decode_record, require, sign


@dataclass(frozen=True, slots=True)
class PendingOpening:
    commitment: Envelope
    opening: Envelope
    workflow_evidence: Envelope


def commit_build(trust: PinnedRoundTrust, intent_envelope: Envelope, seat_id: str, wheel: Path,
                 workflow_evidence: Envelope, private_spool: Path, signer: Callable[[bytes], bytes],
                 *, now: int) -> Envelope:
    intent = trust.intent(intent_envelope)
    core = intent.core
    require(trust.candidate_embargoed and core.frozen_at <= now < core.commit_close, "COMMIT_NOT_OPEN")
    seat = trust.roster.seat(seat_id)
    proof = trust.verify(workflow_evidence, BuildEvidence, issuer=seat.workflow)
    with wheel.open("rb") as artifact:
        rebuilt = hashlib.file_digest(artifact, "sha256").hexdigest()
    require((proof.intent_id, proof.builder, proof.source_bundle, proof.recipe, proof.build_inputs, proof.toolchain,
             proof.target, proof.rebuild_digest) == (intent_envelope.id, seat_id, core.source_bundle, core.recipe,
                                                     core.build_inputs, core.toolchain, core.target, rebuilt)
            and now < proof.expires_at and wheel.name == core.target.filename, "WORKFLOW_OUTPUT_MISMATCH")
    nonce = secrets.token_hex(32)
    commitment = witness_commitment(intent_envelope.id, seat, rebuilt, nonce)
    sealed = sign(WitnessCommit(intent_envelope.id, seat_id, commitment), seat.participant, signer)
    opening = sign(WitnessReveal(intent_envelope.id, seat_id, rebuilt, nonce, workflow_evidence.id), seat.participant, signer)
    trust.verify(sealed, WitnessCommit, issuer=seat.participant)
    descriptor = os.open(private_spool, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as storage:
        storage.write(canonical(asdict(PendingOpening(sealed, opening, workflow_evidence))))
        storage.flush()
        os.fsync(storage.fileno())
    directory = os.open(private_spool.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return sealed


def reveal_build(trust: PinnedRoundTrust, intent: Envelope, private_spool: Path, *, now: int) -> tuple[Envelope, Envelope]:
    core = trust.intent(intent).core
    require(core.commit_close <= now < core.reveal_close, "REVEAL_NOT_OPEN")
    pending = decode_record(PendingOpening, private_spool.read_bytes())
    opening = trust.verify(pending.opening, WitnessReveal)
    seat = trust.roster.seat(opening.seat_id)
    require(opening.intent_id == intent.id and pending.opening.issuer == seat.participant
            and opening.evidence_id == pending.workflow_evidence.id, "WRONG_SPOOLED_OPENING")
    return pending.opening, pending.workflow_evidence
