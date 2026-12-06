from __future__ import annotations

from mona_subnet.wire import ProtocolError

from .models import DependencyPolicy


class AttestationUnavailable(ProtocolError):
    pass


def verify_pypi(pin: DependencyPolicy, document: bytes) -> None:
    try:
        from pypi_attestations import Distribution, GitHubPublisher, Provenance, VerificationError
    except ImportError as error:
        raise AttestationUnavailable("REGISTRY_VERIFIER_UNAVAILABLE") from error

    artifact = pin.artifact
    identity = GitHubPublisher(kind="GitHub", repository=pin.repository, workflow=pin.workflow,
                               environment=pin.environment or None)
    try:
        provenance = Provenance.model_validate_json(document)
    except ValueError as error:
        raise ProtocolError("INVALID_REGISTRY_PROVENANCE") from error
    distribution = Distribution(name=artifact.target.filename, digest=artifact.sha256)
    for bundle in provenance.attestation_bundles:
        if bundle.publisher != identity:
            continue
        for attestation in bundle.attestations:
            try:
                predicate, _ = attestation.verify(identity, distribution, offline=True)
            except VerificationError:
                continue
            if predicate == "https://docs.pypi.org/attestations/publish/v1":
                return
    raise ProtocolError("REGISTRY_PUBLISHER_OR_ARTIFACT_UNVERIFIED")
