from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path
import time
import tomllib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mona_subnet.protocol import ReleaseCore
from mona_subnet.chain import ChainUnavailable, SignedOwnerPolicy, SubstrateReader, verify_binding
from mona_subnet.trust import PinnedRoundTrust, Roster
from mona_subnet.wire import Envelope, ProtocolError, decode_record, hex_bytes, identifier, require

from .deployment import Deployment, PM2Adapter
from .gate import Authority, Evidence, Gate
from .operator import Operator
from .registry import AttestationUnavailable, verify_pypi
from .state import State


def bounded_read(path: Path) -> bytes:
    with path.open("rb") as document:
        payload = document.read(4 * 1024 * 1024 + 1)
    require(len(payload) <= 4 * 1024 * 1024, "DOCUMENT_TOO_LARGE")
    return payload


def public_key(value: str) -> Ed25519PublicKey:
    hex_bytes(value, 32)
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(value))


def _authority(data: dict) -> Authority:
    require(set(data) == {"issuer", "key"}, "INVALID_AUTHORITY")
    identifier(data["issuer"])
    return Authority(data["issuer"], public_key(data["key"]))


@dataclass(frozen=True, slots=True)
class Profile:
    file: Path
    data: dict

    @classmethod
    def read(cls, path: Path) -> Profile:
        data = tomllib.loads(bounded_read(path).decode("utf-8"))
        expected = {"id", "state", "wheelhouse", "deployment", "authority", "round", "keys", "documents"}
        require(expected <= set(data) <= expected | {"fleet", "sdk_major", "inventory_max_age", "chain", "weights", "attestations"},
                "INVALID_PROFILE_FIELDS")
        identifier(data["id"])
        return cls(path.resolve(), data)

    def path(self, value: str) -> Path:
        return (self.file.parent / value).absolute()

    @property
    def state(self) -> State:
        return State(self.path(self.data["state"]))

    @property
    def authority(self) -> Authority:
        return _authority(self.data["authority"])

    @property
    def deployment(self) -> Deployment:
        data = self.data["deployment"].copy()
        for field in ("root", "pm2"):
            data[field] = str(self.path(data[field]))
        return Deployment(**data)

    @property
    def fleet(self) -> dict[str, Authority]:
        authorities = {alias: _authority(item) for alias, item in self.data.get("fleet", {}).items()}
        for alias in authorities:
            identifier(alias)
        require(len({authority.key.public_bytes_raw() for authority in authorities.values()}) == len(authorities),
                "SHARED_RECEIPT_SIGNER")
        return authorities

    def document(self, name: str, *, optional: bool = False) -> Envelope | None:
        try:
            return Envelope.from_bytes(bounded_read(self.path(self.data["documents"][name])))
        except (FileNotFoundError, KeyError):
            if optional:
                return None
            raise ProtocolError(f"{name.upper()}_MISSING") from None

    def evidence(self) -> Evidence:
        return Evidence(self.document("intent"), self.document("policy"), self.document("passport", optional=True),
                        self.document("report", optional=True))

    @contextmanager
    def chain(self):
        config = self.data.get("chain")
        require(config is not None and set(config) == {"url", "owner", "statement", "max_age"}, "CHAIN_PROFILE_MISSING")
        try:
            reader = SubstrateReader(config["url"])
        except ProtocolError:
            raise
        except (ImportError, OSError, TimeoutError) as error:
            raise ChainUnavailable("CHAIN_CLIENT_UNAVAILABLE") from error
        try:
            yield reader, config
        finally:
            reader.close()

    def round_trust(self) -> PinnedRoundTrust:
        config = self.data["round"]
        require(set(config) == {"core", "roster", "candidate_embargoed"}, "INVALID_ROUND_PROFILE")
        core = decode_record(ReleaseCore, bounded_read(self.path(config["core"])))
        roster = decode_record(Roster, bounded_read(self.path(config["roster"])))
        keys = {issuer: public_key(raw) for issuer, raw in self.data["keys"].items()}
        return PinnedRoundTrust(core, roster, keys, config["candidate_embargoed"])

    def operator(self) -> Operator:
        trust = self.round_trust()
        authority = self.authority
        require(authority.issuer not in trust.keys and authority.key.public_bytes_raw() not in
                {key.public_bytes_raw() for key in trust.keys.values()}, "SHARED_OPERATOR_SIGNER")
        deployment = self.deployment

        def chain_binding(policy_id, now):
            with self.chain() as (reader, chain):
                try:
                    proof = decode_record(SignedOwnerPolicy, bounded_read(self.path(chain["statement"])))
                except OSError as error:
                    raise ChainUnavailable("OWNER_POLICY_UNAVAILABLE") from error
                return verify_binding(reader, proof, trust.core.subnet, chain["owner"], policy_id, now, chain["max_age"])

        def verify_registry(pin):
            try:
                data = bounded_read(self.path(self.data["attestations"][pin.artifact.target.package]))
            except (OSError, KeyError) as error:
                raise AttestationUnavailable("REGISTRY_PROVENANCE_MISSING") from error
            verify_pypi(pin, data)

        gate = Gate(self.data["id"], authority, trust, chain_binding if "chain" in self.data else None, verify_registry)
        return Operator(gate, self.state, deployment, PM2Adapter(deployment),
                        self.evidence, lambda: self.document("revocations", optional=True), lambda: int(time.time()))
