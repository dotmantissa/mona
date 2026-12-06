from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path
import time
import tomllib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mona_subnet.authorization import SignedWeightApproval, verify_endorsements, verify_weight_approvals
from mona_subnet.incentives import ArchivedRound
from mona_subnet.protocol import ReleaseCore
from mona_subnet.shared_receipts import SharedPolicy, SharedReceipt
from mona_subnet.shared_status import CertifiedStatus, StatusCheckpoint
from mona_subnet.chain import ChainUnavailable, SignedOwnerPolicy, SubstrateReader, verify_binding
from mona_subnet.trust import PinnedRoundTrust, decode_roster
from mona_subnet.wire import Envelope, ProtocolError, decode_record, digest, hex_bytes, identifier, require

from .deployment import Deployment, PM2Adapter
from .gate import Authority, Evidence, Gate
from .operator import Operator
from .registry import AttestationUnavailable, verify_pypi
from .shared_gate import refresh_status, verify_shared_plan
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
        require(expected <= set(data) <= expected | {"fleet", "sdk_major", "inventory_max_age", "chain", "weights",
                                                     "attestations", "report_authorization", "shared_release"},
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
        roster = decode_roster(bounded_read(self.path(config["roster"])))
        keys = {issuer: public_key(raw) for issuer, raw in self.data["keys"].items()}
        return PinnedRoundTrust(core, roster, keys, config["candidate_embargoed"])

    def authorization(self) -> dict | None:
        config = self.data.get("report_authorization")
        if config is None:
            return None
        require(type(config) is dict, "INVALID_REPORT_AUTHORIZATION")
        common = {"mode", "threshold", "validators", "proofs"}
        require(common <= set(config) and type(config["threshold"]) is int and type(config["proofs"]) is list,
                "INVALID_REPORT_AUTHORIZATION")
        require(len(config["proofs"]) <= 31 and all(type(path) is str for path in config["proofs"]),
                "INVALID_APPROVAL_PATHS")
        if config["mode"] == "endorsements":
            require(set(config) == common and type(config["validators"]) is dict, "INVALID_ENDORSEMENT_PROFILE")
        else:
            require(config["mode"] == "chain-weights" and common | {"seats"} <= set(config)
                    <= common | {"seats", "history"} and "chain" in self.data and type(config["validators"]) is list
                    and type(config["seats"]) is dict and all(type(key) is str for key in config["validators"])
                    and all(type(key) is str for key in config["seats"].values()), "INVALID_WEIGHT_APPROVAL_PROFILE")
        return config

    def endorsement_keys(self, config: dict) -> dict[str, Ed25519PublicKey]:
        keys = {issuer: public_key(encoded) for issuer, encoded in config["validators"].items()}
        require(self.authority.issuer not in keys and self.authority.key.public_bytes_raw() not in
                {key.public_bytes_raw() for key in keys.values()}, "SHARED_OPERATOR_SIGNER")
        return keys

    def weight_history(self, config: dict) -> tuple[ArchivedRound, ...]:
        return (decode_record(tuple[ArchivedRound, ...], bounded_read(self.path(config["history"])))
                if "history" in config else ())

    def approval_documents(self, config: dict):
        for path in config["proofs"]:
            try:
                document = bounded_read(self.path(path))
            except FileNotFoundError:
                continue
            yield document

    def shared_documents(self) -> tuple[SharedPolicy, tuple[CertifiedStatus, ...], dict]:
        config = self.data["shared_release"]
        require(type(config) is dict and set(config) == {"policy", "receipt", "status", "build_key"},
                "INVALID_SHARED_RELEASE_CONFIGURATION")
        require(all(type(value) is str for value in config.values()), "INVALID_SHARED_RELEASE_CONFIGURATION")
        digest(config["build_key"])
        policy = decode_record(SharedPolicy, bounded_read(self.path(config["policy"])))
        require(policy.subnet == self.round_trust().core.subnet, "FOREIGN_SHARED_RELEASE_SUBNET")
        statuses = decode_record(tuple[CertifiedStatus, ...], bounded_read(self.path(config["status"])))
        return policy, statuses, config

    def shared_status(self, now: int, *, persist: bool) -> StatusCheckpoint:
        policy, statuses, _ = self.shared_documents()
        return refresh_status(policy, statuses, self.state, self.data["id"], now=now, persist=persist)

    def operator(self) -> Operator:
        trust = self.round_trust()
        authority = self.authority
        require(authority.issuer not in trust.keys and authority.key.public_bytes_raw() not in
                {key.public_bytes_raw() for key in trust.keys.values()}, "SHARED_OPERATOR_SIGNER")
        deployment = self.deployment
        approvals = self.authorization()
        alternate_keys = self.endorsement_keys(approvals) if approvals and approvals["mode"] == "endorsements" else None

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

        def authorize_report(intent, report, now):
            if alternate_keys is not None:
                proofs = tuple(Envelope.from_bytes(document) for document in self.approval_documents(approvals))
                return verify_endorsements(trust, intent, report, alternate_keys, approvals["threshold"], proofs)
            proofs = tuple(decode_record(SignedWeightApproval, document) for document in self.approval_documents(approvals))
            with self.chain() as (reader, chain):
                return verify_weight_approvals(reader, trust, intent, report, tuple(approvals["validators"]),
                                               approvals["threshold"], approvals["seats"], proofs, now=now,
                                               max_age=chain["max_age"], history=self.weight_history(approvals))

        gate = Gate(self.data["id"], authority, trust, chain_binding if "chain" in self.data else None, verify_registry,
                    authorize_report if approvals is not None else None, alternate_keys)

        def shared_check(plan, decision, now, persist):
            policy, statuses, config = self.shared_documents()
            status = refresh_status(policy, statuses, self.state, self.data["id"], now=now, persist=persist)
            receipt = decode_record(SharedReceipt, bounded_read(self.path(config["receipt"])))
            return verify_shared_plan(plan, decision, policy, receipt, status, config["build_key"], now=now)

        return Operator(gate, self.state, deployment, PM2Adapter(deployment),
                        self.evidence, lambda: self.document("revocations", optional=True), lambda: int(time.time()),
                        shared_check if "shared_release" in self.data else None)
