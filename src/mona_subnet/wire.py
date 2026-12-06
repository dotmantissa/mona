from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, fields, is_dataclass
from functools import cache
import hashlib
import json
import re
from typing import ClassVar, get_args, get_origin, get_type_hints

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class ProtocolError(ValueError):
    pass


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ProtocolError(reason)


def identifier(value: str) -> None:
    require(type(value) is str and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}", value) is not None,
            "BAD_IDENTIFIER")


def hex_bytes(value: str, length: int) -> None:
    require(type(value) is str and len(value) == length * 2
            and re.fullmatch(r"[0-9a-f]+", value) is not None, "BAD_HEX")


def digest(value: str) -> None:
    hex_bytes(value, 32)


def timestamp(value: int) -> None:
    require(type(value) is int and 0 <= value <= 2**53 - 1, "BAD_TIMESTAMP")


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def framed_hash(domain: str, value: object) -> str:
    return hashlib.sha256(canonical({"type": f"mona/{domain}", "version": 1, "body": value})).hexdigest()


def _object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_FIELD")
        result[key] = value
    return result


def _parse(raw: bytes) -> object:
    try:
        value = json.loads(raw, object_pairs_hook=_object)
        require(raw == canonical(value), "NONCANONICAL_JSON")
    except ProtocolError:
        raise
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ProtocolError("INVALID_JSON") from error
    return value


@cache
def _schema(record: type) -> dict:
    hints = get_type_hints(record)
    return {field.name: hints[field.name] for field in fields(record)}


def _decode[Record](schema: type[Record], value: object) -> Record:
    if get_origin(schema) is tuple:
        require(type(value) is list, "BAD_FIELD_TYPE")
        item_type, _ = get_args(schema)
        return tuple(_decode(item_type, item) for item in value)
    if is_dataclass(schema):
        expected = _schema(schema)
        require(type(value) is dict and value.keys() == expected.keys(), "BAD_FIELDS")
        return schema(**{key: _decode(field_type, value[key]) for key, field_type in expected.items()})
    require(type(value) is schema, "BAD_FIELD_TYPE")
    return value


def decode_record[Record](schema: type[Record], raw: bytes) -> Record:
    return _decode(schema, _parse(raw))


class Message:
    __slots__ = ()
    wire_type: ClassVar[str]


def _signature_input(payload: bytes) -> bytes:
    payload_type = b"application/vnd.mona.message.v1+json"
    return b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type, len(payload), payload)


@dataclass(frozen=True, slots=True)
class Envelope:
    issuer: str
    payload: str
    signature: str

    def __post_init__(self) -> None:
        identifier(self.issuer)
        hex_bytes(self.signature, 64)
        require(type(self.payload) is str and self.payload.isascii() and 0 < len(self.payload) <= 65_536,
                "BAD_PAYLOAD")

    @property
    def id(self) -> str:
        return hashlib.sha256(self.to_bytes()).hexdigest()

    @property
    def kind(self) -> str:
        wrapper = _parse(self.payload.encode("ascii"))
        require(type(wrapper) is dict and type(wrapper.get("type")) is str, "BAD_PAYLOAD")
        return wrapper["type"]

    def to_bytes(self) -> bytes:
        return canonical(asdict(self))

    @classmethod
    def from_bytes(cls, raw: bytes) -> Envelope:
        return _decode(cls, _parse(raw))


def sign(message: Message, issuer: str, signer: Callable[[bytes], bytes]) -> Envelope:
    payload = canonical({"type": message.wire_type, "version": 1, "issuer": issuer, "body": asdict(message)})
    return Envelope(issuer, payload.decode("ascii"), signer(_signature_input(payload)).hex())


def verify[Record: Message](envelope: Envelope, schema: type[Record], key: Ed25519PublicKey) -> Record:
    payload = envelope.payload.encode("ascii")
    try:
        key.verify(bytes.fromhex(envelope.signature), _signature_input(payload))
    except InvalidSignature as error:
        raise ProtocolError("BAD_SIGNATURE") from error
    value = _parse(payload)
    require(type(value) is dict and value.keys() == {"type", "version", "issuer", "body"}, "BAD_FIELDS")
    require(value["type"] == schema.wire_type and type(value["version"]) is int and value["version"] == 1,
            "WRONG_MESSAGE_TYPE_OR_VERSION")
    require(value["issuer"] == envelope.issuer, "WRONG_ISSUER")
    return _decode(schema, value["body"])
