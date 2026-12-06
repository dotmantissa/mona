from __future__ import annotations

from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .journal import Channel
from .round_runtime import RoundVerifier
from .wire import Envelope, ProtocolError, canonical, require


MAX_BODY = 512 * 1024
WITNESS_ROUTES = {"/commit": Channel.COMMIT, "/reveal": Channel.REVEAL, "/challenge": Channel.CHALLENGE}


class TransportUnavailable(ProtocolError):
    pass


class _RoundHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def log_message(self, format, *args):
        return

    def _respond(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/intent":
            self._respond(200, self.server.verifier.intent.to_bytes())
        elif self.path == "/reference" and (reference := self.server.verifier.reference()) is not None:
            self._respond(200, reference.to_bytes())
        else:
            self._respond(404, canonical({"error": "UNKNOWN_ROUTE"}))

    def do_POST(self):
        channel = WITNESS_ROUTES.get(self.path)
        if channel is None:
            self._respond(404, canonical({"error": "UNKNOWN_ROUTE"}))
            return
        try:
            lengths = self.headers.get_all("Content-Length", [])
            require(len(lengths) == 1 and self.headers.get("Transfer-Encoding") is None,
                    "CONTENT_LENGTH_REQUIRED")
            length = int(lengths[0])
            require(0 < length <= MAX_BODY, "REQUEST_TOO_LARGE")
            raw = self.rfile.read(length)
            require(len(raw) == length, "TRUNCATED_REQUEST")
            data = json.loads(raw)
            require(type(data) is dict and set(data) == {"message", "evidence"} and canonical(data) == raw,
                    "INVALID_REQUEST")
            message = Envelope.from_bytes(canonical(data["message"]))
            evidence = None if data["evidence"] is None else Envelope.from_bytes(canonical(data["evidence"]))
            receipt = self.server.verifier.receive(channel, message, evidence)
        except (ProtocolError, ValueError, TypeError, RecursionError, socket.timeout) as error:
            reason = str(error) if isinstance(error, ProtocolError) else "INVALID_REQUEST"
            self._respond(400, canonical({"error": reason}))
        else:
            self._respond(200, canonical({"message_id": message.id, "evidence_id": evidence.id if evidence else None,
                                          "received_at": receipt.received_at}))


class RoundServer(HTTPServer):
    timeout = 0.25

    def __init__(self, verifier: RoundVerifier, port: int) -> None:
        self.verifier = verifier
        super().__init__(("127.0.0.1", port), _RoundHandler)

    def handle_error(self, request, client_address):
        return


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class RoundClient:
    def __init__(self, endpoint: str) -> None:
        address = urlsplit(endpoint)
        require((address.scheme == "https" or (address.scheme == "http" and address.hostname == "127.0.0.1"))
                and address.hostname is not None and address.username is None and address.password is None
                and address.path in ("", "/") and not address.query and not address.fragment, "INVALID_ROUND_ENDPOINT")
        self.endpoint = endpoint.rstrip("/")
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def _request(self, route: str, body: bytes | None = None, *, missing_ok: bool = False) -> bytes:
        request = Request(f"{self.endpoint}{route}", data=body, headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=3) as response:
                raw = response.read(MAX_BODY + 1)
        except HTTPError as error:
            if missing_ok and error.code == 404:
                return b""
            if error.code in (408, 429, 502, 503, 504):
                raise TransportUnavailable("ROUND_ENDPOINT_UNAVAILABLE") from error
            raise ProtocolError("ROUND_ENDPOINT_REJECTED") from error
        except (OSError, URLError) as error:
            raise TransportUnavailable("ROUND_ENDPOINT_UNAVAILABLE") from error
        require(len(raw) <= MAX_BODY, "ROUND_RESPONSE_TOO_LARGE")
        return raw

    def intent(self) -> Envelope:
        return Envelope.from_bytes(self._request("/intent"))

    def reference(self) -> Envelope | None:
        raw = self._request("/reference", missing_ok=True)
        return Envelope.from_bytes(raw) if raw else None

    def send(self, channel: Channel, message: Envelope, evidence: Envelope | None = None) -> None:
        route = f"/{channel.value}"
        require(route in WITNESS_ROUTES, "UNKNOWN_ROUTE")
        raw = self._request(route, canonical({"message": asdict(message), "evidence": asdict(evidence) if evidence else None}))
        try:
            receipt = json.loads(raw)
        except (ValueError, UnicodeError) as error:
            raise ProtocolError("INVALID_ROUND_RECEIPT") from error
        require(type(receipt) is dict and receipt.get("message_id") == message.id
                and receipt.get("evidence_id") == (evidence.id if evidence else None)
                and type(receipt.get("received_at")) is int, "INVALID_ROUND_RECEIPT")
