"""Vercel HTTP relay for opaque Cyphra packets."""

from __future__ import annotations

import json
import threading
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

from cyphra.constants import MAX_RELAY_FRAME_BYTES, PROTOCOL_VERSION
from cyphra.examples.messaging.protocol import RelayPacket
from cyphra.models import b64decode, b64encode, validate_identity_id

_LOCK = threading.Lock()
_BUNDLES: dict[str, str] = {}
_INBOXES: defaultdict[str, list[str]] = defaultdict(list)
_PRESENCE: dict[str, float] = {}
_PRESENCE_TTL = 30


def _response(handler: BaseHTTPRequestHandler, status: int, value: object) -> None:
    body = json.dumps(value, separators=(",", ":")).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _body(handler: BaseHTTPRequestHandler) -> dict[str, object]:
    length = int(handler.headers.get("Content-Length", "0"))
    if length <= 0 or length > MAX_RELAY_FRAME_BYTES:
        raise ValueError("invalid request size")
    value = json.loads(handler.rfile.read(length))
    if not isinstance(value, dict):
        raise ValueError("request must be a JSON object")
    return value


def _identity(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("invalid identity")
    return validate_identity_id(value)


def _register(value: dict[str, object]) -> dict[str, object]:
    identity_id = _identity(value.get("identity_id"))
    bundle_value = value.get("bundle")
    if not isinstance(bundle_value, str):
        raise ValueError("invalid bundle")
    bundle = b64decode(bundle_value)
    if not bundle or len(bundle) > 16_384:
        raise ValueError("invalid bundle")
    with _LOCK:
        _BUNDLES[identity_id] = b64encode(bundle)
        _PRESENCE[identity_id] = time.time()
    return {"type": "registered", "version": PROTOCOL_VERSION, "identity_id": identity_id}


def _relay(value: dict[str, object]) -> dict[str, object]:
    packet = RelayPacket.from_mapping(value)
    with _LOCK:
        _INBOXES[packet.recipient_id].append(packet.to_json())
    return {
        "type": "relay_ack",
        "version": PROTOCOL_VERSION,
        "request_id": value.get("request_id"),
        "message_id": packet.message_id,
        "status": "queued",
        "device_count": 1,
    }


def _poll(identity_id: str) -> dict[str, object]:
    with _LOCK:
        _PRESENCE[identity_id] = time.time()
        inbox = _INBOXES[identity_id]
        raw = inbox.pop(0) if inbox else None
    if raw is None:
        return {"type": "poll", "version": PROTOCOL_VERSION, "status": "empty"}
    return {"type": "relay", **json.loads(raw)}


class handler(BaseHTTPRequestHandler):
    """Vercel's Python serverless function entry point."""

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        try:
            if parsed.path in {"/", "/api/health.py"}:
                _response(
                    self,
                    200,
                    {"service": "cyphra-relay", "status": "ok", "version": PROTOCOL_VERSION},
                )
                return
            values = parse_qs(parsed.query)
            identity_id = _identity(values.get("identity_id", [None])[0])
            if parsed.path in {"/api/poll", "/api/poll.py"}:
                result = _poll(identity_id)
            elif parsed.path in {"/api/directory", "/api/directory.py"}:
                with _LOCK:
                    bundle = _BUNDLES.get(identity_id)
                result = (
                    {"status": "ok", "identity_id": identity_id, "bundle": bundle}
                    if bundle
                    else {"status": "not_found", "identity_id": identity_id}
                )
            elif parsed.path in {"/api/peers", "/api/peers.py"}:
                now = time.time()
                with _LOCK:
                    _PRESENCE[identity_id] = now
                    result = {
                        "status": "ok",
                        "peer_ids": sorted(
                            peer_id
                            for peer_id, seen in _PRESENCE.items()
                            if seen >= now - _PRESENCE_TTL and peer_id != identity_id
                        ),
                    }
            else:
                _response(self, 404, {"error": "not_found"})
                return
            _response(self, 200, result)
        except (KeyError, TypeError, ValueError):
            _response(self, 400, {"error": "invalid_request"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            value = _body(self)
            if self.path in {"/api/register", "/api/register.py"}:
                result = _register(value)
            elif self.path in {"/api/relay", "/api/relay.py"}:
                result = _relay(value)
            else:
                _response(self, 404, {"error": "not_found"})
                return
            _response(self, 200, result)
        except (KeyError, TypeError, ValueError):
            _response(self, 400, {"error": "invalid_request"})

    def log_message(self, *_args: object) -> None:
        return
