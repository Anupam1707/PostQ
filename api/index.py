"""Vercel HTTP relay for opaque PostQ packets.

The relay stores public bundles and encrypted packets in Upstash Redis. It
never parses or decrypts the packet payload.
"""

from __future__ import annotations

import json
import os
import time
from http.server import BaseHTTPRequestHandler
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

from postq.constants import MAX_RELAY_FRAME_BYTES, PROTOCOL_VERSION
from postq.models import b64decode, b64encode, validate_identity_id
from postq.network.protocol import RelayPacket


class RelayConfigurationError(RuntimeError):
    pass


def _redis(command: list[str]) -> object:
    url = os.environ.get("UPSTASH_REDIS_REST_URL")
    token = os.environ.get("UPSTASH_REDIS_REST_TOKEN")
    if not url or not token:
        raise RelayConfigurationError("Upstash Redis is not configured")
    request = Request(
        url.rstrip("/") + "/pipeline",
        data=json.dumps([command]).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            result = json.loads(response.read())
    except (HTTPError, URLError, TimeoutError) as exc:
        raise RelayConfigurationError("Redis request failed") from exc
    return result[0]["result"]


def _json_response(handler: BaseHTTPRequestHandler, status: int, value: object) -> None:
    body = json.dumps(value, separators=(",", ":")).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _request_body(handler: BaseHTTPRequestHandler) -> dict[str, object]:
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
    _redis(["SET", f"postq:bundle:{identity_id}", b64encode(bundle)])
    _redis(["SADD", "postq:identities", identity_id])
    _redis(["ZADD", "postq:presence", str(int(time.time())), identity_id])
    return {"type": "registered", "version": PROTOCOL_VERSION, "identity_id": identity_id}


def _relay(value: dict[str, object]) -> dict[str, object]:
    packet = RelayPacket.from_mapping(value)
    _redis(["RPUSH", f"postq:inbox:{packet.recipient_id}", packet.to_json()])
    return {
        "type": "relay_ack",
        "version": PROTOCOL_VERSION,
        "request_id": value.get("request_id"),
        "message_id": packet.message_id,
        "status": "queued",
        "device_count": 1,
    }


def _poll(identity_id: str) -> dict[str, object]:
    _redis(["ZADD", "postq:presence", str(int(time.time())), identity_id])
    raw = _redis(["LPOP", f"postq:inbox:{identity_id}"])
    if not raw:
        return {"type": "poll", "version": PROTOCOL_VERSION, "status": "empty"}
    return {"type": "relay", **json.loads(raw)}


class handler(BaseHTTPRequestHandler):
    """Vercel's Python serverless function entry point."""

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        try:
            if parsed.path == "/":
                _json_response(
                    self,
                    200,
                    {"service": "postq-relay", "status": "ok", "version": PROTOCOL_VERSION},
                )
                return
            if parsed.path == "/api/poll":
                values = parse_qs(parsed.query)
                response = _poll(_identity(values.get("identity_id", [None])[0]))
            elif parsed.path == "/api/directory":
                values = parse_qs(parsed.query)
                identity_id = _identity(values.get("identity_id", [None])[0])
                bundle = _redis(["GET", f"postq:bundle:{identity_id}"])
                response = {"status": "ok", "identity_id": identity_id, "bundle": bundle} if bundle else {"status": "not_found", "identity_id": identity_id}
            elif parsed.path == "/api/peers":
                values = parse_qs(parsed.query)
                identity_id = _identity(values.get("identity_id", [None])[0])
                now = int(time.time())
                _redis(["ZADD", "postq:presence", str(now), identity_id])
                _redis(["ZREMRANGEBYSCORE", "postq:presence", "-inf", str(now - 30)])
                peer_ids = _redis(["ZRANGEBYSCORE", "postq:presence", str(now - 30), "+inf"])
                if not isinstance(peer_ids, list):
                    raise RelayConfigurationError("invalid peer directory response")
                response = {
                    "status": "ok",
                    "peer_ids": sorted(peer_id for peer_id in peer_ids if peer_id != identity_id),
                }
            else:
                _json_response(self, 404, {"error": "not_found"})
                return
            _json_response(self, 200, response)
        except (KeyError, TypeError, ValueError):
            _json_response(self, 400, {"error": "invalid_request"})
        except RelayConfigurationError:
            _json_response(self, 503, {"error": "relay_unavailable"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            value = _request_body(self)
            if self.path == "/api/register":
                response = _register(value)
            elif self.path == "/api/relay":
                response = _relay(value)
            else:
                _json_response(self, 404, {"error": "not_found"})
                return
            _json_response(self, 200, response)
        except (KeyError, TypeError, ValueError):
            _json_response(self, 400, {"error": "invalid_request"})
        except RelayConfigurationError:
            _json_response(self, 503, {"error": "relay_unavailable"})

    def log_message(self, *_args: object) -> None:
        return