"""Stateless opaque-payload WebSocket relay.

The process keeps only live socket references and an in-memory public-key
directory.  It never queues, persists, decrypts, or logs message payloads.
Offline recipients receive an explicit failure so an operator cannot
accidentally turn the broker into a plaintext-aware message database.
"""

from __future__ import annotations

import asyncio
import json
import logging
import ssl
import uuid
from collections import defaultdict
from typing import Any

from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from cyphra.constants import MAX_RELAY_FRAME_BYTES, PROTOCOL_VERSION
from cyphra.exceptions import ConfigurationError
from cyphra.models import b64decode, b64encode, json_loads, validate_identity_id
from cyphra.network.protocol import RelayPacket, frame

LOGGER = logging.getLogger(__name__)


class WebSocketBroker:
    """Route opaque relay packets between currently connected identities."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        *,
        ssl_context: ssl.SSLContext | None = None,
        allow_insecure_dev: bool = False,
        max_frame_bytes: int = MAX_RELAY_FRAME_BYTES,
        max_identities: int | None = None,
    ) -> None:
        if not ssl_context and not allow_insecure_dev:
            raise ConfigurationError(
                "TLS is required for the broker; pass allow_insecure_dev=True only for local development"
            )
        if max_identities is not None and max_identities < 1:
            raise ValueError("max_identities must be positive or None")
        self.host = host
        self.port = port
        self._ssl_context = ssl_context
        self._max_frame_bytes = max_frame_bytes
        self._max_identities = max_identities
        self._server: Server | None = None
        self._lock = asyncio.Lock()
        self._connections: dict[str, set[ServerConnection]] = defaultdict(set)
        # Public pre-key bundles are directory data, not message payloads.  It
        # is deliberately process-local and never written to disk.
        self._public_bundles: dict[str, bytes] = {}

    @property
    def bound_port(self) -> int:
        if self._server is None or not self._server.sockets:
            return self.port
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await serve(
            self._handle_connection,
            self.host,
            self.port,
            ssl=self._ssl_context,
            max_size=self._max_frame_bytes,
            compression=None,
        )

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server is not None
        await self._server.wait_closed()

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        async with self._lock:
            self._connections.clear()
            self._public_bundles.clear()

    async def _handle_connection(self, websocket: ServerConnection) -> None:
        identity_id: str | None = None
        try:
            raw_register = await asyncio.wait_for(websocket.recv(), timeout=15)
            registration = json_loads(raw_register)
            if (
                registration.get("type") != "register"
                or registration.get("version") != PROTOCOL_VERSION
            ):
                await self._send_error(websocket, None, "registration_required")
                await websocket.close(code=1008, reason="registration required")
                return
            identity_id = validate_identity_id(registration["identity_id"])
            bundle = b64decode(registration["bundle"])
            if not bundle or len(bundle) > 16_384:
                raise ValueError("invalid public bundle size")
            async with self._lock:
                identity_limit_reached = (
                    identity_id not in self._public_bundles
                    and self._max_identities is not None
                    and len(self._public_bundles) >= self._max_identities
                )
                if not identity_limit_reached:
                    self._connections[identity_id].add(websocket)
                    self._public_bundles[identity_id] = bundle
            if identity_limit_reached:
                await self._send_error(websocket, None, "identity_limit_reached")
                await websocket.close(code=1008, reason="relay identity limit reached")
                return
            await websocket.send(
                frame(
                    {
                        "type": "registered",
                        "version": PROTOCOL_VERSION,
                        "identity_id": identity_id,
                    }
                )
            )
            async for raw in websocket:
                if not isinstance(raw, str) or len(raw.encode("utf-8")) > self._max_frame_bytes:
                    await self._send_error(websocket, None, "frame_too_large")
                    continue
                await self._dispatch(websocket, identity_id, json_loads(raw))
        except (ConnectionClosed, asyncio.TimeoutError):
            return
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            try:
                await self._send_error(websocket, None, "invalid_frame")
                await websocket.close(code=1008, reason="invalid frame")
            except Exception:
                pass
        except Exception:
            LOGGER.exception("broker connection handler failed")
            try:
                await websocket.close(code=1011, reason="internal relay error")
            except Exception:
                pass
        finally:
            if identity_id is not None:
                async with self._lock:
                    self._connections[identity_id].discard(websocket)
                    if not self._connections[identity_id]:
                        del self._connections[identity_id]

    async def _dispatch(
        self,
        websocket: ServerConnection,
        identity_id: str,
        value: dict[str, Any],
    ) -> None:
        message_type = value.get("type")
        if message_type == "relay":
            await self._relay(websocket, identity_id, value)
        elif message_type == "directory_get":
            await self._directory_get(websocket, value)
        elif message_type == "directory_list":
            await self._directory_list(websocket, identity_id, value)
        else:
            await self._send_error(websocket, value.get("request_id"), "unsupported_frame")

    async def _relay(
        self,
        websocket: ServerConnection,
        identity_id: str,
        value: dict[str, Any],
    ) -> None:
        packet = RelayPacket.from_mapping(value)
        if packet.sender_id != identity_id:
            await self._send_error(websocket, value.get("request_id"), "sender_mismatch")
            return
        request_id = self._request_id(value.get("request_id"))
        async with self._lock:
            recipients = tuple(self._connections.get(packet.recipient_id, ()))
        delivered = 0
        outbound = packet.to_json()
        for recipient in recipients:
            try:
                await recipient.send(outbound)
                delivered += 1
            except ConnectionClosed:
                continue
        await websocket.send(
            frame(
                {
                    "type": "relay_ack",
                    "version": PROTOCOL_VERSION,
                    "request_id": request_id,
                    "message_id": packet.message_id,
                    "status": "delivered" if delivered else "recipient_offline",
                    "device_count": delivered,
                }
            )
        )

    async def _directory_get(self, websocket: ServerConnection, value: dict[str, Any]) -> None:
        request_id = self._request_id(value.get("request_id"))
        identity_id = validate_identity_id(value["identity_id"])
        async with self._lock:
            bundle = self._public_bundles.get(identity_id)
        response: dict[str, Any] = {
            "type": "directory_response",
            "version": PROTOCOL_VERSION,
            "request_id": request_id,
            "identity_id": identity_id,
        }
        if bundle is None:
            response["status"] = "not_found"
        else:
            response["status"] = "ok"
            response["bundle"] = b64encode(bundle)
        await websocket.send(frame(response))

    async def _directory_list(
        self,
        websocket: ServerConnection,
        identity_id: str,
        value: dict[str, Any],
    ) -> None:
        request_id = self._request_id(value.get("request_id"))
        async with self._lock:
            peer_ids = sorted(
                candidate_id
                for candidate_id, connections in self._connections.items()
                if candidate_id != identity_id and connections
            )
        await websocket.send(
            frame(
                {
                    "type": "directory_list_response",
                    "version": PROTOCOL_VERSION,
                    "request_id": request_id,
                    "status": "ok",
                    "peer_ids": peer_ids,
                }
            )
        )

    @staticmethod
    def _request_id(value: object) -> str:
        if isinstance(value, str) and 0 < len(value) <= 128:
            return value
        return uuid.uuid4().hex

    @staticmethod
    async def _send_error(websocket: ServerConnection, request_id: object, code: str) -> None:
        await websocket.send(
            frame(
                {
                    "type": "error",
                    "version": PROTOCOL_VERSION,
                    "request_id": request_id if isinstance(request_id, str) else None,
                    "code": code,
                }
            )
        )
