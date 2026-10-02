"""Client-side WebSocket transport for the untrusted relay."""

from __future__ import annotations

import asyncio
import contextlib
import json
import uuid
from typing import Protocol
from urllib.parse import urlparse

from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed

from cyphra.constants import PROTOCOL_VERSION
from cyphra.exceptions import (
    BrokerError,
    ConfigurationError,
    RecipientUnavailableError,
)
from cyphra.models import b64decode, b64encode, json_loads, validate_identity_id
from cyphra.network.protocol import RelayPacket, frame


class BrokerTransport(Protocol):
    """Transport contract used by ``CyphraClient`` and test doubles."""

    async def connect(self, identity_id: str, bundle: bytes) -> None: ...

    async def send(self, packet: RelayPacket) -> None: ...

    async def receive(self) -> RelayPacket: ...

    async def get_bundle(self, identity_id: str) -> bytes: ...

    async def list_peers(self) -> tuple[str, ...]: ...

    async def close(self) -> None: ...


class WebSocketBrokerClient:
    """Multiplex relay packets and directory requests over one WebSocket."""

    def __init__(
        self,
        uri: str,
        *,
        allow_insecure: bool = False,
        request_timeout_seconds: float = 15.0,
    ) -> None:
        parsed = urlparse(uri)
        if parsed.scheme not in {"ws", "wss"} or not parsed.netloc:
            raise ConfigurationError("broker URI must be ws:// or wss://")
        if parsed.scheme == "ws" and not allow_insecure:
            raise ConfigurationError("ws:// is disabled; use wss:// or explicitly allow local development")
        self.uri = uri
        self._request_timeout = request_timeout_seconds
        self._socket: ClientConnection | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._write_lock = asyncio.Lock()
        self._pending: dict[str, asyncio.Future[dict[str, object]]] = {}
        self._inbox: asyncio.Queue[RelayPacket] = asyncio.Queue()
        self._reader_error: Exception | None = None

    async def connect(self, identity_id: str, bundle: bytes) -> None:
        validate_identity_id(identity_id)
        if not bundle:
            raise ValueError("public bundle must not be empty")
        self._socket = await connect(self.uri, compression=None, max_size=2_000_000)
        await self._socket.send(
            frame(
                {
                    "type": "register",
                    "version": PROTOCOL_VERSION,
                    "identity_id": identity_id,
                    "bundle": b64encode(bundle),
                }
            )
        )
        try:
            response = json_loads(await asyncio.wait_for(self._socket.recv(), self._request_timeout))
        except Exception:
            await self._socket.close()
            self._socket = None
            raise
        if response.get("type") != "registered":
            reason = response.get("code") if response.get("type") == "error" else None
            await self._socket.close()
            self._socket = None
            detail = f": {reason}" if isinstance(reason, str) else ""
            raise BrokerError(f"broker rejected registration{detail}")
        self._reader_error = None
        self._reader_task = asyncio.create_task(self._reader_loop(), name="cyphra-broker-reader")

    async def send(self, packet: RelayPacket) -> None:
        request_id = uuid.uuid4().hex
        response = await self._request(
            {
                **packet.to_dict(),
                "request_id": request_id,
            },
            request_id,
        )
        if response.get("status") != "delivered":
            raise RecipientUnavailableError("recipient is offline; broker did not queue the payload")

    async def receive(self) -> RelayPacket:
        if self._reader_error is not None:
            raise BrokerError("broker connection failed") from self._reader_error
        return await self._inbox.get()

    async def get_bundle(self, identity_id: str) -> bytes:
        validate_identity_id(identity_id)
        request_id = uuid.uuid4().hex
        response = await self._request(
            {
                "type": "directory_get",
                "version": PROTOCOL_VERSION,
                "identity_id": identity_id,
                "request_id": request_id,
            },
            request_id,
        )
        if response.get("status") != "ok":
            raise BrokerError("identity is not in the broker's public directory")
        bundle = response.get("bundle")
        if not isinstance(bundle, str):
            raise BrokerError("broker returned an invalid public bundle")
        try:
            return b64decode(bundle)
        except ValueError as exc:
            raise BrokerError("broker returned an invalid public bundle") from exc

    async def list_peers(self) -> tuple[str, ...]:
        """Return the identities currently online beside this client."""

        request_id = uuid.uuid4().hex
        response = await self._request(
            {
                "type": "directory_list",
                "version": PROTOCOL_VERSION,
                "request_id": request_id,
            },
            request_id,
        )
        peer_ids = response.get("peer_ids")
        if response.get("status") != "ok" or not isinstance(peer_ids, list):
            raise BrokerError("broker returned an invalid peer list")
        try:
            return tuple(validate_identity_id(peer_id) for peer_id in peer_ids)
        except (TypeError, ValueError) as exc:
            raise BrokerError("broker returned an invalid peer list") from exc

    async def _request(self, value: dict[str, object], request_id: str) -> dict[str, object]:
        if self._socket is None or self._reader_task is None:
            raise BrokerError("broker client is not connected")
        loop = asyncio.get_running_loop()
        future: asyncio.Future[dict[str, object]] = loop.create_future()
        self._pending[request_id] = future
        try:
            async with self._write_lock:
                await self._socket.send(frame(value))
            return await asyncio.wait_for(future, self._request_timeout)
        except asyncio.TimeoutError as exc:
            raise BrokerError("broker request timed out") from exc
        finally:
            self._pending.pop(request_id, None)

    async def _reader_loop(self) -> None:
        assert self._socket is not None
        try:
            async for raw in self._socket:
                value = json_loads(raw)
                message_type = value.get("type")
                if message_type == "relay":
                    try:
                        await self._inbox.put(RelayPacket.from_mapping(value))
                    except ValueError as exc:
                        self._reader_error = BrokerError("broker sent a malformed relay packet")
                        self._reader_error.__cause__ = exc
                elif message_type in {
                    "relay_ack",
                    "directory_response",
                    "directory_list_response",
                    "error",
                }:
                    request_id = value.get("request_id")
                    if isinstance(request_id, str):
                        pending = self._pending.get(request_id)
                        if pending is not None and not pending.done():
                            if message_type == "error":
                                pending.set_exception(BrokerError(str(value.get("code", "broker error"))))
                            else:
                                pending.set_result(value)
        except ConnectionClosed as exc:
            self._reader_error = exc
            for future in tuple(self._pending.values()):
                if not future.done():
                    future.set_exception(BrokerError("broker connection closed"))

    async def close(self) -> None:
        if self._reader_task is not None:
            self._reader_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._reader_task
            self._reader_task = None
        if self._socket is not None:
            await self._socket.close()
            self._socket = None
        for future in tuple(self._pending.values()):
            if not future.done():
                future.cancel()
        self._pending.clear()

    async def __aenter__(self) -> "WebSocketBrokerClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
