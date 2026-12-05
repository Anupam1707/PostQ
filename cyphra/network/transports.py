"""SDK transport abstractions and relay adapters.

These classes move opaque ``RelayPacket`` values.  They do not encrypt or
decrypt application data and do not own identities, local storage, or UI
state.  An application can implement ``RelayTransport`` for its own relay,
message queue, or in-process test harness.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import ssl
import urllib.error
import urllib.request
import uuid
from typing import Protocol, runtime_checkable
from urllib.parse import urlencode, urlparse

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


@runtime_checkable
class RelayTransport(Protocol):
    """Transport contract exposed by the SDK."""

    async def register(self, identity_id: str, bundle: bytes) -> None: ...

    async def submit(self, packet: RelayPacket) -> None: ...

    async def receive(self) -> RelayPacket: ...

    async def lookup_bundle(self, identity_id: str) -> bytes: ...

    async def list_peers(self) -> tuple[str, ...]: ...

    async def close(self) -> None: ...


class HttpRelayTransport:
    """HTTPS polling adapter for an opaque HTTP relay."""

    def __init__(self, base_url: str, *, request_timeout_seconds: float = 15.0) -> None:
        parsed = urlparse(base_url.rstrip("/"))
        if parsed.scheme != "https" or not parsed.netloc:
            raise ConfigurationError("relay URL must use https://")
        if request_timeout_seconds <= 0:
            raise ValueError("request timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self._timeout = request_timeout_seconds
        self._identity_id: str | None = None
        self._ssl_context = self._create_ssl_context()

    @staticmethod
    def _create_ssl_context() -> ssl.SSLContext:
        try:
            import certifi

            return ssl.create_default_context(cafile=certifi.where())
        except Exception:
            return ssl.create_default_context()

    async def register(self, identity_id: str, bundle: bytes) -> None:
        validated_identity_id = validate_identity_id(identity_id)
        if not bundle:
            raise ValueError("public bundle must not be empty")
        response = await self._request(
            "/api/register",
            {"identity_id": validated_identity_id, "bundle": b64encode(bundle)},
        )
        if response.get("type") != "registered":
            raise BrokerError("relay rejected registration")
        self._identity_id = validated_identity_id

    async def submit(self, packet: RelayPacket) -> None:
        response = await self._request(
            "/api/relay", {**packet.to_dict(), "request_id": uuid.uuid4().hex}
        )
        if response.get("status") not in {"queued", "delivered"}:
            raise RecipientUnavailableError("relay did not accept the opaque payload")

    async def receive(self) -> RelayPacket:
        if self._identity_id is None:
            raise BrokerError("relay transport is not registered")
        while True:
            response = await self._request(
                "/api/poll", {"identity_id": self._identity_id}, method="GET"
            )
            if response.get("status") == "empty":
                await asyncio.sleep(0.5)
                continue
            try:
                return RelayPacket.from_mapping(response)
            except ValueError as exc:
                raise BrokerError("relay returned a malformed packet") from exc

    async def lookup_bundle(self, identity_id: str) -> bytes:
        validate_identity_id(identity_id)
        response = await self._request(
            "/api/directory", {"identity_id": identity_id}, method="GET"
        )
        if response.get("status") != "ok" or not isinstance(response.get("bundle"), str):
            raise BrokerError("identity is not in the relay directory")
        try:
            return b64decode(response["bundle"])
        except ValueError as exc:
            raise BrokerError("relay returned an invalid public bundle") from exc

    async def list_peers(self) -> tuple[str, ...]:
        if self._identity_id is None:
            raise BrokerError("relay transport is not registered")
        response = await self._request(
            "/api/peers", {"identity_id": self._identity_id}, method="GET"
        )
        peer_ids = response.get("peer_ids")
        if response.get("status") != "ok" or not isinstance(peer_ids, list):
            raise BrokerError("relay returned an invalid peer list")
        try:
            return tuple(validate_identity_id(peer_id) for peer_id in peer_ids)
        except (TypeError, ValueError) as exc:
            raise BrokerError("relay returned an invalid peer list") from exc

    async def _request(
        self,
        path: str,
        value: dict[str, object],
        *,
        method: str = "POST",
    ) -> dict[str, object]:
        if method == "GET":
            request = urllib.request.Request(
                f"{self.base_url}{path}?{urlencode(value)}", method="GET"
            )
        else:
            request = urllib.request.Request(
                f"{self.base_url}{path}",
                data=json.dumps(value, separators=(",", ":")).encode(),
                headers={"Content-Type": "application/json"},
                method=method,
            )
        try:
            body = await asyncio.to_thread(self._read_response, request)
            response = json.loads(body)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise BrokerError("relay request failed") from exc
        if not isinstance(response, dict):
            raise BrokerError("relay returned an invalid response")
        if "error" in response:
            raise BrokerError(str(response["error"]))
        return response

    def _read_response(self, request: urllib.request.Request) -> bytes:
        with urllib.request.urlopen(
            request, timeout=self._timeout, context=self._ssl_context
        ) as response:
            return response.read()

    async def close(self) -> None:
        self._identity_id = None


class WebSocketRelayTransport:
    """WebSocket adapter for a local or deployed opaque relay."""

    def __init__(
        self,
        uri: str,
        *,
        allow_insecure: bool = False,
        request_timeout_seconds: float = 15.0,
    ) -> None:
        parsed = urlparse(uri)
        if parsed.scheme not in {"ws", "wss"} or not parsed.netloc:
            raise ConfigurationError("relay URI must be ws:// or wss://")
        if parsed.scheme == "ws" and not allow_insecure:
            raise ConfigurationError(
                "ws:// is disabled; use wss:// or explicitly allow local development"
            )
        if request_timeout_seconds <= 0:
            raise ValueError("request timeout must be positive")
        self.uri = uri
        self._request_timeout = request_timeout_seconds
        self._socket: ClientConnection | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._write_lock = asyncio.Lock()
        self._pending: dict[str, asyncio.Future[dict[str, object]]] = {}
        self._inbox: asyncio.Queue[RelayPacket] = asyncio.Queue()
        self._reader_error: Exception | None = None
        self._closed_event = asyncio.Event()

    async def register(self, identity_id: str, bundle: bytes) -> None:
        identity_id = validate_identity_id(identity_id)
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
            response = json_loads(
                await asyncio.wait_for(self._socket.recv(), self._request_timeout)
            )
        except Exception:
            await self._socket.close()
            self._socket = None
            raise
        if response.get("type") != "registered":
            reason = response.get("code") if response.get("type") == "error" else None
            await self._socket.close()
            self._socket = None
            detail = f": {reason}" if isinstance(reason, str) else ""
            raise BrokerError(f"relay rejected registration{detail}")
        self._reader_error = None
        self._closed_event.clear()
        self._reader_task = asyncio.create_task(self._reader_loop(), name="cyphra-relay-reader")

    async def submit(self, packet: RelayPacket) -> None:
        response = await self._request(
            {**packet.to_dict(), "request_id": uuid.uuid4().hex}
        )
        if response.get("status") != "delivered":
            raise RecipientUnavailableError("relay recipient is unavailable")

    async def receive(self) -> RelayPacket:
        if self._reader_error is not None:
            raise BrokerError("relay connection failed") from self._reader_error
        if self._closed_event.is_set():
            raise BrokerError("relay transport is closed")
        packet_task = asyncio.create_task(self._inbox.get())
        closed_task = asyncio.create_task(self._closed_event.wait())
        done, pending = await asyncio.wait(
            {packet_task, closed_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if packet_task in done:
            return packet_task.result()
        packet_task.cancel()
        await asyncio.gather(packet_task, return_exceptions=True)
        if self._reader_error is not None:
            raise BrokerError("relay connection failed") from self._reader_error
        raise BrokerError("relay transport is closed")

    async def lookup_bundle(self, identity_id: str) -> bytes:
        validate_identity_id(identity_id)
        response = await self._request(
            {
                "type": "directory_get",
                "version": PROTOCOL_VERSION,
                "identity_id": identity_id,
                "request_id": uuid.uuid4().hex,
            }
        )
        if response.get("status") != "ok":
            raise BrokerError("identity is not in the relay directory")
        bundle = response.get("bundle")
        if not isinstance(bundle, str):
            raise BrokerError("relay returned an invalid public bundle")
        try:
            return b64decode(bundle)
        except ValueError as exc:
            raise BrokerError("relay returned an invalid public bundle") from exc

    async def list_peers(self) -> tuple[str, ...]:
        response = await self._request(
            {
                "type": "directory_list",
                "version": PROTOCOL_VERSION,
                "request_id": uuid.uuid4().hex,
            }
        )
        peer_ids = response.get("peer_ids")
        if response.get("status") != "ok" or not isinstance(peer_ids, list):
            raise BrokerError("relay returned an invalid peer list")
        try:
            return tuple(validate_identity_id(peer_id) for peer_id in peer_ids)
        except (TypeError, ValueError) as exc:
            raise BrokerError("relay returned an invalid peer list") from exc

    async def _request(self, value: dict[str, object]) -> dict[str, object]:
        if self._socket is None or self._reader_task is None:
            raise BrokerError("relay transport is not registered")
        request_id = value.get("request_id")
        if not isinstance(request_id, str):
            raise ValueError("relay request requires a request_id")
        loop = asyncio.get_running_loop()
        future: asyncio.Future[dict[str, object]] = loop.create_future()
        self._pending[request_id] = future
        try:
            async with self._write_lock:
                await self._socket.send(frame(value))
            return await asyncio.wait_for(future, self._request_timeout)
        except asyncio.TimeoutError as exc:
            raise BrokerError("relay request timed out") from exc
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
                        self._reader_error = BrokerError("relay sent a malformed packet")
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
                                pending.set_exception(
                                    BrokerError(str(value.get("code", "relay error")))
                                )
                            else:
                                pending.set_result(value)
        except ConnectionClosed as exc:
            self._reader_error = exc
            self._fail_pending(BrokerError("relay connection closed"))
        except Exception as exc:
            self._reader_error = exc
            self._fail_pending(BrokerError("relay reader failed"))
        finally:
            self._closed_event.set()

    def _fail_pending(self, error: BrokerError) -> None:
        for future in tuple(self._pending.values()):
            if not future.done():
                future.set_exception(error)

    async def close(self) -> None:
        self._closed_event.set()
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

    async def __aenter__(self) -> "WebSocketRelayTransport":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
