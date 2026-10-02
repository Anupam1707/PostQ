"""HTTP transport for a deployed Vercel PostQ relay."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlencode, urlparse

from postq.constants import PROTOCOL_VERSION
from postq.exceptions import BrokerError, ConfigurationError, RecipientUnavailableError
from postq.models import b64decode, b64encode, validate_identity_id
from postq.network.protocol import RelayPacket


class HttpBrokerClient:
    """Use the Vercel relay's register, relay, directory, and polling APIs."""

    def __init__(self, base_url: str, *, request_timeout_seconds: float = 15.0) -> None:
        parsed = urlparse(base_url.rstrip("/"))
        if parsed.scheme != "https" or not parsed.netloc:
            raise ConfigurationError("deployed broker URL must use https://")
        self.base_url = base_url.rstrip("/")
        self._timeout = request_timeout_seconds
        self._identity_id: str | None = None

    async def connect(self, identity_id: str, bundle: bytes) -> None:
        self._identity_id = validate_identity_id(identity_id)
        response = await self._request(
            "/api/register",
            {"identity_id": self._identity_id, "bundle": b64encode(bundle)},
        )
        if response.get("type") != "registered":
            raise BrokerError("relay rejected registration")

    async def send(self, packet: RelayPacket) -> None:
        response = await self._request(
            "/api/relay", {**packet.to_dict(), "request_id": uuid.uuid4().hex}
        )
        if response.get("status") != "queued":
            raise RecipientUnavailableError("relay did not queue the payload")

    async def receive(self) -> RelayPacket:
        if self._identity_id is None:
            raise BrokerError("broker client is not connected")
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

    async def get_bundle(self, identity_id: str) -> bytes:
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
            raise BrokerError("broker client is not connected")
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

    async def close(self) -> None:
        self._identity_id = None

    async def _request(
        self,
        path: str,
        value: dict[str, object],
        *,
        method: str = "POST",
    ) -> dict[str, object]:
        if method == "GET":
            url = f"{self.base_url}{path}?{urlencode(value)}"
            request = urllib.request.Request(url, method="GET")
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
        with urllib.request.urlopen(request, timeout=self._timeout) as response:
            return response.read()