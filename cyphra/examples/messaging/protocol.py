"""Minimal relay framing.

The broker parses only routing metadata and base64 framing.  The payload field
is an opaque byte string and is never deserialized as a Cyphra envelope here.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cyphra.constants import MAX_RELAY_FRAME_BYTES, PROTOCOL_VERSION
from cyphra.models import b64decode, b64encode, json_loads, validate_identity_id


@dataclass(frozen=True, slots=True)
class RelayPacket:
    """Opaque payload plus the metadata required for routing."""

    message_id: str
    sender_id: str
    recipient_id: str
    payload: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "relay",
            "version": PROTOCOL_VERSION,
            "message_id": self.message_id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "payload": b64encode(self.payload),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> RelayPacket:
        if not isinstance(value, Mapping):
            raise ValueError("invalid relay packet")
        if value.get("type") != "relay" or value.get("version") != PROTOCOL_VERSION:
            raise ValueError("unsupported relay packet")
        message_id = value.get("message_id")
        if not isinstance(message_id, str) or not message_id or len(message_id) > 128:
            raise ValueError("invalid relay message id")
        try:
            sender_id = validate_identity_id(value["sender_id"])
            recipient_id = validate_identity_id(value["recipient_id"])
            payload = b64decode(value["payload"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("invalid relay packet") from exc
        if not payload or len(payload) > MAX_RELAY_FRAME_BYTES:
            raise ValueError("invalid relay payload size")
        return cls(message_id, sender_id, recipient_id, payload)

    @classmethod
    def from_json(cls, data: bytes | str) -> RelayPacket:
        return cls.from_mapping(json_loads(data))


def frame(value: Mapping[str, Any]) -> str:
    """Serialize a control frame without exposing arbitrary Python objects."""

    return json.dumps(dict(value), sort_keys=True, separators=(",", ":"))
