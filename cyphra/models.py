"""Protocol value objects and canonical serialization.

The canonical encodings in this module are part of the wire protocol.  They are
kept independent from the database and WebSocket implementations so signatures
and AEAD associated data are stable across clients.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cyphra.constants import HYBRID_SUITE, MAX_MESSAGE_BYTES, PROTOCOL_VERSION
from cyphra.exceptions import EnvelopeError, InvalidKeyMaterial

_IDENTIFIER_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def b64encode(value: bytes) -> str:
    """Encode bytes without padding for compact, URL-safe JSON fields."""

    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def b64decode(value: str) -> bytes:
    """Decode a strict unpadded URL-safe base64 field."""

    if not isinstance(value, str) or not value:
        raise ValueError("expected a non-empty base64 string")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("invalid URL-safe base64")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid URL-safe base64") from exc


def canonical_json(value: Mapping[str, Any]) -> bytes:
    """Return the deterministic UTF-8 encoding used for signatures and AAD."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def json_loads(data: bytes | str) -> dict[str, Any]:
    """Parse a JSON object and reject other top-level types."""

    try:
        result = json.loads(data)
    except (TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid JSON object") from exc
    if not isinstance(result, dict):
        raise ValueError("expected a JSON object")
    return result


def validate_identity_id(identity_id: str) -> str:
    if not isinstance(identity_id, str) or not _IDENTIFIER_RE.fullmatch(identity_id):
        raise ValueError("identity_id must be a lowercase SHA-256 hex string")
    return identity_id


def validate_key_id(key_id: str) -> str:
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise ValueError("key_id must be a lowercase 128-bit hex string")
    return key_id


@dataclass(frozen=True, slots=True)
class PreKeyBundle:
    """A signed public key bundle published through the untrusted relay."""

    identity_id: str
    key_id: str
    x25519_public_key: bytes
    mlkem_public_key: bytes
    signing_public_key: bytes
    signature: bytes

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "version": PROTOCOL_VERSION,
            "identity_id": self.identity_id,
            "key_id": self.key_id,
            "x25519_public_key": b64encode(self.x25519_public_key),
            "mlkem_public_key": b64encode(self.mlkem_public_key),
            "signing_public_key": b64encode(self.signing_public_key),
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned_dict(), "signature": b64encode(self.signature)}

    def to_bytes(self) -> bytes:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> PreKeyBundle:
        if not isinstance(value, Mapping):
            raise InvalidKeyMaterial("invalid pre-key bundle")
        try:
            if value.get("version") != PROTOCOL_VERSION:
                raise ValueError("unsupported bundle version")
            result = cls(
                identity_id=validate_identity_id(value["identity_id"]),
                key_id=validate_key_id(value["key_id"]),
                x25519_public_key=b64decode(value["x25519_public_key"]),
                mlkem_public_key=b64decode(value["mlkem_public_key"]),
                signing_public_key=b64decode(value["signing_public_key"]),
                signature=b64decode(value["signature"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise InvalidKeyMaterial("invalid pre-key bundle") from exc
        if len(result.x25519_public_key) != 32:
            raise InvalidKeyMaterial("X25519 public key must be 32 bytes")
        if len(result.signing_public_key) != 32:
            raise InvalidKeyMaterial("Ed25519 public key must be 32 bytes")
        if len(result.signature) != 64:
            raise InvalidKeyMaterial("Ed25519 signature must be 64 bytes")
        # ML-KEM-768 public keys are 1184 bytes in the NIST encoding.
        if len(result.mlkem_public_key) != 1184:
            raise InvalidKeyMaterial("ML-KEM-768 public key must be 1184 bytes")
        return result

    @classmethod
    def from_bytes(cls, data: bytes) -> PreKeyBundle:
        try:
            return cls.from_dict(json_loads(data))
        except InvalidKeyMaterial:
            raise
        except ValueError as exc:
            raise InvalidKeyMaterial("invalid pre-key bundle encoding") from exc


@dataclass(frozen=True, slots=True)
class PrivateIdentityMaterial:
    """Client-only identity and key material.

    Instances are serialized only into the SQLCipher-backed database.  They
    should never be sent to the relay or included in application logs.
    """

    identity_id: str
    key_id: str
    x25519_private_key: bytes
    mlkem_private_key: bytes
    signing_private_key: bytes
    bundle: PreKeyBundle

    def __repr__(self) -> str:
        return "PrivateIdentityMaterial(<redacted>)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": PROTOCOL_VERSION,
            "identity_id": self.identity_id,
            "key_id": self.key_id,
            "x25519_private_key": b64encode(self.x25519_private_key),
            "mlkem_private_key": b64encode(self.mlkem_private_key),
            "signing_private_key": b64encode(self.signing_private_key),
            "bundle": self.bundle.to_dict(),
        }

    def to_bytes(self) -> bytes:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> PrivateIdentityMaterial:
        try:
            if value.get("version") != PROTOCOL_VERSION:
                raise ValueError("unsupported identity version")
            bundle = PreKeyBundle.from_dict(value["bundle"])
            result = cls(
                identity_id=validate_identity_id(value["identity_id"]),
                key_id=validate_key_id(value["key_id"]),
                x25519_private_key=b64decode(value["x25519_private_key"]),
                mlkem_private_key=b64decode(value["mlkem_private_key"]),
                signing_private_key=b64decode(value["signing_private_key"]),
                bundle=bundle,
            )
        except (KeyError, TypeError, ValueError, InvalidKeyMaterial) as exc:
            raise InvalidKeyMaterial("invalid private identity record") from exc
        if result.identity_id != result.bundle.identity_id or result.key_id != result.bundle.key_id:
            raise InvalidKeyMaterial("identity and bundle identifiers do not match")
        if len(result.x25519_private_key) != 32:
            raise InvalidKeyMaterial("X25519 private key must be 32 bytes")
        if len(result.mlkem_private_key) != 2400:
            raise InvalidKeyMaterial("ML-KEM-768 private key must be 2400 bytes")
        if len(result.signing_private_key) != 32:
            raise InvalidKeyMaterial("Ed25519 private key must be 32 bytes")
        return result

    @classmethod
    def from_bytes(cls, data: bytes) -> PrivateIdentityMaterial:
        try:
            return cls.from_dict(json_loads(data))
        except InvalidKeyMaterial:
            raise
        except ValueError as exc:
            raise InvalidKeyMaterial("invalid private identity encoding") from exc


@dataclass(frozen=True, slots=True)
class EncryptedEnvelope:
    """An authenticated, hybrid-encrypted message payload.

    Routing fields remain visible to the relay.  The plaintext and all key
    agreement outputs are client-only.
    """

    message_id: str
    conversation_id: str
    created_at_ms: int
    sender_id: str
    recipient_id: str
    recipient_key_id: str
    sender_signing_public_key: bytes
    ephemeral_x25519_public_key: bytes
    mlkem_ciphertext: bytes
    kdf_salt: bytes
    nonce: bytes
    ciphertext: bytes
    signature: bytes
    version: int = PROTOCOL_VERSION
    suite: str = HYBRID_SUITE

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "suite": self.suite,
            "message_id": self.message_id,
            "conversation_id": self.conversation_id,
            "created_at_ms": self.created_at_ms,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "recipient_key_id": self.recipient_key_id,
            "sender_signing_public_key": b64encode(self.sender_signing_public_key),
            "ephemeral_x25519_public_key": b64encode(self.ephemeral_x25519_public_key),
            "mlkem_ciphertext": b64encode(self.mlkem_ciphertext),
            "kdf_salt": b64encode(self.kdf_salt),
            "nonce": b64encode(self.nonce),
            "ciphertext": b64encode(self.ciphertext),
        }

    def aad_dict(self) -> dict[str, Any]:
        """The authenticated header used as AES-GCM associated data."""

        value = self.unsigned_dict()
        value.pop("ciphertext")
        return value

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned_dict(), "signature": b64encode(self.signature)}

    def to_bytes(self) -> bytes:
        return canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> EncryptedEnvelope:
        if not isinstance(value, Mapping):
            raise EnvelopeError("invalid encrypted envelope")
        try:
            version = value["version"]
            suite = value["suite"]
            message_id = value["message_id"]
            conversation_id = value["conversation_id"]
            created_at_ms = value["created_at_ms"]
            if type(version) is not int or type(created_at_ms) is not int:
                raise TypeError("version and created_at_ms must be integers")
            if not isinstance(suite, str):
                raise TypeError("suite must be a string")
            if not isinstance(message_id, str) or not isinstance(conversation_id, str):
                raise TypeError("message and conversation identifiers must be strings")
            result = cls(
                version=version,
                suite=suite,
                message_id=message_id,
                conversation_id=conversation_id,
                created_at_ms=created_at_ms,
                sender_id=validate_identity_id(value["sender_id"]),
                recipient_id=validate_identity_id(value["recipient_id"]),
                recipient_key_id=validate_key_id(value["recipient_key_id"]),
                sender_signing_public_key=b64decode(value["sender_signing_public_key"]),
                ephemeral_x25519_public_key=b64decode(value["ephemeral_x25519_public_key"]),
                mlkem_ciphertext=b64decode(value["mlkem_ciphertext"]),
                kdf_salt=b64decode(value["kdf_salt"]),
                nonce=b64decode(value["nonce"]),
                ciphertext=b64decode(value["ciphertext"]),
                signature=b64decode(value["signature"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeError("invalid encrypted envelope") from exc
        if result.version != PROTOCOL_VERSION or result.suite != HYBRID_SUITE:
            raise EnvelopeError("unsupported encrypted envelope suite")
        if not result.message_id or len(result.message_id) > 128:
            raise EnvelopeError("invalid message identifier")
        if not result.conversation_id or len(result.conversation_id) > 256:
            raise EnvelopeError("invalid conversation identifier")
        if len(result.sender_signing_public_key) != 32:
            raise EnvelopeError("invalid sender signing key")
        if len(result.ephemeral_x25519_public_key) != 32:
            raise EnvelopeError("invalid ephemeral X25519 key")
        if len(result.mlkem_ciphertext) != 1088:
            raise EnvelopeError("invalid ML-KEM-768 ciphertext")
        if len(result.kdf_salt) != 32 or len(result.nonce) != 12:
            raise EnvelopeError("invalid KDF salt or nonce")
        if not result.ciphertext or len(result.ciphertext) > MAX_MESSAGE_BYTES + 16:
            raise EnvelopeError("invalid ciphertext size")
        if len(result.signature) != 64:
            raise EnvelopeError("invalid envelope signature")
        return result

    @classmethod
    def from_bytes(cls, data: bytes) -> EncryptedEnvelope:
        try:
            return cls.from_dict(json_loads(data))
        except EnvelopeError:
            raise
        except ValueError as exc:
            raise EnvelopeError("invalid encrypted envelope encoding") from exc
