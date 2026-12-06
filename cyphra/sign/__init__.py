"""Context-separated Ed25519 signing with an extensible signer protocol."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from cyphra.exceptions import InvalidKeyMaterial, SignatureVerificationError
from cyphra.kdf import length_prefix, validate_context

_SIGN_DOMAIN = b"Cyphra signer v2\x00"


@runtime_checkable
class Signer(Protocol):
    """Protocol implemented by current and future signing backends."""

    @property
    def algorithm(self) -> str: ...

    @property
    def public_key(self) -> bytes: ...

    def sign(self, message: bytes, *, context: bytes) -> bytes: ...


def _signed_bytes(message: bytes, context: bytes) -> bytes:
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")
    validate_context(context)
    return _SIGN_DOMAIN + length_prefix(context) + length_prefix(message)


class Ed25519Signer:
    """Ed25519 signer whose private-key repr is always redacted."""

    algorithm = "Ed25519"

    def __init__(self, private_key: bytes) -> None:
        if not isinstance(private_key, bytes) or len(private_key) != 32:
            raise InvalidKeyMaterial("Ed25519 private keys must be 32 bytes")
        self._private_key = bytearray(private_key)

    @classmethod
    def generate(cls) -> Ed25519Signer:
        key = Ed25519PrivateKey.generate()
        return cls(
            key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        )

    @classmethod
    def from_private_bytes(cls, private_key: bytes) -> Ed25519Signer:
        return cls(private_key)

    @property
    def public_key(self) -> bytes:
        return (
            Ed25519PrivateKey.from_private_bytes(bytes(self._private_key))
            .public_key()
            .public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        )

    def sign(self, message: bytes, *, context: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(bytes(self._private_key)).sign(
            _signed_bytes(message, context)
        )

    @staticmethod
    def verify(
        public_key: bytes,
        message: bytes,
        signature: bytes,
        *,
        context: bytes,
    ) -> None:
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise InvalidKeyMaterial("Ed25519 public keys must be 32 bytes")
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise SignatureVerificationError("Ed25519 signatures must be 64 bytes")
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                signature,
                _signed_bytes(message, context),
            )
        except (InvalidSignature, ValueError) as exc:
            raise SignatureVerificationError("signature verification failed") from exc

    def private_bytes(self) -> bytes:
        """Return raw private bytes for encrypted persistence only."""

        return bytes(self._private_key)

    def __repr__(self) -> str:
        return "Ed25519Signer(<redacted>)"

    def __del__(self) -> None:
        for index in range(len(self._private_key)):
            self._private_key[index] = 0


__all__ = ["Ed25519Signer", "Signer"]
