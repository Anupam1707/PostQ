"""Experimental Ed25519 + ML-DSA-65 detached hybrid signer.

This signer is deliberately separate from the default ``Signer`` and sealed
bundle format. It is intended for measurements and API exploration only.
"""

from __future__ import annotations

import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyphra.exceptions import (
    DependencyUnavailableError,
    InvalidKeyMaterial,
    SignatureVerificationError,
)
from cyphra.kdf import length_prefix, validate_context

try:
    from pqcrypto.sign import ml_dsa_65
except ImportError as exc:  # pragma: no cover - installation-dependent
    raise DependencyUnavailableError("pqcrypto ML-DSA-65 support is unavailable") from exc

_DOMAIN = b"Cyphra experimental hybrid Ed25519+ML-DSA-65 v1\x00"
_PUBLIC_MAGIC = b"CYPHRA-EXPERIMENTAL-HYBRID-SIGNER\x00\x01"
_SIGNATURE_MAGIC = b"CYPHRA-EXPERIMENTAL-HYBRID-SIGNATURE\x00\x01"
_ED_PUBLIC_BYTES = 32
_ED_SIGNATURE_BYTES = 64


def _message(message: bytes, context: bytes) -> bytes:
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")
    validate_context(context)
    return _DOMAIN + length_prefix(context) + length_prefix(message)


class HybridEd25519MLDSA65Signer:
    """Experimental signer requiring both Ed25519 and ML-DSA-65 signatures."""

    algorithm = "Ed25519+ML-DSA-65 (experimental)"

    def __init__(
        self, ed25519_private_key: bytes, mldsa_private_key: bytes, mldsa_public_key: bytes
    ) -> None:
        if len(ed25519_private_key) != 32:
            raise InvalidKeyMaterial("Ed25519 private key must be 32 bytes")
        if len(mldsa_private_key) != ml_dsa_65.SECRET_KEY_SIZE:
            raise InvalidKeyMaterial("ML-DSA-65 private key has an invalid length")
        if len(mldsa_public_key) != ml_dsa_65.PUBLIC_KEY_SIZE:
            raise InvalidKeyMaterial("ML-DSA-65 public key has an invalid length")
        self._ed_private_key = bytearray(ed25519_private_key)
        self._mldsa_private_key = bytearray(mldsa_private_key)
        self._mldsa_public_key = bytes(mldsa_public_key)

    @classmethod
    def generate(cls) -> HybridEd25519MLDSA65Signer:
        ed_key = Ed25519PrivateKey.generate()
        ed_private = ed_key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        mldsa_public, mldsa_private = ml_dsa_65.keygen()
        return cls(bytes(ed_private), bytes(mldsa_private), bytes(mldsa_public))

    @property
    def public_key(self) -> bytes:
        ed_public = (
            Ed25519PrivateKey.from_private_bytes(bytes(self._ed_private_key))
            .public_key()
            .public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        )
        return _PUBLIC_MAGIC + length_prefix(ed_public) + length_prefix(self._mldsa_public_key)

    def sign(self, message: bytes, *, context: bytes) -> bytes:
        framed = _message(message, context)
        ed_signature = Ed25519PrivateKey.from_private_bytes(bytes(self._ed_private_key)).sign(
            framed
        )
        pq_signature = ml_dsa_65.sign(bytes(self._mldsa_private_key), framed)
        return _SIGNATURE_MAGIC + length_prefix(ed_signature) + length_prefix(bytes(pq_signature))

    @staticmethod
    def verify(public_key: bytes, message: bytes, signature: bytes, *, context: bytes) -> None:
        try:
            if not public_key.startswith(_PUBLIC_MAGIC) or not signature.startswith(
                _SIGNATURE_MAGIC
            ):
                raise SignatureVerificationError("invalid experimental hybrid signature encoding")
            ed_public, offset = _read_field(public_key, len(_PUBLIC_MAGIC))
            mldsa_public, end = _read_field(public_key, offset)
            if end != len(public_key):
                raise SignatureVerificationError("trailing bytes in hybrid public key")
            ed_signature, offset = _read_field(signature, len(_SIGNATURE_MAGIC))
            pq_signature, end = _read_field(signature, offset)
            if end != len(signature) or len(ed_public) != _ED_PUBLIC_BYTES:
                raise SignatureVerificationError("invalid hybrid signature fields")
            if len(ed_signature) != _ED_SIGNATURE_BYTES:
                raise SignatureVerificationError("invalid Ed25519 signature length")
            if len(mldsa_public) != ml_dsa_65.PUBLIC_KEY_SIZE:
                raise SignatureVerificationError("invalid ML-DSA-65 public key length")
            if len(pq_signature) != ml_dsa_65.SIGNATURE_SIZE:
                raise SignatureVerificationError("invalid ML-DSA-65 signature length")
            framed = _message(message, context)
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            Ed25519PublicKey.from_public_bytes(ed_public).verify(ed_signature, framed)
            ml_dsa_65.verify(mldsa_public, framed, pq_signature)
        except SignatureVerificationError:
            raise
        except Exception as exc:
            raise SignatureVerificationError("hybrid signature verification failed") from exc

    def __repr__(self) -> str:
        return "HybridEd25519MLDSA65Signer(<redacted; experimental>)"

    def __del__(self) -> None:
        for key in (self._ed_private_key, self._mldsa_private_key):
            for index in range(len(key)):
                key[index] = 0


def _read_field(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise SignatureVerificationError("truncated hybrid signature field")
    size = struct.unpack_from(">I", data, offset)[0]
    start = offset + 4
    end = start + size
    if end > len(data):
        raise SignatureVerificationError("invalid hybrid signature field length")
    return data[start:end], end


__all__ = ["HybridEd25519MLDSA65Signer"]
