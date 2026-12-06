"""Misuse-resistant AES-256-GCM wrapper."""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cyphra.constants import MAX_MESSAGE_BYTES, MESSAGE_KEY_BYTES, NONCE_BYTES
from cyphra.exceptions import InvalidKeyMaterial, MessageAuthenticationError


@dataclass(frozen=True, slots=True)
class AeadCiphertext:
    """Nonce and ciphertext returned by :func:`encrypt`; payload is redacted in repr."""

    nonce: bytes
    ciphertext: bytes

    def __repr__(self) -> str:
        return "AeadCiphertext(<redacted>)"


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != MESSAGE_KEY_BYTES:
        raise InvalidKeyMaterial("AES-256-GCM keys must be 32 bytes")


def encrypt(key: bytes, plaintext: bytes, *, aad: bytes = b"") -> AeadCiphertext:
    """Encrypt one bounded message with a fresh random nonce."""

    _validate_key(key)
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    if not 1 <= len(plaintext) <= MAX_MESSAGE_BYTES:
        raise ValueError("plaintext is outside the configured message limit")
    if not isinstance(aad, bytes):
        raise TypeError("AAD must be bytes")
    nonce = os.urandom(NONCE_BYTES)
    return AeadCiphertext(nonce, AESGCM(key).encrypt(nonce, plaintext, aad))


def decrypt(key: bytes, value: AeadCiphertext, *, aad: bytes = b"") -> bytes:
    """Decrypt one authenticated message or raise a typed SDK exception."""

    _validate_key(key)
    if not isinstance(value, AeadCiphertext):
        raise TypeError("value must be an AeadCiphertext")
    if len(value.nonce) != NONCE_BYTES or not value.ciphertext:
        raise MessageAuthenticationError("malformed AES-GCM ciphertext")
    try:
        return AESGCM(key).decrypt(value.nonce, value.ciphertext, aad)
    except InvalidTag as exc:
        raise MessageAuthenticationError("message authentication failed") from exc


__all__ = ["AeadCiphertext", "decrypt", "encrypt"]
