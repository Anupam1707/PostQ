"""Transcript-bound X25519 + ML-KEM-768 hybrid KEM."""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from cyphra.constants import (
    KDF_SALT_BYTES,
    MESSAGE_KEY_BYTES,
    SEAL_PROTOCOL_VERSION,
    SEAL_SUITE,
)
from cyphra.crypto.backend import MLKEM768Backend, default_mlkem_backend
from cyphra.exceptions import InvalidKeyMaterial
from cyphra.kdf import derive_hkdf_sha384, length_prefix, validate_context

_KEM_DOMAIN = b"Cyphra hybrid KEM v2\x00"
X25519_BYTES = 32
MLKEM_PUBLIC_BYTES = 1184
MLKEM_PRIVATE_BYTES = 2400
MLKEM_CIPHERTEXT_BYTES = 1088


def _raw_x25519_public(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _validate_x25519_public(value: bytes) -> None:
    if not isinstance(value, bytes) or len(value) != X25519_BYTES:
        raise InvalidKeyMaterial("X25519 public keys must be 32 bytes")
    if int.from_bytes(value, "little") >= 2**255 - 19:
        raise InvalidKeyMaterial("X25519 public key is non-canonical")
    if not any(value):
        raise InvalidKeyMaterial("X25519 public key is low-order")


def _derive_key(
    x_shared: bytes,
    mlkem_shared: bytes,
    *,
    salt: bytes,
    ephemeral_x25519_public_key: bytes,
    mlkem_ciphertext: bytes,
    recipient: HybridKEMPublicKey,
    sender_id: bytes,
    recipient_id: bytes,
    context: bytes,
) -> bytes:
    if len(x_shared) != MESSAGE_KEY_BYTES or len(mlkem_shared) != MESSAGE_KEY_BYTES:
        raise InvalidKeyMaterial("hybrid shared secrets must be 32 bytes")
    version = struct.pack(">I", SEAL_PROTOCOL_VERSION)
    transcript = (
        _KEM_DOMAIN
        + length_prefix(version)
        + length_prefix(SEAL_SUITE.encode("utf-8"))
        + length_prefix(ephemeral_x25519_public_key)
        + length_prefix(mlkem_ciphertext)
        + length_prefix(recipient.x25519_public_key)
        + length_prefix(recipient.mlkem_public_key)
        + length_prefix(sender_id)
        + length_prefix(recipient_id)
        + length_prefix(context)
    )
    ikm = _KEM_DOMAIN + length_prefix(x_shared) + length_prefix(mlkem_shared)
    return derive_hkdf_sha384(ikm, salt=salt, info=transcript)


@dataclass(frozen=True, slots=True)
class HybridKEMPublicKey:
    x25519_public_key: bytes
    mlkem_public_key: bytes

    def __post_init__(self) -> None:
        _validate_x25519_public(self.x25519_public_key)
        if len(self.mlkem_public_key) != MLKEM_PUBLIC_BYTES:
            raise InvalidKeyMaterial("ML-KEM-768 public keys must be 1184 bytes")


class HybridKEMPrivateKey:
    """Private hybrid KEM material; repr and destruction are redacted/best effort."""

    def __init__(self, x25519_private_key: bytes, mlkem_private_key: bytes) -> None:
        if len(x25519_private_key) != X25519_BYTES:
            raise InvalidKeyMaterial("X25519 private keys must be 32 bytes")
        if len(mlkem_private_key) != MLKEM_PRIVATE_BYTES:
            raise InvalidKeyMaterial("ML-KEM-768 private keys must be 2400 bytes")
        self._x25519_private_key = bytearray(x25519_private_key)
        self._mlkem_private_key = bytearray(mlkem_private_key)

    @property
    def public_key(self) -> HybridKEMPublicKey:
        private = X25519PrivateKey.from_private_bytes(bytes(self._x25519_private_key))
        return HybridKEMPublicKey(_raw_x25519_public(private.public_key()), self._mlkem_public_key)

    @property
    def _mlkem_public_key(self) -> bytes:
        # The ML-KEM private encoding begins with the public key in pqcrypto's
        # NIST-compatible representation. The generated public key is retained
        # separately by HybridKEMKeyPair; this fallback is replaced there.
        raise InvalidKeyMaterial("ML-KEM public key is not available from this private wrapper")

    def private_bytes(self) -> tuple[bytes, bytes]:
        return bytes(self._x25519_private_key), bytes(self._mlkem_private_key)

    def __repr__(self) -> str:
        return "HybridKEMPrivateKey(<redacted>)"

    def __del__(self) -> None:
        for value in (self._x25519_private_key, self._mlkem_private_key):
            for index in range(len(value)):
                value[index] = 0


class _HybridKEMPrivateKey(HybridKEMPrivateKey):
    def __init__(
        self, x25519_private_key: bytes, mlkem_private_key: bytes, public_key: HybridKEMPublicKey
    ) -> None:
        super().__init__(x25519_private_key, mlkem_private_key)
        self._public_key = public_key

    @property
    def public_key(self) -> HybridKEMPublicKey:
        return self._public_key


@dataclass(frozen=True, slots=True)
class HybridKEMKeyPair:
    private_key: HybridKEMPrivateKey
    public_key: HybridKEMPublicKey

    def __repr__(self) -> str:
        return "HybridKEMKeyPair(<redacted>)"


@dataclass(frozen=True, slots=True)
class HybridKEMCiphertext:
    ephemeral_x25519_public_key: bytes
    mlkem_ciphertext: bytes
    kdf_salt: bytes

    def __post_init__(self) -> None:
        _validate_x25519_public(self.ephemeral_x25519_public_key)
        if len(self.mlkem_ciphertext) != MLKEM_CIPHERTEXT_BYTES:
            raise InvalidKeyMaterial("ML-KEM-768 ciphertexts must be 1088 bytes")
        if len(self.kdf_salt) != KDF_SALT_BYTES:
            raise InvalidKeyMaterial("KDF salts must be 32 bytes")

    def __repr__(self) -> str:
        return "HybridKEMCiphertext(<redacted>)"


class HybridKEM:
    """Safe high-level hybrid KEM operations; raw shared secrets stay internal."""

    def __init__(self, backend: MLKEM768Backend | None = None) -> None:
        self._backend = backend or default_mlkem_backend()

    def generate_keypair(self) -> HybridKEMKeyPair:
        x_private = X25519PrivateKey.generate()
        mlkem_public, mlkem_private = self._backend.generate_keypair()
        public = HybridKEMPublicKey(_raw_x25519_public(x_private.public_key()), mlkem_public)
        private = _HybridKEMPrivateKey(
            x_private.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            ),
            mlkem_private,
            public,
        )
        return HybridKEMKeyPair(private, public)

    def encapsulate(
        self,
        recipient: HybridKEMPublicKey,
        *,
        context: bytes,
        sender_id: bytes = b"",
        recipient_id: bytes = b"",
    ) -> tuple[HybridKEMCiphertext, bytes]:
        validate_context(context)
        if not isinstance(sender_id, bytes) or not isinstance(recipient_id, bytes):
            raise TypeError("KEM identity transcript fields must be bytes")
        ephemeral = X25519PrivateKey.generate()
        try:
            x_shared = ephemeral.exchange(
                X25519PublicKey.from_public_bytes(recipient.x25519_public_key)
            )
        except (TypeError, ValueError) as exc:
            raise InvalidKeyMaterial("invalid X25519 recipient public key") from exc
        if not any(x_shared):
            raise InvalidKeyMaterial("X25519 produced an all-zero shared secret")
        ciphertext, mlkem_shared = self._backend.encapsulate(recipient.mlkem_public_key)
        capsule = HybridKEMCiphertext(
            _raw_x25519_public(ephemeral.public_key()), ciphertext, os.urandom(KDF_SALT_BYTES)
        )
        return capsule, _derive_key(
            x_shared,
            mlkem_shared,
            salt=capsule.kdf_salt,
            ephemeral_x25519_public_key=capsule.ephemeral_x25519_public_key,
            mlkem_ciphertext=capsule.mlkem_ciphertext,
            recipient=recipient,
            sender_id=sender_id,
            recipient_id=recipient_id,
            context=context,
        )

    def decapsulate(
        self,
        recipient: HybridKEMPrivateKey,
        capsule: HybridKEMCiphertext,
        *,
        context: bytes,
        sender_id: bytes = b"",
        recipient_id: bytes = b"",
    ) -> bytes:
        validate_context(context)
        public = recipient.public_key
        try:
            x_private, mlkem_private = recipient.private_bytes()
            x_shared = X25519PrivateKey.from_private_bytes(x_private).exchange(
                X25519PublicKey.from_public_bytes(capsule.ephemeral_x25519_public_key)
            )
        except (TypeError, ValueError) as exc:
            raise InvalidKeyMaterial("invalid X25519 KEM input") from exc
        if not any(x_shared):
            raise InvalidKeyMaterial("X25519 produced an all-zero shared secret")
        mlkem_shared = self._backend.decapsulate(mlkem_private, capsule.mlkem_ciphertext)
        return _derive_key(
            x_shared,
            mlkem_shared,
            salt=capsule.kdf_salt,
            ephemeral_x25519_public_key=capsule.ephemeral_x25519_public_key,
            mlkem_ciphertext=capsule.mlkem_ciphertext,
            recipient=public,
            sender_id=sender_id,
            recipient_id=recipient_id,
            context=context,
        )


__all__ = [
    "HybridKEM",
    "HybridKEMCiphertext",
    "HybridKEMKeyPair",
    "HybridKEMPrivateKey",
    "HybridKEMPublicKey",
]
