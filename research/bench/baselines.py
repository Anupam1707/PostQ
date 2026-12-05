"""Research-only envelope baselines.

These adapters deliberately live outside ``cyphra`` and are never selectable
by the production SDK.  They expose the same high-level method names as the
hybrid adapter in the benchmark runner so the comparison measures equivalent
message-encryption/decryption call paths.  They are measurement baselines,
not interoperable Cyphra wire formats.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cyphra.crypto.backend import MLKEM768Backend, default_mlkem_backend


def _raw_public(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive(secret: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=salt,
        info=info,
    ).derive(secret)


@dataclass(frozen=True, slots=True)
class BaselineEnvelope:
    """Minimal research envelope shared by both single-component baselines."""

    ephemeral_x25519_public_key: bytes = b""
    mlkem_ciphertext: bytes = b""
    kdf_salt: bytes = b""
    nonce: bytes = b""
    ciphertext: bytes = b""

    def to_bytes(self) -> bytes:
        def encode(value: bytes) -> str:
            return base64.urlsafe_b64encode(value).decode("ascii")

        return json.dumps(
            {
                "ephemeral_x25519_public_key": encode(self.ephemeral_x25519_public_key),
                "mlkem_ciphertext": encode(self.mlkem_ciphertext),
                "kdf_salt": encode(self.kdf_salt),
                "nonce": encode(self.nonce),
                "ciphertext": encode(self.ciphertext),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")


@dataclass(frozen=True, slots=True)
class X25519Identity:
    private_key: X25519PrivateKey

    @property
    def public_key(self) -> X25519PublicKey:
        return self.private_key.public_key()


class X25519OnlyAdapter:
    """X25519 + HKDF-SHA384 + AES-256-GCM measurement baseline."""

    name = "x25519-only"

    def generate_identity(self) -> X25519Identity:
        return X25519Identity(X25519PrivateKey.generate())

    def encrypt_message(
        self,
        _sender: X25519Identity,
        recipient: X25519Identity,
        plaintext: bytes,
        *,
        conversation_id: str,
    ) -> BaselineEnvelope:
        ephemeral = X25519PrivateKey.generate()
        shared = ephemeral.exchange(recipient.public_key)
        salt = os.urandom(32)
        key = _derive(shared, salt, b"research-x25519-only-v1\x00" + conversation_id.encode())
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, b"")
        return BaselineEnvelope(
            ephemeral_x25519_public_key=_raw_public(ephemeral.public_key()),
            kdf_salt=salt,
            nonce=nonce,
            ciphertext=ciphertext,
        )

    def decrypt_message(
        self,
        recipient: X25519Identity,
        envelope: BaselineEnvelope,
        *,
        conversation_id: str,
    ) -> bytes:
        shared = recipient.private_key.exchange(
            X25519PublicKey.from_public_bytes(envelope.ephemeral_x25519_public_key)
        )
        key = _derive(shared, envelope.kdf_salt, b"research-x25519-only-v1\x00" + conversation_id.encode())
        return AESGCM(key).decrypt(envelope.nonce, envelope.ciphertext, b"")


@dataclass(frozen=True, slots=True)
class MLKEMIdentity:
    public_key: bytes
    private_key: bytes


class MLKEMOnlyAdapter:
    """ML-KEM-768 + HKDF-SHA384 + AES-256-GCM measurement baseline."""

    name = "mlkem-768-only"

    def __init__(self, backend: MLKEM768Backend | None = None) -> None:
        self.backend = backend or default_mlkem_backend()

    def generate_identity(self) -> MLKEMIdentity:
        public_key, private_key = self.backend.generate_keypair()
        return MLKEMIdentity(public_key, private_key)

    def encrypt_message(
        self,
        _sender: MLKEMIdentity,
        recipient: MLKEMIdentity,
        plaintext: bytes,
        *,
        conversation_id: str,
    ) -> BaselineEnvelope:
        ciphertext, shared = self.backend.encapsulate(recipient.public_key)
        salt = os.urandom(32)
        key = _derive(shared, salt, b"research-mlkem-768-only-v1\x00" + conversation_id.encode())
        nonce = os.urandom(12)
        encrypted = AESGCM(key).encrypt(nonce, plaintext, b"")
        return BaselineEnvelope(
            mlkem_ciphertext=ciphertext,
            kdf_salt=salt,
            nonce=nonce,
            ciphertext=encrypted,
        )

    def decrypt_message(
        self,
        recipient: MLKEMIdentity,
        envelope: BaselineEnvelope,
        *,
        conversation_id: str,
    ) -> bytes:
        shared = self.backend.decapsulate(recipient.private_key, envelope.mlkem_ciphertext)
        key = _derive(shared, envelope.kdf_salt, b"research-mlkem-768-only-v1\x00" + conversation_id.encode())
        return AESGCM(key).decrypt(envelope.nonce, envelope.ciphertext, b"")
