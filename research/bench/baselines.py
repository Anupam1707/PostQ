"""Research-only message encryption baselines.

The adapters implement the benchmark runner's same encrypt/decrypt call shape,
including an expected sender and application context. They use independent
wire encodings and must never be selected by the production SDK.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.public import PrivateKey, SealedBox

from cyphra.crypto.backend import MLKEM768Backend, default_mlkem_backend


def _raw_public(key: X25519PublicKey | Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive(secret: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(secret)


def _signing_key() -> tuple[Ed25519PrivateKey, bytes]:
    key = Ed25519PrivateKey.generate()
    return key, _raw_public(key.public_key())


@dataclass(frozen=True, slots=True)
class BaselineEnvelope:
    """Minimal binary envelope shared by research baselines."""

    ephemeral_x25519_public_key: bytes = b""
    mlkem_ciphertext: bytes = b""
    kdf_salt: bytes = b""
    nonce: bytes = b""
    ciphertext: bytes = b""
    sender_signing_public_key: bytes = b""
    signature: bytes = b""

    def unsigned_bytes(self, context: bytes) -> bytes:
        fields = (
            b"Cyphra research baseline v1",
            context,
            self.ephemeral_x25519_public_key,
            self.mlkem_ciphertext,
            self.kdf_salt,
            self.nonce,
            self.ciphertext,
            self.sender_signing_public_key,
        )
        return b"BR1" + b"".join(struct.pack(">I", len(field)) + field for field in fields)

    def to_bytes(self) -> bytes:
        return self.unsigned_bytes(b"") + struct.pack(">I", len(self.signature)) + self.signature


def _signed_envelope(
    envelope: BaselineEnvelope, signer: Ed25519PrivateKey, context: bytes
) -> BaselineEnvelope:
    signing_public_key = _raw_public(signer.public_key())
    unsigned = BaselineEnvelope(
        ephemeral_x25519_public_key=envelope.ephemeral_x25519_public_key,
        mlkem_ciphertext=envelope.mlkem_ciphertext,
        kdf_salt=envelope.kdf_salt,
        nonce=envelope.nonce,
        ciphertext=envelope.ciphertext,
        sender_signing_public_key=signing_public_key,
    )
    return BaselineEnvelope(
        ephemeral_x25519_public_key=unsigned.ephemeral_x25519_public_key,
        mlkem_ciphertext=unsigned.mlkem_ciphertext,
        kdf_salt=unsigned.kdf_salt,
        nonce=unsigned.nonce,
        ciphertext=unsigned.ciphertext,
        sender_signing_public_key=unsigned.sender_signing_public_key,
        signature=signer.sign(unsigned.unsigned_bytes(context)),
    )


def _verify_envelope(
    envelope: BaselineEnvelope,
    *,
    expected_sender_public_key: bytes,
    context: bytes,
) -> None:
    if envelope.sender_signing_public_key != expected_sender_public_key:
        raise ValueError("baseline sender key mismatch")
    try:
        Ed25519PublicKey.from_public_bytes(expected_sender_public_key).verify(
            envelope.signature, envelope.unsigned_bytes(context)
        )
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("baseline signature verification failed") from exc


@dataclass(frozen=True, slots=True)
class X25519Identity:
    private_key: X25519PrivateKey
    signing_private_key: Ed25519PrivateKey
    signing_public_key: bytes

    @property
    def public_key(self) -> X25519PublicKey:
        return self.private_key.public_key()


class X25519OnlyAdapter:
    """Ephemeral X25519 + HKDF-SHA384 + AES-256-GCM + Ed25519."""

    name = "x25519-only"

    def generate_identity(self) -> X25519Identity:
        signer, public = _signing_key()
        return X25519Identity(X25519PrivateKey.generate(), signer, public)

    def encrypt_message(
        self,
        sender: X25519Identity,
        recipient: X25519Identity,
        plaintext: bytes,
        *,
        conversation_id: str,
    ) -> BaselineEnvelope:
        context = conversation_id.encode()
        ephemeral = X25519PrivateKey.generate()
        shared = ephemeral.exchange(recipient.public_key)
        salt = os.urandom(32)
        key = _derive(shared, salt, b"research-x25519-only-v1\x00" + context)
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, context)
        return _signed_envelope(
            BaselineEnvelope(
                ephemeral_x25519_public_key=_raw_public(ephemeral.public_key()),
                kdf_salt=salt,
                nonce=nonce,
                ciphertext=ciphertext,
            ),
            sender.signing_private_key,
            context,
        )

    def decrypt_message(
        self,
        recipient: X25519Identity,
        envelope: BaselineEnvelope,
        *,
        expected_sender: X25519Identity,
        conversation_id: str,
    ) -> bytes:
        context = conversation_id.encode()
        _verify_envelope(
            envelope,
            expected_sender_public_key=expected_sender.signing_public_key,
            context=context,
        )
        shared = recipient.private_key.exchange(
            X25519PublicKey.from_public_bytes(envelope.ephemeral_x25519_public_key)
        )
        key = _derive(
            shared,
            envelope.kdf_salt,
            b"research-x25519-only-v1\x00" + context,
        )
        return AESGCM(key).decrypt(envelope.nonce, envelope.ciphertext, context)


@dataclass(frozen=True, slots=True)
class MLKEMIdentity:
    public_key: bytes
    private_key: bytes
    signing_private_key: Ed25519PrivateKey
    signing_public_key: bytes


class MLKEMOnlyAdapter:
    """ML-KEM-768 + HKDF-SHA384 + AES-256-GCM + Ed25519."""

    name = "mlkem-768-only"

    def __init__(self, backend: MLKEM768Backend | None = None) -> None:
        self.backend = backend or default_mlkem_backend()

    def generate_identity(self) -> MLKEMIdentity:
        public_key, private_key = self.backend.generate_keypair()
        signer, signing_public = _signing_key()
        return MLKEMIdentity(public_key, private_key, signer, signing_public)

    def encrypt_message(
        self,
        sender: MLKEMIdentity,
        recipient: MLKEMIdentity,
        plaintext: bytes,
        *,
        conversation_id: str,
    ) -> BaselineEnvelope:
        context = conversation_id.encode()
        ciphertext, shared = self.backend.encapsulate(recipient.public_key)
        salt = os.urandom(32)
        key = _derive(shared, salt, b"research-mlkem-768-only-v1\x00" + context)
        nonce = os.urandom(12)
        encrypted = AESGCM(key).encrypt(nonce, plaintext, context)
        return _signed_envelope(
            BaselineEnvelope(
                mlkem_ciphertext=ciphertext, kdf_salt=salt, nonce=nonce, ciphertext=encrypted
            ),
            sender.signing_private_key,
            context,
        )

    def decrypt_message(
        self,
        recipient: MLKEMIdentity,
        envelope: BaselineEnvelope,
        *,
        expected_sender: MLKEMIdentity,
        conversation_id: str,
    ) -> bytes:
        context = conversation_id.encode()
        _verify_envelope(
            envelope,
            expected_sender_public_key=expected_sender.signing_public_key,
            context=context,
        )
        shared = self.backend.decapsulate(recipient.private_key, envelope.mlkem_ciphertext)
        key = _derive(
            shared,
            envelope.kdf_salt,
            b"research-mlkem-768-only-v1\x00" + context,
        )
        return AESGCM(key).decrypt(envelope.nonce, envelope.ciphertext, context)


@dataclass(frozen=True, slots=True)
class PyNaClIdentity:
    private_key: PrivateKey
    signing_private_key: Ed25519PrivateKey
    signing_public_key: bytes


class PyNaClSealedBoxAdapter:
    """PyNaCl SealedBox (Curve25519/XSalsa20-Poly1305) plus Ed25519."""

    name = "pynacl-sealedbox-ed25519"

    def generate_identity(self) -> PyNaClIdentity:
        signer, public = _signing_key()
        return PyNaClIdentity(PrivateKey.generate(), signer, public)

    def encrypt_message(
        self,
        sender: PyNaClIdentity,
        recipient: PyNaClIdentity,
        plaintext: bytes,
        *,
        conversation_id: str,
    ) -> BaselineEnvelope:
        context = conversation_id.encode()
        encrypted = SealedBox(recipient.private_key.public_key).encrypt(plaintext)
        return _signed_envelope(
            BaselineEnvelope(ciphertext=encrypted),
            sender.signing_private_key,
            context,
        )

    def decrypt_message(
        self,
        recipient: PyNaClIdentity,
        envelope: BaselineEnvelope,
        *,
        expected_sender: PyNaClIdentity,
        conversation_id: str,
    ) -> bytes:
        context = conversation_id.encode()
        _verify_envelope(
            envelope,
            expected_sender_public_key=expected_sender.signing_public_key,
            context=context,
        )
        return SealedBox(recipient.private_key).decrypt(envelope.ciphertext)


__all__ = ["MLKEMOnlyAdapter", "PyNaClSealedBoxAdapter", "X25519OnlyAdapter"]
