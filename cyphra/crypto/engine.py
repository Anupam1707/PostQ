"""The isolated cryptographic execution matrix.

``CryptoEngine`` has no dependency on WebSockets, SQLCipher, or application
transport.  It owns identity creation, hybrid key agreement, authenticated
encryption, and signature verification.  This makes the security boundary
testable and prevents networking code from ever needing to handle plaintext.
"""

from __future__ import annotations

import hashlib
import os
import struct
import time
import uuid
from collections.abc import Callable
from dataclasses import replace

from cryptography.exceptions import InvalidSignature, InvalidTag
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

from cyphra.constants import (
    HYBRID_SUITE,
    KDF_SALT_BYTES,
    MAX_MESSAGE_BYTES,
    MESSAGE_KEY_BYTES,
    NONCE_BYTES,
    PROTOCOL_VERSION,
)
from cyphra.crypto.backend import MLKEM768Backend, default_mlkem_backend
from cyphra.exceptions import (
    EnvelopeError,
    InvalidKeyMaterial,
    MessageAuthenticationError,
    ReplayDetectedError,
    SignatureVerificationError,
)
from cyphra.models import (
    EncryptedEnvelope,
    PreKeyBundle,
    PrivateIdentityMaterial,
    canonical_json,
)

_IDENTITY_DOMAIN = b"Cyphra identity fingerprint v1\x00"
_KEY_DOMAIN = b"Cyphra pre-key identifier v1\x00"
_KDF_DOMAIN = b"Cyphra hybrid X25519 + ML-KEM-768 v1\x00"


def _raw_public(key: X25519PublicKey | Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _raw_private(key: X25519PrivateKey | Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _length_prefix(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


class CryptoEngine:
    """Perform all client-side cryptographic operations.

    The default construction uses ML-KEM-768 and refuses to operate if the
    primitive is unavailable.  ``clock`` is injectable for deterministic
    protocol tests; normal applications should use the default system clock.
    """

    def __init__(
        self,
        mlkem_backend: MLKEM768Backend | None = None,
        *,
        clock: Callable[[], float] | None = None,
        max_message_age_seconds: int = 7 * 24 * 60 * 60,
        max_future_skew_seconds: int = 5 * 60,
    ) -> None:
        if max_message_age_seconds < 0 or max_future_skew_seconds < 0:
            raise ValueError("message replay-window values must be non-negative")
        self._mlkem = mlkem_backend or default_mlkem_backend()
        self._clock = clock or time.time
        self._max_message_age_seconds = max_message_age_seconds
        self._max_future_skew_seconds = max_future_skew_seconds

    @staticmethod
    def identity_fingerprint(bundle: PreKeyBundle) -> str:
        """Return the human-shareable fingerprint for out-of-band verification."""

        return f"sha256:{hashlib.sha256(bundle.to_bytes()).hexdigest()}"

    @staticmethod
    def _identity_id(x25519_public: bytes, mlkem_public: bytes, signing_public: bytes) -> str:
        digest = hashlib.sha256(
            _IDENTITY_DOMAIN
            + _length_prefix(x25519_public)
            + _length_prefix(mlkem_public)
            + _length_prefix(signing_public)
        )
        return digest.hexdigest()

    @staticmethod
    def _key_id(mlkem_public: bytes) -> str:
        return hashlib.sha256(_KEY_DOMAIN + mlkem_public).hexdigest()[:32]

    def generate_identity(self) -> PrivateIdentityMaterial:
        """Generate a signing key, X25519 static key, and ML-KEM-768 keypair."""

        x25519_private = X25519PrivateKey.generate()
        signing_private = Ed25519PrivateKey.generate()
        mlkem_public, mlkem_private = self._mlkem.generate_keypair()
        x25519_public = _raw_public(x25519_private.public_key())
        signing_public = _raw_public(signing_private.public_key())
        identity_id = self._identity_id(x25519_public, mlkem_public, signing_public)
        key_id = self._key_id(mlkem_public)
        unsigned = {
            "version": PROTOCOL_VERSION,
            "identity_id": identity_id,
            "key_id": key_id,
            "x25519_public_key": self._b64(x25519_public),
            "mlkem_public_key": self._b64(mlkem_public),
            "signing_public_key": self._b64(signing_public),
        }
        signature = signing_private.sign(canonical_json(unsigned))
        bundle = PreKeyBundle(
            identity_id=identity_id,
            key_id=key_id,
            x25519_public_key=x25519_public,
            mlkem_public_key=mlkem_public,
            signing_public_key=signing_public,
            signature=signature,
        )
        material = PrivateIdentityMaterial(
            identity_id=identity_id,
            key_id=key_id,
            x25519_private_key=_raw_private(x25519_private),
            mlkem_private_key=mlkem_private,
            signing_private_key=_raw_private(signing_private),
            bundle=bundle,
        )
        self.validate_identity(material)
        return material

    def validate_identity(self, material: PrivateIdentityMaterial) -> None:
        """Validate private/public bindings before a key is used."""

        try:
            x_private = X25519PrivateKey.from_private_bytes(material.x25519_private_key)
            signing_private = Ed25519PrivateKey.from_private_bytes(material.signing_private_key)
        except (TypeError, ValueError) as exc:
            raise InvalidKeyMaterial("invalid identity private key") from exc
        x_public = _raw_public(x_private.public_key())
        signing_public = _raw_public(signing_private.public_key())
        bundle = material.bundle
        if material.identity_id != bundle.identity_id or material.key_id != bundle.key_id:
            raise InvalidKeyMaterial("identity identifiers do not match the public bundle")
        if x_public != bundle.x25519_public_key or signing_public != bundle.signing_public_key:
            raise InvalidKeyMaterial("private and public identity keys do not match")
        if (
            self._identity_id(x_public, bundle.mlkem_public_key, signing_public)
            != bundle.identity_id
        ):
            raise InvalidKeyMaterial("identity fingerprint does not match public keys")
        if self._key_id(bundle.mlkem_public_key) != bundle.key_id:
            raise InvalidKeyMaterial("pre-key identifier does not match ML-KEM public key")
        self.verify_bundle(bundle)
        if len(material.mlkem_private_key) != 2400:
            raise InvalidKeyMaterial("invalid ML-KEM-768 private key")

    def verify_bundle(self, bundle: PreKeyBundle) -> None:
        """Verify the signed bundle and its self-consistent fingerprints."""

        self._validate_x25519_public_key(bundle.x25519_public_key, "bundle X25519 public key")
        expected_identity = self._identity_id(
            bundle.x25519_public_key,
            bundle.mlkem_public_key,
            bundle.signing_public_key,
        )
        if expected_identity != bundle.identity_id:
            raise SignatureVerificationError("pre-key bundle identity fingerprint mismatch")
        if self._key_id(bundle.mlkem_public_key) != bundle.key_id:
            raise SignatureVerificationError("pre-key bundle key identifier mismatch")
        try:
            Ed25519PublicKey.from_public_bytes(bundle.signing_public_key).verify(
                bundle.signature,
                canonical_json(bundle.unsigned_dict()),
            )
        except (InvalidSignature, ValueError) as exc:
            raise SignatureVerificationError("pre-key bundle signature is invalid") from exc

    def encrypt_message(
        self,
        sender: PrivateIdentityMaterial,
        recipient: PreKeyBundle,
        plaintext: bytes,
        *,
        conversation_id: str,
        message_id: str | None = None,
        created_at_ms: int | None = None,
    ) -> EncryptedEnvelope:
        """Create one hybrid-encrypted message envelope.

        Each message uses a fresh X25519 ephemeral key and fresh ML-KEM
        encapsulation.  The AES-256-GCM key is derived from *both* shared
        secrets; neither algorithm is an optional fallback.
        """

        self.validate_identity(sender)
        self.verify_bundle(recipient)
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes")
        if not plaintext or len(plaintext) > MAX_MESSAGE_BYTES:
            raise EnvelopeError("plaintext must be between 1 byte and 1 MiB")
        if not conversation_id or len(conversation_id) > 256:
            raise EnvelopeError("invalid conversation identifier")
        message_id = message_id or uuid.uuid4().hex
        created_at_ms = created_at_ms if created_at_ms is not None else int(self._clock() * 1000)
        if created_at_ms < 0:
            raise EnvelopeError("invalid creation timestamp")

        ephemeral_private = X25519PrivateKey.generate()
        ephemeral_public = _raw_public(ephemeral_private.public_key())
        try:
            x_shared = ephemeral_private.exchange(
                X25519PublicKey.from_public_bytes(recipient.x25519_public_key)
            )
        except (TypeError, ValueError) as exc:
            raise InvalidKeyMaterial("recipient X25519 key is invalid") from exc
        self._reject_all_zero_x25519_shared_secret(x_shared)
        mlkem_ciphertext, mlkem_shared = self._mlkem.encapsulate(recipient.mlkem_public_key)
        salt = os.urandom(KDF_SALT_BYTES)

        header = EncryptedEnvelope(
            message_id=message_id,
            conversation_id=conversation_id,
            created_at_ms=created_at_ms,
            sender_id=sender.identity_id,
            recipient_id=recipient.identity_id,
            recipient_key_id=recipient.key_id,
            sender_signing_public_key=sender.bundle.signing_public_key,
            ephemeral_x25519_public_key=ephemeral_public,
            mlkem_ciphertext=mlkem_ciphertext,
            kdf_salt=salt,
            nonce=os.urandom(NONCE_BYTES),
            ciphertext=b"",
            signature=b"",
        )
        key = self._derive_message_key(
            x_shared,
            mlkem_shared,
            header.kdf_salt,
            version=header.version,
            suite=header.suite,
            ephemeral_x25519_public_key=header.ephemeral_x25519_public_key,
            mlkem_ciphertext=header.mlkem_ciphertext,
            recipient_x25519_public_key=recipient.x25519_public_key,
            recipient_mlkem_public_key=recipient.mlkem_public_key,
            sender_id=header.sender_id,
            recipient_id=header.recipient_id,
            conversation_id=header.conversation_id,
        )
        ciphertext = AESGCM(key).encrypt(header.nonce, plaintext, canonical_json(header.aad_dict()))
        encrypted_header = replace(header, ciphertext=ciphertext)
        unsigned = encrypted_header.unsigned_dict()
        signing_private = Ed25519PrivateKey.from_private_bytes(sender.signing_private_key)
        signature = signing_private.sign(canonical_json(unsigned))
        return replace(encrypted_header, signature=signature)

    def decrypt_message(
        self,
        recipient: PrivateIdentityMaterial,
        envelope: EncryptedEnvelope,
        *,
        expected_sender: PreKeyBundle,
    ) -> bytes:
        """Verify, derive, and decrypt an envelope in memory only."""

        self.validate_identity(recipient)
        self._validate_envelope_for_decryption(envelope)
        if envelope.recipient_id != recipient.identity_id:
            raise EnvelopeError("envelope is addressed to another identity")
        if envelope.recipient_key_id != recipient.key_id:
            raise EnvelopeError("recipient key has been rotated or is unavailable")
        if len(envelope.ciphertext) > MAX_MESSAGE_BYTES + 16:
            raise EnvelopeError("ciphertext exceeds the configured message limit")
        self._validate_timestamp(envelope.created_at_ms)

        self.verify_bundle(expected_sender)
        if expected_sender.identity_id != envelope.sender_id:
            raise SignatureVerificationError("sender bundle identity mismatch")
        if expected_sender.signing_public_key != envelope.sender_signing_public_key:
            raise SignatureVerificationError("sender signing key is not trusted")
        try:
            signing_public = Ed25519PublicKey.from_public_bytes(envelope.sender_signing_public_key)
            signing_public.verify(envelope.signature, canonical_json(envelope.unsigned_dict()))
        except (InvalidSignature, ValueError) as exc:
            raise SignatureVerificationError("envelope signature is invalid") from exc

        try:
            recipient_x_private = X25519PrivateKey.from_private_bytes(recipient.x25519_private_key)
            x_shared = recipient_x_private.exchange(
                X25519PublicKey.from_public_bytes(envelope.ephemeral_x25519_public_key)
            )
        except (TypeError, ValueError) as exc:
            raise InvalidKeyMaterial("envelope X25519 key is invalid") from exc
        self._reject_all_zero_x25519_shared_secret(x_shared)
        mlkem_shared = self._mlkem.decapsulate(
            recipient.mlkem_private_key,
            envelope.mlkem_ciphertext,
        )
        key = self._derive_message_key(
            x_shared,
            mlkem_shared,
            envelope.kdf_salt,
            version=envelope.version,
            suite=envelope.suite,
            ephemeral_x25519_public_key=envelope.ephemeral_x25519_public_key,
            mlkem_ciphertext=envelope.mlkem_ciphertext,
            recipient_x25519_public_key=recipient.bundle.x25519_public_key,
            recipient_mlkem_public_key=recipient.bundle.mlkem_public_key,
            sender_id=envelope.sender_id,
            recipient_id=envelope.recipient_id,
            conversation_id=envelope.conversation_id,
        )
        try:
            return AESGCM(key).decrypt(
                envelope.nonce,
                envelope.ciphertext,
                canonical_json(envelope.aad_dict()),
            )
        except InvalidTag as exc:
            raise MessageAuthenticationError("message authentication failed") from exc

    def _validate_timestamp(self, created_at_ms: int) -> None:
        now = self._clock()
        age = now - (created_at_ms / 1000)
        if age < -self._max_future_skew_seconds or age > self._max_message_age_seconds:
            raise ReplayDetectedError("message is outside the accepted replay window")

    @staticmethod
    def _derive_message_key(
        x_shared: bytes,
        mlkem_shared: bytes,
        salt: bytes,
        *,
        version: int,
        suite: str,
        ephemeral_x25519_public_key: bytes,
        mlkem_ciphertext: bytes,
        recipient_x25519_public_key: bytes,
        recipient_mlkem_public_key: bytes,
        sender_id: str,
        recipient_id: str,
        conversation_id: str,
    ) -> bytes:
        if len(x_shared) != 32 or len(mlkem_shared) != 32 or len(salt) != KDF_SALT_BYTES:
            raise InvalidKeyMaterial("invalid hybrid shared-secret material")
        try:
            version_bytes = struct.pack(">I", version)
        except (struct.error, TypeError) as exc:
            raise InvalidKeyMaterial("invalid protocol version for KDF transcript") from exc
        if not isinstance(suite, str):
            raise InvalidKeyMaterial("invalid cipher suite for KDF transcript")
        transcript_fields = (
            version_bytes,
            suite.encode("utf-8"),
            ephemeral_x25519_public_key,
            mlkem_ciphertext,
            recipient_x25519_public_key,
            recipient_mlkem_public_key,
            sender_id.encode("utf-8"),
            recipient_id.encode("utf-8"),
            conversation_id.encode("utf-8"),
        )
        ikm = _KDF_DOMAIN + _length_prefix(x_shared) + _length_prefix(mlkem_shared)
        info = _KDF_DOMAIN + b"".join(_length_prefix(value) for value in transcript_fields)
        return HKDF(
            algorithm=hashes.SHA384(),
            length=MESSAGE_KEY_BYTES,
            salt=salt,
            info=info,
        ).derive(ikm)

    @staticmethod
    def _reject_all_zero_x25519_shared_secret(shared_secret: bytes) -> None:
        if len(shared_secret) != 32 or not any(shared_secret):
            raise InvalidKeyMaterial("X25519 produced an all-zero shared secret")

    @staticmethod
    def _validate_x25519_public_key(public_key: bytes, label: str) -> None:
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise InvalidKeyMaterial(f"{label} must be 32 bytes")
        # X25519 encodes the u-coordinate as little-endian. Require the
        # canonical field encoding instead of relying on backend masking.
        if int.from_bytes(public_key, "little") >= (2**255 - 19):
            raise InvalidKeyMaterial(f"{label} is non-canonical")

    @staticmethod
    def _validate_envelope_for_decryption(envelope: EncryptedEnvelope) -> None:
        if envelope.version != PROTOCOL_VERSION or envelope.suite != HYBRID_SUITE:
            raise EnvelopeError("unsupported encrypted envelope suite")
        if len(envelope.sender_signing_public_key) != 32:
            raise EnvelopeError("invalid sender signing key")
        if len(envelope.ephemeral_x25519_public_key) != 32:
            raise EnvelopeError("invalid ephemeral X25519 key")
        CryptoEngine._validate_x25519_public_key(
            envelope.ephemeral_x25519_public_key,
            "envelope X25519 public key",
        )
        if len(envelope.mlkem_ciphertext) != 1088:
            raise EnvelopeError("invalid ML-KEM-768 ciphertext")
        if len(envelope.kdf_salt) != KDF_SALT_BYTES or len(envelope.nonce) != NONCE_BYTES:
            raise EnvelopeError("invalid KDF salt or nonce")
        if not envelope.ciphertext or len(envelope.ciphertext) > MAX_MESSAGE_BYTES + 16:
            raise EnvelopeError("invalid ciphertext size")
        if len(envelope.signature) != 64:
            raise EnvelopeError("invalid envelope signature")

    @staticmethod
    def _b64(value: bytes) -> str:
        # Avoid importing a transport/serialization implementation into the engine.
        import base64

        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
