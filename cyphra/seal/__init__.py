"""The safe, application-facing seal/open API."""

from __future__ import annotations

import binascii
import hashlib
import hmac
import os
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from cyphra.aead import AeadCiphertext
from cyphra.aead import decrypt as aead_decrypt
from cyphra.aead import encrypt as aead_encrypt
from cyphra.constants import (
    IDENTITY_ID_BYTES,
    KDF_SALT_BYTES,
    KEY_ID_BYTES,
    MAX_MESSAGE_BYTES,
    MAX_PUBLIC_BUNDLE_BYTES,
    MAX_SEALED_BOX_BYTES,
    NONCE_BYTES,
    SEAL_MAGIC,
    SEAL_PROTOCOL_VERSION,
    SEAL_SUITE,
)
from cyphra.exceptions import (
    ContextMismatchError,
    EnvelopeError,
    InvalidKeyMaterial,
    MessageAuthenticationError,
    SignatureVerificationError,
)
from cyphra.kdf import length_prefix, validate_context
from cyphra.kem import (
    HybridKEM,
    HybridKEMCiphertext,
    HybridKEMKeyPair,
    HybridKEMPrivateKey,
    HybridKEMPublicKey,
    _HybridKEMPrivateKey,
)
from cyphra.models import b64decode, b64encode, canonical_json, json_loads
from cyphra.sign import Ed25519Signer

_IDENTITY_DOMAIN = b"Cyphra seal identity v2\x00"
_KEY_DOMAIN = b"Cyphra seal key id v2\x00"
_CONTEXT_DOMAIN = b"Cyphra seal context v2\x00"
_BUNDLE_SIGN_CONTEXT = b"cyphra/sealed-bundle/v2"
_BOX_SIGN_CONTEXT = b"cyphra/sealed-box/v2"
_KEYPAIR_STORE_MAGIC = b"CYPHRA-KEYPAIR\x00"


def _identity_id(kem: HybridKEMPublicKey, signing_public_key: bytes) -> bytes:
    return hashlib.sha256(
        _IDENTITY_DOMAIN
        + length_prefix(kem.x25519_public_key)
        + length_prefix(kem.mlkem_public_key)
        + length_prefix(signing_public_key)
    ).digest()


def _key_id(mlkem_public_key: bytes) -> bytes:
    return hashlib.sha256(_KEY_DOMAIN + mlkem_public_key).digest()[:KEY_ID_BYTES]


def _context_hash(context: bytes) -> bytes:
    validate_context(context)
    return hashlib.sha256(_CONTEXT_DOMAIN + length_prefix(context)).digest()


def _b64(value: bytes) -> str:
    return b64encode(value)


def _validate_bytes(value: object, name: str, length: int | None = None) -> bytes:
    if not isinstance(value, bytes):
        raise InvalidKeyMaterial(f"{name} must be bytes")
    if length is not None and len(value) != length:
        raise InvalidKeyMaterial(f"{name} must be {length} bytes")
    return value


@dataclass(frozen=True, slots=True)
class PublicBundle:
    """Signed public hybrid-KEM and Ed25519 identity material."""

    identity_id: bytes
    key_id: bytes
    kem_public_key: HybridKEMPublicKey
    signing_public_key: bytes
    signature: bytes
    version: int = SEAL_PROTOCOL_VERSION
    suite: str = SEAL_SUITE

    def __post_init__(self) -> None:
        _validate_bytes(self.identity_id, "identity_id", IDENTITY_ID_BYTES)
        _validate_bytes(self.key_id, "key_id", KEY_ID_BYTES)
        _validate_bytes(self.signing_public_key, "signing_public_key", 32)
        _validate_bytes(self.signature, "signature", 64)
        if self.version != SEAL_PROTOCOL_VERSION or self.suite != SEAL_SUITE:
            raise InvalidKeyMaterial("unsupported public bundle version or suite")

    @property
    def fingerprint(self) -> str:
        return f"sha256:{hashlib.sha256(self.to_bytes()).hexdigest()}"

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "suite": self.suite,
            "identity_id": _b64(self.identity_id),
            "key_id": _b64(self.key_id),
            "x25519_public_key": _b64(self.kem_public_key.x25519_public_key),
            "mlkem_public_key": _b64(self.kem_public_key.mlkem_public_key),
            "signing_public_key": _b64(self.signing_public_key),
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned_dict(), "signature": _b64(self.signature)}

    def to_bytes(self) -> bytes:
        return canonical_json(self.to_dict())

    def verify(self) -> None:
        expected_identity = _identity_id(self.kem_public_key, self.signing_public_key)
        if expected_identity != self.identity_id:
            raise SignatureVerificationError("public bundle identity mismatch")
        if _key_id(self.kem_public_key.mlkem_public_key) != self.key_id:
            raise SignatureVerificationError("public bundle key identifier mismatch")
        Ed25519Signer.verify(
            self.signing_public_key,
            canonical_json(self.unsigned_dict()),
            self.signature,
            context=_BUNDLE_SIGN_CONTEXT,
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> PublicBundle:
        if not isinstance(value, Mapping):
            raise InvalidKeyMaterial("public bundle must be a JSON object")
        try:
            kem_public = HybridKEMPublicKey(
                b64decode(value["x25519_public_key"]),
                b64decode(value["mlkem_public_key"]),
            )
            result = cls(
                identity_id=b64decode(value["identity_id"]),
                key_id=b64decode(value["key_id"]),
                kem_public_key=kem_public,
                signing_public_key=b64decode(value["signing_public_key"]),
                signature=b64decode(value["signature"]),
                version=value["version"],
                suite=value["suite"],
            )
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise InvalidKeyMaterial("invalid public bundle") from exc
        result.verify()
        return result

    @classmethod
    def from_bytes(cls, value: bytes) -> PublicBundle:
        if not isinstance(value, bytes) or len(value) > MAX_PUBLIC_BUNDLE_BYTES:
            raise InvalidKeyMaterial("public bundle is too large or not bytes")
        try:
            return cls.from_dict(json_loads(value))
        except (ValueError, TypeError) as exc:
            raise InvalidKeyMaterial("invalid public bundle encoding") from exc


class KeyPair:
    """Private hybrid-KEM and signer material with a redacted representation."""

    def __init__(self, kem: HybridKEMKeyPair, signer: Ed25519Signer) -> None:
        self._kem = kem
        self._signer = signer
        self._bundle: PublicBundle | None = None

    @property
    def kem_private_key(self) -> HybridKEMPrivateKey:
        return self._kem.private_key

    @property
    def signer(self) -> Ed25519Signer:
        return self._signer

    def public_bundle(self) -> PublicBundle:
        if self._bundle is None:
            kem_public = self._kem.public_key
            identity_id = _identity_id(kem_public, self._signer.public_key)
            unsigned = {
                "version": SEAL_PROTOCOL_VERSION,
                "suite": SEAL_SUITE,
                "identity_id": _b64(identity_id),
                "key_id": _b64(_key_id(kem_public.mlkem_public_key)),
                "x25519_public_key": _b64(kem_public.x25519_public_key),
                "mlkem_public_key": _b64(kem_public.mlkem_public_key),
                "signing_public_key": _b64(self._signer.public_key),
            }
            signature = self._signer.sign(
                canonical_json(unsigned),
                context=_BUNDLE_SIGN_CONTEXT,
            )
            self._bundle = PublicBundle(
                identity_id=identity_id,
                key_id=_key_id(kem_public.mlkem_public_key),
                kem_public_key=kem_public,
                signing_public_key=self._signer.public_key,
                signature=signature,
            )
        return self._bundle

    def _to_store_bytes(self) -> bytes:
        x_private, mlkem_private = self._kem.private_key.private_bytes()
        fields = (
            x_private,
            mlkem_private,
            self._signer.private_bytes(),
            self.public_bundle().to_bytes(),
        )
        return _KEYPAIR_STORE_MAGIC + b"".join(length_prefix(field) for field in fields)

    @classmethod
    def _from_store_bytes(cls, value: bytes) -> KeyPair:
        if not isinstance(value, bytes) or not value.startswith(_KEYPAIR_STORE_MAGIC):
            raise InvalidKeyMaterial("invalid stored Cyphra keypair")
        offset = len(_KEYPAIR_STORE_MAGIC)
        fields: list[bytes] = []
        for maximum in (32, 2400, 32, MAX_PUBLIC_BUNDLE_BYTES):
            if offset + 4 > len(value):
                raise InvalidKeyMaterial("truncated stored Cyphra keypair")
            field_length = struct.unpack_from(">I", value, offset)[0]
            offset += 4
            if field_length > maximum or offset + field_length > len(value):
                raise InvalidKeyMaterial("invalid stored Cyphra keypair field")
            fields.append(value[offset : offset + field_length])
            offset += field_length
        if offset != len(value):
            raise InvalidKeyMaterial("trailing bytes in stored Cyphra keypair")
        x_private, mlkem_private, signing_private, bundle_bytes = fields
        if (len(x_private), len(mlkem_private), len(signing_private)) != (32, 2400, 32):
            raise InvalidKeyMaterial("stored Cyphra private key has invalid length")
        bundle = PublicBundle.from_bytes(bundle_bytes)
        x_public = (
            X25519PrivateKey.from_private_bytes(x_private)
            .public_key()
            .public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        )
        signer = Ed25519Signer.from_private_bytes(signing_private)
        if x_public != bundle.kem_public_key.x25519_public_key:
            raise InvalidKeyMaterial("stored X25519 private key does not match its bundle")
        if signer.public_key != bundle.signing_public_key:
            raise InvalidKeyMaterial("stored signing private key does not match its bundle")
        backend = HybridKEM()._backend
        challenge, expected_secret = backend.encapsulate(bundle.kem_public_key.mlkem_public_key)
        actual_secret = backend.decapsulate(mlkem_private, challenge)
        if not hmac.compare_digest(expected_secret, actual_secret):
            raise InvalidKeyMaterial("stored ML-KEM private key does not match its bundle")
        private = _HybridKEMPrivateKey(x_private, mlkem_private, bundle.kem_public_key)
        result = cls(HybridKEMKeyPair(private, bundle.kem_public_key), signer)
        result._bundle = bundle
        return result

    def __repr__(self) -> str:
        return "KeyPair(<redacted>)"


def generate_keypair() -> KeyPair:
    """Generate all private material required by :func:`seal` and :func:`open`."""

    kem = HybridKEM().generate_keypair()
    return KeyPair(kem, Ed25519Signer.generate())


_WIRE_FIELDS = (
    "suite",
    "message_id",
    "sender_identity_id",
    "recipient_identity_id",
    "recipient_key_id",
    "context_hash",
    "sender_signing_public_key",
    "ephemeral_x25519_public_key",
    "mlkem_ciphertext",
    "kdf_salt",
    "nonce",
    "ciphertext",
    "signature",
)


@dataclass(frozen=True, slots=True)
class SealedBox:
    """Versioned length-prefixed sealed-box wire value."""

    suite: str
    message_id: bytes
    sender_identity_id: bytes
    recipient_identity_id: bytes
    recipient_key_id: bytes
    context_hash: bytes
    sender_signing_public_key: bytes
    ephemeral_x25519_public_key: bytes
    mlkem_ciphertext: bytes
    kdf_salt: bytes
    nonce: bytes
    ciphertext: bytes
    signature: bytes
    version: int = SEAL_PROTOCOL_VERSION

    def __post_init__(self) -> None:
        if self.version != SEAL_PROTOCOL_VERSION or self.suite != SEAL_SUITE:
            raise EnvelopeError("unsupported sealed-box version or suite")
        lengths = {
            "message_id": (16,),
            "sender_identity_id": (0, IDENTITY_ID_BYTES),
            "recipient_identity_id": (IDENTITY_ID_BYTES,),
            "recipient_key_id": (KEY_ID_BYTES,),
            "context_hash": (32,),
            "sender_signing_public_key": (0, 32),
            "ephemeral_x25519_public_key": (32,),
            "mlkem_ciphertext": (1088,),
            "kdf_salt": (KDF_SALT_BYTES,),
            "nonce": (NONCE_BYTES,),
            "signature": (0, 64),
        }
        for name, valid_lengths in lengths.items():
            value = getattr(self, name)
            if not isinstance(value, bytes) or len(value) not in valid_lengths:
                raise EnvelopeError(f"invalid sealed-box field: {name}")
        if not 1 <= len(self.ciphertext) <= MAX_MESSAGE_BYTES + 16:
            raise EnvelopeError("invalid sealed-box ciphertext size")
        if bool(self.sender_identity_id) != bool(self.sender_signing_public_key):
            raise EnvelopeError("sender identity and signing key must appear together")

    def _serialize(
        self,
        *,
        include_nonce: bool = True,
        include_ciphertext: bool,
        include_signature: bool,
    ) -> bytes:
        values = [
            self.suite.encode("utf-8"),
            self.message_id,
            self.sender_identity_id,
            self.recipient_identity_id,
            self.recipient_key_id,
            self.context_hash,
            self.sender_signing_public_key,
            self.ephemeral_x25519_public_key,
            self.mlkem_ciphertext,
            self.kdf_salt,
        ]
        if include_nonce:
            values.append(self.nonce)
        if include_ciphertext:
            values.append(self.ciphertext)
        if include_signature:
            values.append(self.signature)
        return (
            SEAL_MAGIC
            + struct.pack(">H", self.version)
            + b"".join(length_prefix(value) for value in values)
        )

    def aad_bytes(self) -> bytes:
        """Return the authenticated header; nonce is authenticated by AES-GCM itself."""

        return self._serialize(
            include_nonce=False,
            include_ciphertext=False,
            include_signature=False,
        )

    def unsigned_bytes(self) -> bytes:
        return self._serialize(include_ciphertext=True, include_signature=False)

    def to_bytes(self) -> bytes:
        return self._serialize(include_ciphertext=True, include_signature=True)

    def __repr__(self) -> str:
        return "SealedBox(<payload redacted>)"

    @classmethod
    def from_bytes(cls, value: bytes) -> SealedBox:
        if not isinstance(value, bytes) or len(value) > MAX_SEALED_BOX_BYTES:
            raise EnvelopeError("sealed box is too large or not bytes")
        if not value.startswith(SEAL_MAGIC) or len(value) < len(SEAL_MAGIC) + 2:
            raise EnvelopeError("invalid sealed-box magic")
        offset = len(SEAL_MAGIC)
        try:
            version = struct.unpack_from(">H", value, offset)[0]
            offset += 2
            decoded: dict[str, bytes] = {}
            for field in _WIRE_FIELDS:
                if offset + 4 > len(value):
                    raise EnvelopeError("truncated sealed-box field length")
                field_length = struct.unpack_from(">I", value, offset)[0]
                offset += 4
                if field_length > MAX_SEALED_BOX_BYTES or offset + field_length > len(value):
                    raise EnvelopeError("invalid sealed-box field length")
                decoded[field] = value[offset : offset + field_length]
                offset += field_length
            if offset != len(value):
                raise EnvelopeError("trailing bytes after sealed box")
            suite = decoded.pop("suite").decode("utf-8")
            decoded.pop("ciphertext", None)
            decoded.pop("signature", None)
            result = cls(
                version=version,
                suite=suite,
                message_id=decoded["message_id"],
                sender_identity_id=decoded["sender_identity_id"],
                recipient_identity_id=decoded["recipient_identity_id"],
                recipient_key_id=decoded["recipient_key_id"],
                context_hash=decoded["context_hash"],
                sender_signing_public_key=value_field(
                    value, _WIRE_FIELDS, "sender_signing_public_key"
                ),
                ephemeral_x25519_public_key=value_field(
                    value, _WIRE_FIELDS, "ephemeral_x25519_public_key"
                ),
                mlkem_ciphertext=value_field(value, _WIRE_FIELDS, "mlkem_ciphertext"),
                kdf_salt=value_field(value, _WIRE_FIELDS, "kdf_salt"),
                nonce=value_field(value, _WIRE_FIELDS, "nonce"),
                ciphertext=value_field(value, _WIRE_FIELDS, "ciphertext"),
                signature=value_field(value, _WIRE_FIELDS, "signature"),
            )
            if bool(result.sender_identity_id) != bool(result.signature):
                raise EnvelopeError("sender identity and signature must appear together")
            return result
        except (UnicodeDecodeError, KeyError, struct.error, ValueError) as exc:
            if isinstance(exc, EnvelopeError):
                raise
            raise EnvelopeError("invalid sealed-box encoding") from exc


def value_field(value: bytes, fields: tuple[str, ...], wanted: str) -> bytes:
    """Extract a parsed field without exposing parser state as public API."""

    offset = len(SEAL_MAGIC) + 2
    for field in fields:
        if offset + 4 > len(value):
            raise EnvelopeError("truncated sealed-box field")
        field_length = struct.unpack_from(">I", value, offset)[0]
        offset += 4
        if offset + field_length > len(value):
            raise EnvelopeError("invalid sealed-box field")
        current = value[offset : offset + field_length]
        offset += field_length
        if field == wanted:
            return current
    raise EnvelopeError("missing sealed-box field")


def _check_context(box: SealedBox, context: bytes) -> None:
    if box.context_hash != _context_hash(context):
        raise ContextMismatchError("sealed box context does not match")


def _capsule(box: SealedBox) -> HybridKEMCiphertext:
    return HybridKEMCiphertext(
        box.ephemeral_x25519_public_key,
        box.mlkem_ciphertext,
        box.kdf_salt,
    )


def _decrypt_box(
    box: SealedBox,
    *,
    recipient: KeyPair,
    context: bytes,
    sender_id: bytes,
) -> bytes:
    key = HybridKEM().decapsulate(
        recipient.kem_private_key,
        _capsule(box),
        context=context,
        sender_id=sender_id,
        recipient_id=box.recipient_identity_id,
    )
    try:
        return aead_decrypt(key, AeadCiphertext(box.nonce, box.ciphertext), aad=box.aad_bytes())
    except (MessageAuthenticationError, InvalidKeyMaterial) as exc:
        raise MessageAuthenticationError("sealed-box authentication failed") from exc


def _seal(
    plaintext: bytes,
    *,
    recipient: PublicBundle,
    sender: KeyPair | None,
    context: bytes,
) -> bytes:

    validate_context(context)
    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")
    if not 1 <= len(plaintext) <= MAX_MESSAGE_BYTES:
        raise EnvelopeError("plaintext is outside the configured message limit")
    if not isinstance(recipient, PublicBundle):
        raise InvalidKeyMaterial("recipient must be a PublicBundle")
    recipient.verify()
    sender_bundle = sender.public_bundle() if sender is not None else None
    sender_id = sender_bundle.identity_id if sender_bundle is not None else b""
    capsule, key = HybridKEM().encapsulate(
        recipient.kem_public_key,
        context=context,
        sender_id=sender_id,
        recipient_id=recipient.identity_id,
    )
    template = SealedBox(
        suite=SEAL_SUITE,
        message_id=os.urandom(16),
        sender_identity_id=sender_id,
        recipient_identity_id=recipient.identity_id,
        recipient_key_id=recipient.key_id,
        context_hash=_context_hash(context),
        sender_signing_public_key=(sender_bundle.signing_public_key if sender_bundle else b""),
        ephemeral_x25519_public_key=capsule.ephemeral_x25519_public_key,
        mlkem_ciphertext=capsule.mlkem_ciphertext,
        kdf_salt=capsule.kdf_salt,
        nonce=b"0" * NONCE_BYTES,
        ciphertext=b"x",
        signature=b"",
    )
    encrypted = aead_encrypt(key, plaintext, aad=template.aad_bytes())
    unsigned = SealedBox(
        suite=SEAL_SUITE,
        message_id=template.message_id,
        sender_identity_id=sender_id,
        recipient_identity_id=recipient.identity_id,
        recipient_key_id=recipient.key_id,
        context_hash=template.context_hash,
        sender_signing_public_key=template.sender_signing_public_key,
        ephemeral_x25519_public_key=capsule.ephemeral_x25519_public_key,
        mlkem_ciphertext=capsule.mlkem_ciphertext,
        kdf_salt=capsule.kdf_salt,
        nonce=encrypted.nonce,
        ciphertext=encrypted.ciphertext,
        signature=b"",
    )
    signature = (
        sender.signer.sign(unsigned.unsigned_bytes(), context=_BOX_SIGN_CONTEXT)
        if sender is not None
        else b""
    )
    return SealedBox(
        suite=SEAL_SUITE,
        message_id=unsigned.message_id,
        sender_identity_id=unsigned.sender_identity_id,
        recipient_identity_id=unsigned.recipient_identity_id,
        recipient_key_id=unsigned.recipient_key_id,
        context_hash=unsigned.context_hash,
        sender_signing_public_key=unsigned.sender_signing_public_key,
        ephemeral_x25519_public_key=unsigned.ephemeral_x25519_public_key,
        mlkem_ciphertext=unsigned.mlkem_ciphertext,
        kdf_salt=unsigned.kdf_salt,
        nonce=unsigned.nonce,
        ciphertext=unsigned.ciphertext,
        signature=signature,
    ).to_bytes()


def seal(
    plaintext: bytes,
    *,
    recipient: PublicBundle,
    sender: KeyPair,
    context: bytes,
) -> bytes:
    """Seal plaintext with a required, cryptographically authenticated sender."""

    if not isinstance(sender, KeyPair):
        raise InvalidKeyMaterial("signed sealing requires a KeyPair sender")
    return _seal(plaintext, recipient=recipient, sender=sender, context=context)


def seal_anonymous(plaintext: bytes, *, recipient: PublicBundle, context: bytes) -> bytes:
    """Seal without sender authentication for explicitly anonymous flows."""

    return _seal(plaintext, recipient=recipient, sender=None, context=context)


def open(
    box: bytes,
    *,
    recipient: KeyPair,
    expected_sender: PublicBundle,
    context: bytes,
) -> bytes:
    """Open a signed sealed box with an explicitly trusted sender bundle."""

    if not isinstance(recipient, KeyPair) or not isinstance(expected_sender, PublicBundle):
        raise InvalidKeyMaterial("recipient and expected_sender have invalid types")
    parsed = SealedBox.from_bytes(box)
    _check_context(parsed, context)
    expected_sender.verify()
    if parsed.sender_identity_id != expected_sender.identity_id:
        raise SignatureVerificationError("sealed-box sender identity mismatch")
    if parsed.sender_signing_public_key != expected_sender.signing_public_key:
        raise SignatureVerificationError("sealed-box sender signing key mismatch")
    Ed25519Signer.verify(
        parsed.sender_signing_public_key,
        parsed.unsigned_bytes(),
        parsed.signature,
        context=_BOX_SIGN_CONTEXT,
    )
    bundle = recipient.public_bundle()
    if (
        parsed.recipient_identity_id != bundle.identity_id
        or parsed.recipient_key_id != bundle.key_id
    ):
        raise EnvelopeError("sealed box is addressed to another recipient key")
    return _decrypt_box(
        parsed, recipient=recipient, context=context, sender_id=parsed.sender_identity_id
    )


def open_anonymous(box: bytes, *, recipient: KeyPair, context: bytes) -> bytes:
    """Open a box without authenticating its sender; use only for explicit weaker flows."""

    if not isinstance(recipient, KeyPair):
        raise InvalidKeyMaterial("recipient has an invalid type")
    parsed = SealedBox.from_bytes(box)
    _check_context(parsed, context)
    bundle = recipient.public_bundle()
    if (
        parsed.recipient_identity_id != bundle.identity_id
        or parsed.recipient_key_id != bundle.key_id
    ):
        raise EnvelopeError("sealed box is addressed to another recipient key")
    if parsed.signature:
        Ed25519Signer.verify(
            parsed.sender_signing_public_key,
            parsed.unsigned_bytes(),
            parsed.signature,
            context=_BOX_SIGN_CONTEXT,
        )
    return _decrypt_box(
        parsed, recipient=recipient, context=context, sender_id=parsed.sender_identity_id
    )


__all__ = [
    "KeyPair",
    "PublicBundle",
    "SealedBox",
    "generate_keypair",
    "open",
    "open_anonymous",
    "seal",
    "seal_anonymous",
]
