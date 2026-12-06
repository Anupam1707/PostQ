"""Bounded key-derivation helpers used by the core toolkit.

The helpers validate sizes and own the protocol domains so application code
does not assemble HKDF inputs or Argon2id parameters by hand.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cyphra.constants import KDF_SALT_BYTES, MAX_CONTEXT_BYTES, MESSAGE_KEY_BYTES
from cyphra.exceptions import ConfigurationError, InvalidKeyMaterial

HKDF_SHA384 = hashes.SHA384()
_ARGON2_SALT_BYTES = 16
_MAX_ARGON2_MEMORY_KIB = 1024 * 1024
_MAX_ARGON2_TIME_COST = 10
_MAX_ARGON2_PARALLELISM = 16


def length_prefix(value: bytes) -> bytes:
    """Encode one binary transcript field as a four-byte BE length plus bytes."""

    if not isinstance(value, bytes):
        raise TypeError("transcript fields must be bytes")
    if len(value) > 0xFFFFFFFF:
        raise ValueError("transcript field is too large")
    return struct.pack(">I", len(value)) + value


def validate_context(context: bytes) -> bytes:
    """Validate an application domain-separation context."""

    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    if len(context) == 0 or len(context) > MAX_CONTEXT_BYTES:
        raise ConfigurationError(f"context must contain between 1 and {MAX_CONTEXT_BYTES} bytes")
    return context


def derive_hkdf_sha384(
    ikm: bytes,
    *,
    salt: bytes,
    info: bytes,
    length: int = MESSAGE_KEY_BYTES,
) -> bytes:
    """Derive a bounded key with HKDF-SHA-384."""

    if not isinstance(ikm, bytes) or not isinstance(salt, bytes) or not isinstance(info, bytes):
        raise TypeError("HKDF inputs must be bytes")
    if len(salt) != KDF_SALT_BYTES:
        raise InvalidKeyMaterial("HKDF salt must be 32 bytes")
    if length < 1 or length > 255 * HKDF_SHA384.digest_size:
        raise ValueError("invalid HKDF output length")
    return HKDF(
        algorithm=HKDF_SHA384,
        length=length,
        salt=salt,
        info=info,
    ).derive(ikm)


@dataclass(frozen=True, slots=True)
class Argon2idParams:
    """Argon2id parameters with production defaults and bounded upgrades."""

    memory_cost_kib: int = 64 * 1024
    time_cost: int = 3
    parallelism: int = 2
    hash_length: int = 32

    def validate(self) -> None:
        if not 8 * self.parallelism <= self.memory_cost_kib <= _MAX_ARGON2_MEMORY_KIB:
            raise ConfigurationError("Argon2id memory_cost_kib is outside the safe range")
        if not 1 <= self.time_cost <= _MAX_ARGON2_TIME_COST:
            raise ConfigurationError("Argon2id time_cost is outside the safe range")
        if not 1 <= self.parallelism <= _MAX_ARGON2_PARALLELISM:
            raise ConfigurationError("Argon2id parallelism is outside the safe range")
        if not 16 <= self.hash_length <= 64:
            raise ConfigurationError("Argon2id hash_length must be between 16 and 64")


DEFAULT_ARGON2ID_PARAMS = Argon2idParams()


def derive_argon2id(
    password: str | bytes,
    *,
    salt: bytes,
    params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
) -> bytes:
    """Derive a SQLCipher key from a password and explicit Argon2id settings."""

    if isinstance(password, str):
        password_bytes = password.encode("utf-8")
    elif isinstance(password, bytes):
        password_bytes = password
    else:
        raise TypeError("password must be str or bytes")
    if len(password_bytes) < 12:
        raise ConfigurationError("password must contain at least 12 bytes")
    if not isinstance(salt, bytes) or len(salt) != _ARGON2_SALT_BYTES:
        raise ConfigurationError("Argon2id salt must be 16 bytes")
    params.validate()
    return hash_secret_raw(
        secret=password_bytes,
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost_kib,
        parallelism=params.parallelism,
        hash_len=params.hash_length,
        type=Type.ID,
    )


def derive_key(
    password: str | bytes,
    *,
    salt: bytes,
    params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
) -> bytes:
    """Public password-KDF API; persist the selected parameters for upgrades."""

    return derive_argon2id(password, salt=salt, params=params)


__all__ = [
    "Argon2idParams",
    "DEFAULT_ARGON2ID_PARAMS",
    "derive_argon2id",
    "derive_key",
    "derive_hkdf_sha384",
    "length_prefix",
    "validate_context",
]
