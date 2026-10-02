"""NIST ML-KEM-768 backend adapters.

The protocol deliberately has no classical-only fallback.  A deployment must
provide a vetted ML-KEM-768 implementation or fail closed at startup.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Final

from cyphra.exceptions import DependencyUnavailableError, InvalidKeyMaterial

MLKEM768_PUBLIC_KEY_SIZE: Final = 1184
MLKEM768_PRIVATE_KEY_SIZE: Final = 2400
MLKEM768_CIPHERTEXT_SIZE: Final = 1088
MLKEM768_SHARED_SECRET_SIZE: Final = 32


class MLKEM768Backend(ABC):
    """Small interface consumed by ``CryptoEngine`` only."""

    algorithm = "ML-KEM-768"

    @abstractmethod
    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return ``(public_key, private_key)`` in the NIST encoding."""

    @abstractmethod
    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Return ``(ciphertext, shared_secret)``."""

    @abstractmethod
    def decapsulate(self, private_key: bytes, ciphertext: bytes) -> bytes:
        """Return the shared secret or raise for malformed input."""


class PqcryptoMLKEM768Backend(MLKEM768Backend):
    """Adapter for the audited ``pqcrypto`` ML-KEM implementation."""

    def __init__(self) -> None:
        try:
            from pqcrypto.kem import ml_kem_768
        except ImportError as exc:  # pragma: no cover - depends on deployment
            raise DependencyUnavailableError(
                "pqcrypto with ML-KEM-768 support is required; refusing to start without it"
            ) from exc
        self._kem = ml_kem_768

    def generate_keypair(self) -> tuple[bytes, bytes]:
        try:
            public_key, private_key = self._kem.keygen()
        except Exception as exc:  # vendor exceptions vary by binding
            raise InvalidKeyMaterial("ML-KEM-768 key generation failed") from exc
        self._validate_public(public_key)
        self._validate_private(private_key)
        return bytes(public_key), bytes(private_key)

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        self._validate_public(public_key)
        try:
            ciphertext, shared_secret = self._kem.encaps(public_key)
        except Exception as exc:
            raise InvalidKeyMaterial("ML-KEM-768 encapsulation failed") from exc
        if len(ciphertext) != MLKEM768_CIPHERTEXT_SIZE:
            raise InvalidKeyMaterial("ML-KEM-768 returned an invalid ciphertext")
        if len(shared_secret) != MLKEM768_SHARED_SECRET_SIZE:
            raise InvalidKeyMaterial("ML-KEM-768 returned an invalid shared secret")
        return bytes(ciphertext), bytes(shared_secret)

    def decapsulate(self, private_key: bytes, ciphertext: bytes) -> bytes:
        self._validate_private(private_key)
        if len(ciphertext) != MLKEM768_CIPHERTEXT_SIZE:
            raise InvalidKeyMaterial("invalid ML-KEM-768 ciphertext length")
        try:
            shared_secret = self._kem.decaps(private_key, ciphertext)
        except Exception as exc:
            raise InvalidKeyMaterial("ML-KEM-768 decapsulation failed") from exc
        if len(shared_secret) != MLKEM768_SHARED_SECRET_SIZE:
            raise InvalidKeyMaterial("ML-KEM-768 returned an invalid shared secret")
        return bytes(shared_secret)

    @staticmethod
    def _validate_public(public_key: bytes) -> None:
        if not isinstance(public_key, bytes) or len(public_key) != MLKEM768_PUBLIC_KEY_SIZE:
            raise InvalidKeyMaterial("ML-KEM-768 public key must be 1184 bytes")

    @staticmethod
    def _validate_private(private_key: bytes) -> None:
        if not isinstance(private_key, bytes) or len(private_key) != MLKEM768_PRIVATE_KEY_SIZE:
            raise InvalidKeyMaterial("ML-KEM-768 private key must be 2400 bytes")


def default_mlkem_backend() -> MLKEM768Backend:
    """Construct the mandatory ML-KEM-768 implementation."""

    return PqcryptoMLKEM768Backend()

