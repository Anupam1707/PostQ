"""Deprecated compatibility import for the former ``CryptoEngine`` boundary."""

import warnings

from cyphra.crypto.engine import CryptoEngine

warnings.warn(
    "cyphra.crypto_engine is deprecated; use cyphra.generate_keypair/seal/open",
    DeprecationWarning,
    stacklevel=2,
)

__all__ = ["CryptoEngine"]
