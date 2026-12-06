"""Deprecated compatibility path for the SQLCipher store."""

import warnings

from cyphra.store.database import DatabaseManager

warnings.warn(
    "cyphra.storage.database is deprecated; use cyphra.store.DatabaseManager",
    DeprecationWarning,
    stacklevel=2,
)

__all__ = ["DatabaseManager"]
