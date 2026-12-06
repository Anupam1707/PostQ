"""Deprecated compatibility import for the core SQLCipher store."""

import warnings

from cyphra.store import DatabaseManager

warnings.warn("cyphra.storage is deprecated; use cyphra.store", DeprecationWarning, stacklevel=2)

__all__ = ["DatabaseManager"]
