"""Deprecated compatibility import for the former ``DatabaseManager`` boundary."""

import warnings

from cyphra.store import DatabaseManager

warnings.warn(
    "cyphra.database_manager is deprecated; use cyphra.store.DatabaseManager",
    DeprecationWarning,
    stacklevel=2,
)

__all__ = ["DatabaseManager"]
