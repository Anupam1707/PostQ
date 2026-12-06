"""Deprecated compatibility import for the messaging example relay protocol."""

import warnings

from cyphra.examples.messaging.protocol import RelayPacket, frame

warnings.warn(
    "cyphra.network.protocol is deprecated; use cyphra.examples.messaging.protocol",
    DeprecationWarning,
    stacklevel=2,
)

__all__ = ["RelayPacket", "frame"]
