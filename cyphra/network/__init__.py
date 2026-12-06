"""Deprecated compatibility exports for the messaging example."""

import warnings

from cyphra.examples.messaging import (
    HttpRelayTransport,
    RelayPacket,
    RelayTransport,
    WebSocketBroker,
    WebSocketRelayTransport,
)

warnings.warn(
    "cyphra.network is deprecated; use cyphra.examples.messaging", DeprecationWarning, stacklevel=2
)

__all__ = [
    "HttpRelayTransport",
    "RelayPacket",
    "RelayTransport",
    "WebSocketBroker",
    "WebSocketRelayTransport",
]
