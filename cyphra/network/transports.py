"""Deprecated compatibility import for messaging example transports."""

import warnings

from cyphra.examples.messaging.transports import (
    HttpRelayTransport,
    RelayTransport,
    WebSocketRelayTransport,
)

warnings.warn(
    "cyphra.network.transports is deprecated; use cyphra.examples.messaging.transports",
    DeprecationWarning,
    stacklevel=2,
)

__all__ = ["HttpRelayTransport", "RelayTransport", "WebSocketRelayTransport"]
