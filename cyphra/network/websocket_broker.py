"""Deprecated compatibility import for the messaging example broker."""

import warnings

from cyphra.examples.messaging.websocket_broker import WebSocketBroker

warnings.warn(
    "cyphra.network.websocket_broker is deprecated; use cyphra.examples.messaging.websocket_broker",
    DeprecationWarning,
    stacklevel=2,
)

__all__ = ["WebSocketBroker"]
