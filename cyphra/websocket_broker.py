"""Deprecated compatibility import for the example ``WebSocketBroker``."""

import warnings

from cyphra.examples.messaging.websocket_broker import WebSocketBroker

warnings.warn(
    "cyphra.websocket_broker is deprecated; use cyphra.examples.messaging",
    DeprecationWarning,
    stacklevel=2,
)

__all__ = ["WebSocketBroker"]
