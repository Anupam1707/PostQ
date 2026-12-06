"""Cyphra misuse-resistant hybrid-cryptography toolkit.

The core import path contains only the seal/KEM/signature/AEAD/KDF/store
primitives. Messaging relay code is an example application and is loaded only
through deprecated compatibility attributes.
"""

from __future__ import annotations

import importlib
import warnings

from cyphra.seal import (
    KeyPair,
    PublicBundle,
    SealedBox,
    generate_keypair,
    open,
    open_anonymous,
    seal,
    seal_anonymous,
)

__version__ = "0.4.0"

_LEGACY_EXPORTS = {
    "CryptoEngine": ("cyphra.crypto.engine", "CryptoEngine"),
    "DatabaseManager": ("cyphra.store", "DatabaseManager"),
    "EncryptedEnvelope": ("cyphra.models", "EncryptedEnvelope"),
    "PreKeyBundle": ("cyphra.models", "PreKeyBundle"),
    "PrivateIdentityMaterial": ("cyphra.models", "PrivateIdentityMaterial"),
    "RelayPacket": ("cyphra.examples.messaging.protocol", "RelayPacket"),
    "RelayTransport": ("cyphra.examples.messaging.transports", "RelayTransport"),
    "HttpRelayTransport": ("cyphra.examples.messaging.transports", "HttpRelayTransport"),
    "WebSocketBroker": ("cyphra.examples.messaging.websocket_broker", "WebSocketBroker"),
    "WebSocketRelayTransport": (
        "cyphra.examples.messaging.transports",
        "WebSocketRelayTransport",
    ),
}


def __getattr__(name: str) -> object:
    target = _LEGACY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(name)
    warnings.warn(
        f"cyphra.{name} is deprecated in 0.4.0; use the core API or cyphra.examples.messaging",
        DeprecationWarning,
        stacklevel=2,
    )
    module = importlib.import_module(target[0])
    return getattr(module, target[1])


__all__ = [
    "KeyPair",
    "PublicBundle",
    "SealedBox",
    "generate_keypair",
    "open",
    "open_anonymous",
    "seal",
    "seal_anonymous",
    "CryptoEngine",
    "DatabaseManager",
    "EncryptedEnvelope",
    "HttpRelayTransport",
    "PreKeyBundle",
    "PrivateIdentityMaterial",
    "RelayPacket",
    "RelayTransport",
    "WebSocketBroker",
    "WebSocketRelayTransport",
]
