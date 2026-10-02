"""Protocol constants shared by the client and the relay."""

from __future__ import annotations

PROTOCOL_VERSION = 1
DEFAULT_BROKER_URL = "https://postq-relay.vercel.app"
HYBRID_SUITE = "POSTQ-HYBRID-X25519-MLKEM-768-AES-256-GCM"
MAX_MESSAGE_BYTES = 1_048_576
MAX_RELAY_FRAME_BYTES = 2_000_000
IDENTITY_ID_BYTES = 32
KEY_ID_BYTES = 16
NONCE_BYTES = 12
KDF_SALT_BYTES = 32
MESSAGE_KEY_BYTES = 32

