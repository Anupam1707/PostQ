# Cyphra SDK

Cyphra is a Python SDK for hybrid post-quantum, relay-blind messaging. It provides:

- X25519 + ML-KEM-768 hybrid message encryption;
- Ed25519-signed identities and envelopes;
- SQLCipher local persistence with Argon2id key derivation;
- transport-neutral opaque relay contracts;
- HTTPS and WebSocket relay transports;
- an optional TLS-by-default WebSocket broker.

Cyphra is library-first: the interactive terminal chat application has been removed. Integrators compose `CryptoEngine`, `DatabaseManager`, `RelayPacket`, and `RelayTransport` directly. See the repository README for the integration example and security limits.
