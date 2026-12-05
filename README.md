# Cyphra SDK

Cyphra is a Python SDK for building relay-blind, end-to-end encrypted messaging systems. It ships the security-critical primitives and relay contracts; it does not ship an interactive chat application or prescribe a product UI.

The SDK is designed around a strict trust boundary:

- private identity keys and plaintext stay in the integrating application;
- `CryptoEngine` performs mandatory X25519 + ML-KEM-768 hybrid encryption;
- `DatabaseManager` stores local secrets and envelopes inside SQLCipher;
- `RelayTransport` moves opaque packets and public bundles;
- `WebSocketBroker` is an optional relay implementation that does not decrypt or persist message content.

The package is a security-focused reference implementation. Obtain independent cryptographic, protocol, and operational review before production use.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
```

Python 3.10+ is supported. ML-KEM-768 and SQLCipher are mandatory runtime dependencies; the SDK fails closed when either is unavailable.

## SDK composition

The SDK intentionally exposes independent components instead of an application-level client object:

| Component | Responsibility |
| --- | --- |
| `CryptoEngine` | Ed25519 identities, signed bundles, hybrid encryption/decryption, fingerprints |
| `DatabaseManager` | Argon2id-derived SQLCipher storage for local identity and ciphertext |
| `RelayPacket` | Canonical opaque wire value used by relay transports |
| `RelayTransport` | Async transport contract for register, submit, receive, and directory operations |
| `HttpRelayTransport` | HTTPS polling adapter |
| `WebSocketRelayTransport` | WebSocket adapter |
| `WebSocketBroker` | Optional stateless-in-process relay for development or deployment |

### Minimal integration

```python
from cyphra import (
    CryptoEngine,
    DatabaseManager,
    RelayPacket,
    WebSocketRelayTransport,
)
from cyphra.models import EncryptedEnvelope

engine = CryptoEngine()  # requires the ML-KEM-768 backend
database = DatabaseManager.from_passphrase(
    "alice.db",
    "a local passphrase with at least 12 characters",
)

identity = engine.generate_identity()
database.save_identity(identity)

transport = WebSocketRelayTransport(
    "wss://relay.example",
    allow_insecure=False,
)
await transport.register(identity.identity_id, identity.bundle.to_bytes())

# Fetch a peer bundle, verify its signature, and approve its fingerprint
# through an out-of-band trusted channel before encrypting to it.
peer_bundle = ...
engine.verify_bundle(peer_bundle)
database.save_trusted_contact(
    peer_bundle,
    engine.identity_fingerprint(peer_bundle),
)

envelope = engine.encrypt_message(
    identity,
    peer_bundle,
    b"application plaintext",
    conversation_id="alice-bob",
)
database.save_envelope(envelope, direction="outgoing")
await transport.submit(
    RelayPacket(
        envelope.message_id,
        envelope.sender_id,
        envelope.recipient_id,
        envelope.to_bytes(),
    )
)
```

On receipt, the integrating application parses `EncryptedEnvelope` from the opaque packet, checks relay metadata, loads the approved sender bundle and recipient identity from `DatabaseManager`, calls `CryptoEngine.decrypt_message`, and only then exposes plaintext to its own UI or service layer.

## Cryptographic suite

Each message uses a mandatory hybrid construction:

```text
fresh X25519 ephemeral DH
          ||
fresh ML-KEM-768 encapsulation
          -> HKDF-SHA384
          -> AES-256-GCM
          -> Ed25519 envelope signature
```

There is no classical-only downgrade path. Each message receives fresh ephemeral key material, a fresh KDF salt, and a fresh AES-GCM nonce. Contact bundles and envelopes are signed and checked before decryption.

## Relay server

Run the optional local broker for development:

```bash
cyphra-server --insecure-dev --host 127.0.0.1 --port 8765
```

Production runs must provide a TLS 1.3 certificate and key:

```bash
cyphra-server --host 0.0.0.0 --port 8765 --cert server.crt --key server.key
```

The broker sees routing metadata, public bundles, timing, sizes, and opaque payloads. It has no `CryptoEngine` or `DatabaseManager` dependency, and it does not provide a durable offline queue. `--max-identities` is optional; without it there is no demo-only two-identity cap.

The `api/` directory contains the optional Vercel HTTP relay handlers. They are deployment components, not part of the SDK's local application workflow.

## Security limits

Cyphra's explicit non-goals for this release are:

- forward secrecy after compromise of static recipient key material;
- post-quantum authentication (the current authentication signature is Ed25519);
- metadata privacy, anonymity, or traffic-analysis resistance;
- a Double Ratchet or other mature ratcheting session protocol;
- formal verification or a formal security proof;
- an independent cryptographic or production-security audit.

It also does not provide group messaging, multi-device synchronization, account recovery, or hardware-backed keys. The current reference envelope uses recipient key material that must be rotated under a documented lifecycle policy; it should not be marketed as a complete Signal replacement. These limitations are part of the research agenda in [`research/CONFERENCE_RESEARCH_PLAN.md`](research/CONFERENCE_RESEARCH_PLAN.md).

Run tests with:

```bash
python -m pytest -q
```
