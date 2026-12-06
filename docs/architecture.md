# Cyphra SDK architecture

Cyphra is a composable Python SDK. An integrating application owns UI, identity policy, endpoint lifecycle, transport deployment, and plaintext handling. The SDK separates cryptography, SQLCipher storage, and optional example networking.

```text
 Integrating application
  |-- cyphra.seal / kem / kdf / aead / sign
  |      v2 sealed-box bytes + signed public bundles
  |-- cyphra.store (SQLCipher; local encrypted state)
  `-- cyphra.examples.messaging (optional relay contract/adapters)
           |
           `-- WebSocketBroker / application relay
                 opaque payload bytes + routing metadata
```

## Core packages

### `cyphra.kem`

Combines ephemeral X25519 and ML-KEM-768 shared secrets. It rejects malformed and non-canonical X25519 public inputs and derives only a transcript-bound symmetric key. Both KEM contributions are mandatory in the v2 suite.

### `cyphra.kdf`

Provides length-prefixed transcript encoding, HKDF-SHA384 for message-key derivation, context validation, and Argon2id for local database passphrases.

### `cyphra.aead` and `cyphra.sign`

Wrap AES-256-GCM and context-separated Ed25519 signing. These wrappers take explicit keys and contexts and do not select algorithms through negotiation.

### `cyphra.seal`

Owns signed public bundles, safe `generate_keypair`, signed `seal`/`open`, separately named anonymous functions, strict bounded v2 binary parsing, and signature/recipient/context validation. `open` requires a trusted expected sender bundle.

### `cyphra.store`

Owns SQLCipher setup, Argon2id key derivation, schema/version handling, private v2 keypair and fingerprint-approved public-bundle persistence, sealed-box persistence, duplicate message-ID detection, and key rekey/passphrase rotation. It does not own message transport or plaintext UI.

## Optional example boundary

`cyphra.examples.messaging` provides a relay packet type, transport protocol, HTTP/WebSocket adapters, and a TLS-by-default WebSocket broker. The broker parses routing fields but does not decode sealed-box content. It immediately forwards to connected recipients and does not queue or persist payloads. It tracks live connections and an in-memory public-bundle directory, and it sees routing identifiers, timing, sizes, and public bundles.

## OOSD principles

- **High cohesion:** each package has one responsibility: cryptographic execution, encrypted storage, or optional networking.
- **Loose coupling:** components exchange typed public values, byte strings, and narrow transport protocols rather than depending on a central client coordinator.
- **Encapsulation:** private material is held by key objects with redacted representations; owned mutable buffers are cleared best-effort.
- **Dependency inversion:** applications can implement their own transport and policy without changing the cryptographic package.
- **Fail-closed suite selection:** the v2 API has no classical-only or KEM-only fallback.

## Limits

This architecture does not supply a ratchet, one-time prekeys, post-quantum signatures, metadata privacy, or application identity trust. See [the threat model](THREAT_MODEL.md) and [limitations](LIMITATIONS.md).
