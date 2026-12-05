# Paper context snapshot: Cyphra SDK

Snapshot date: 5 December 2026

This file is the paper-facing source of truth for the current repository state. It supersedes earlier descriptions that presented Cyphra as a terminal chat application or as a `CyphraClient`-centered system.

## Release and validation state

- Package: `cyphra`, version `0.3.1`.
- Automated validation: `57 passed` with pytest, including mutation, parser, replay, relay-spoof, SQLCipher, Hypothesis, and RFC/NIST/independent KAT coverage.
- Clean locked Python 3.10 environment: `57 passed` after pinning the test-tool versions in [`requirements.lock`](../requirements.lock).
- Benchmark artifacts: the harness and analysis live under [`research/bench/`](bench/); the generated macOS/Python 3.10 raw JSON, manifest, Markdown table, and SVG are under [`results/`](../results/). Every benchmark record contains 10,000 operations after 100 warmups across the five configured payload sizes where a payload size applies; the WebSocket record uses concurrency 32.
- Release artifacts: `dist/cyphra-0.3.1-py3-none-any.whl` and `dist/cyphra-0.3.1.tar.gz` were rebuilt and passed `twine check`.
- Release publication status: `twine upload --non-interactive` was attempted for both 0.3.1 artifacts and failed because no PyPI API-token credential was available (`Credential not found for API token`). No PyPI URL exists yet; credentials must be supplied before retrying. Credentials are intentionally never stored in the repository.
- No formal security proof, independent cryptographic audit, or production deployment study exists. The paper must not invent or imply those results.

## What is shipped

The public SDK surface is deliberately component-based:

- `CryptoEngine`: identity generation, signed public bundles, fingerprints, hybrid encryption/decryption, signature checks, timestamp checks, and envelope validation.
- `DatabaseManager`: Argon2id-derived SQLCipher storage for private identity material, trusted public bundles, and encrypted envelopes.
- `EncryptedEnvelope`, `PreKeyBundle`, `PrivateIdentityMaterial`, and `RelayPacket`: typed canonical protocol values.
- `RelayTransport`: async transport protocol.
- `HttpRelayTransport`: HTTPS polling adapter for the optional Vercel-style relay.
- `WebSocketRelayTransport`: WebSocket adapter for the local/deployed broker.
- `WebSocketBroker`: optional TLS-by-default opaque relay implementation.
- `cyphra-server`: optional local broker command.

The interactive terminal chat application, `CyphraClient`, and old `*BrokerClient` classes are removed. The integrating application owns UI, plaintext lifecycle, identity provisioning policy, key rotation policy, and product behavior.

## Current protocol implementation

### Identity and trust

- X25519 static identity key for the classical key-agreement component.
- ML-KEM-768 public/private keypair for the post-quantum KEM component.
- Ed25519 signing key for current bundle and envelope authentication.
- Signed `PreKeyBundle` with identity and key identifiers derived from public-key material.
- SHA-256 fingerprint intended for out-of-band contact verification.

### Message encryption

For each envelope, the sender creates:

1. a fresh ephemeral X25519 key and shared secret with the recipient's static X25519 public key;
2. a fresh ML-KEM-768 encapsulation and shared secret against the recipient's ML-KEM public key;
3. a domain-separated HKDF-SHA384 derivation over both shared secrets;
4. AES-256-GCM encryption with a fresh salt and nonce;
5. an Ed25519 signature over the canonical envelope.

There is no classical-only downgrade path in the default SDK. The relay packet contains routing metadata and an opaque serialized envelope; the relay is not given plaintext, private keys, or derived message keys.

### Local persistence

SQLCipher protects the local database using a 32-byte key derived from the passphrase with Argon2id. Persisted records contain identity material, trusted bundles, and serialized encrypted envelopes. There is no plaintext message column or plaintext persistence API.

### Relay behavior

- `WebSocketBroker` keeps live socket references and an in-memory public-bundle directory. It does not parse `EncryptedEnvelope` and does not persist or queue message payloads. TLS is required unless local development explicitly opts into `ws://`.
- `api/` contains optional HTTP relay handlers. They forward opaque packets through process-memory polling queues; this state is transient and not reliable across serverless instances. This path is relay-blind to message content, but it is not durable delivery and should not be described as a fully stateless deployment.

## Evidence currently available

The 57-test suite covers:

- hybrid ML-KEM/X25519 round-trip and canonical encoding;
- transcript-bound HKDF-SHA384, including every `info` field;
- bundle/envelope signature, sender binding, key commitment, and tamper rejection;
- low-order/non-canonical X25519 inputs, wrong recipients, rotated keys, substituted bundles, and sender spoofing;
- duplicate, stale, and future-message rejection;
- malformed base64/JSON/types, size limits, and parser properties;
- SQLCipher persistence, reopen, wrong-key failure, sidecar/log leakage checks, and duplicate-message rejection;
- opaque WebSocket relay forwarding, no offline queue, and relay payload opacity;
- RFC 7748 X25519, RFC 8032 Ed25519, NIST AES-256-GCM, independent HKDF-SHA384, and ML-KEM-768 behavior checks;
- Hypothesis round-trip and parser robustness properties.

This is implementation and measurement evidence, not a security proof or audit. The benchmark result is one machine-specific observation; it must not be generalized without additional runs.

## Paper-safe claims

The current implementation supports the following carefully scoped statements:

- Cyphra is a Python SDK reference implementation of a PQ/T hybrid message-envelope construction using X25519 and ML-KEM-768.
- It separates cryptographic execution, encrypted local persistence, relay transport, and relay routing through OOSD boundaries.
- Its relay path can forward opaque message payloads without access to message plaintext under the stated endpoint/key assumptions.
- It provides reproducible tests, benchmark scripts, machine-readable results, and package artifacts.

Do not state that Cyphra is Signal-equivalent, formally proven, FIPS-validated, independently reviewed, anonymous, or production-ready.

## Known security and research gaps

- No signed one-time X25519/ML-KEM prekey inventory.
- No Double Ratchet or equivalent session-ratcheting layer.
- No claim of forward secrecy after compromise of static recipient KEM material.
- Ed25519 authentication is classical, so the current protocol does not provide post-quantum authentication.
- No group messaging, multi-device synchronization, recovery, revocation, hardware-backed key storage, or metadata privacy.
- No formal protocol model, comprehensive fuzzing campaign, side-channel analysis, or independent cryptographic review.
- The current release has no asynchronous one-time prekey lifecycle, no ratchet, and no post-quantum authentication; the benchmark does not change those protocol boundaries.

The paper should frame these gaps as the evaluation boundary and research agenda, not hide them as implementation details. The next defensible contribution is a reproducible measurement and lifecycle study; stronger claims require prekeys, ratcheting, rotation semantics, and evidence.

## Synchronization rule

When the implementation changes, update this snapshot before editing the paper. Every paper claim should map to one of these categories:

1. implemented and tested;
2. implemented but not yet measured;
3. proposed research extension; or
4. explicitly out of scope.

Never promote a category 2 or 3 statement into a result without a committed experiment artifact and recorded environment. Keep the exact HKDF transcript synchronized with [`docs/PROTOCOL.md`](../docs/PROTOCOL.md).
