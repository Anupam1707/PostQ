# Current limitations

Cyphra 0.4.0 is a composable SDK and experimental reference implementation. It is not a complete secure messaging protocol or a substitute for independent review.

## Protocol and lifecycle

- Static recipient keys are used; compromise can reveal recorded messages for that key. There is no Double Ratchet, one-time prekey lifecycle, or asynchronous forward secrecy.
- Ed25519 provides classical authentication only. The default protocol does not provide post-quantum signatures or post-quantum identity authentication.
- Signed bundles do not solve initial trust, malicious-directory attacks, key transparency, revocation, or cross-device identity binding. Applications must select and implement a trust policy.
- Replay prevention is local to stored message IDs. There is no globally coordinated replay or delivery-order protocol.
- Anonymous mode intentionally omits trusted sender authentication.

## Endpoint, storage, and relay

- Python cannot guarantee complete zeroization of key material; the implementation only redacts representations and best-effort clears owned buffers.
- SQLCipher plus Argon2id protects an encrypted database at rest only while passphrase, salt association, backups, and host environment are handled correctly. KDF settings are application-managed and are not self-describing in the database header.
- The example relay sees routing identifiers, timing, sizes, public bundles, and opaque ciphertext. It provides no metadata privacy, traffic-analysis protection, or durable offline queue.
- No group messaging, synchronized devices, recovery, hardware key storage, or production operations stack is included.

## Evidence boundary

Tests and known-answer vectors establish behavior for covered cases; they are not a security proof, formal verification, side-channel evaluation, fuzzing campaign, or independent audit. Benchmarks are machine- and version-specific. No result should be generalized without committed raw data and environment details.
