# Changelog

## 0.3.1 — 5 December 2026

- Bound every message-key derivation to the protocol/version/suite, endpoint public keys, identity identifiers, conversation identifier, ephemeral X25519 public key, and ML-KEM ciphertext through an exact HKDF-SHA384 transcript.
- Required an independently trusted `expected_sender` bundle for decryption and rejected all-zero or non-canonical X25519 inputs.
- Added strict envelope/relay parsing, replay-window checks, sender-spoof protection, SQLCipher leakage checks, RFC/NIST/independent KATs, mutation tests, and Hypothesis properties.
- Removed the interactive client surface; the package is an SDK of composable cryptographic, storage, transport, and relay components.
- Added the research benchmark harness, raw-result manifest, generated analysis, protocol transcript specification, SBOM/license artifacts, and paper synchronization context.
- Removed unsupported “zero-knowledge” and “audited” wording from implementation and documentation; the relay claim is scoped to opaque payload forwarding.

## 0.3.0

- Converted the repository from an interactive application into an SDK-first architecture.
