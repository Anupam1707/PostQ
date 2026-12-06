# Changelog

## 0.4.0 — 6 December 2026

### Breaking changes

- Replaced the `CryptoEngine`-centered public API with `generate_keypair`, `seal`, `open`, and explicitly anonymous `seal_anonymous`/`open_anonymous` functions.
- Reorganized cryptography, storage, and optional messaging examples into `cyphra.kem`, `cyphra.kdf`, `cyphra.aead`, `cyphra.sign`, `cyphra.seal`, `cyphra.store`, and `cyphra.examples.messaging`.
- Introduced the v2 typed binary sealed-box format and transcript-bound KDF.

### Added

- Mandatory X25519 + ML-KEM-768 hybrid key establishment, HKDF-SHA384, AES-256-GCM, and Ed25519 signed public bundles and messages.
- Required sender trust bundle and application context for authenticated opening; a separately named anonymous flow.
- Argon2id configuration, SQLCipher format versioning, v2 keypair/fingerprint-approved bundle/sealed-box persistence with duplicate message-ID rejection, and rekey/passphrase rotation APIs.
- Strict bounded parsing, redacted secret representations, best-effort mutable-buffer clearing, KAT/property/mutation tests, and v2 binary/KDF vectors.
- Experimental Ed25519 + ML-DSA-65 hybrid signer in a separate namespace when the installed `pqcrypto` binding provides ML-DSA-65.
- Protocol, threat-model, security, limitations, CI, benchmark, misuse-study, SBOM, and paper-synchronization artifacts.

### Migration

- Former `CryptoEngine`, networking, and storage imports remain as deprecated compatibility paths for this release. They emit `DeprecationWarning`; migrate to the v2 core API and `cyphra.examples.messaging`.
- The old messaging client has been removed. Applications own UI, networking policy, identity trust, and plaintext lifecycle.

## 0.3.1 — 5 December 2026

- Bound every message-key derivation to protocol/version/suite, endpoint public keys, identity identifiers, context, ephemeral X25519 public key, and ML-KEM ciphertext through an exact HKDF-SHA384 transcript.
- Required an independently trusted `expected_sender` bundle for decryption and rejected all-zero or non-canonical X25519 inputs.
- Added strict envelope/relay parsing, replay-window checks, sender-spoof protection, SQLCipher leakage checks, known-answer tests, mutation tests, and Hypothesis properties.
- Removed unsupported security claims and scoped the relay statement to opaque payload forwarding.
