# Paper context snapshot: Cyphra SDK 0.4.0

Snapshot date: 6 December 2026. This document is the paper-facing source of truth for implementation, evidence, measured results, and limitations. Update it whenever the source or experiment artifacts change.

## Release and validation state

- Package version: `0.4.0`; public API is SDK-first. The terminal messaging client was removed; optional relay and transport examples are isolated under `cyphra.examples.messaging`.
- Local validation on Python 3.10 from the pinned `requirements.lock` plus the declared `[dev,research]` extras: 75 tests passed, strict mypy passed for `cyphra`, Ruff lint/format passed, and `pip check` reported no broken requirements.
- Wheel and source distribution built as `cyphra-0.4.0-py3-none-any.whl` and `cyphra-0.4.0.tar.gz`; both passed `twine check`.
- CI is configured for Linux and macOS with Python 3.10–3.13. The remote matrix has not run yet; local validation is Python 3.10 on macOS only.
- The benchmark component smoke run exercised the four message adapters, primitives, RSS sampler, WebSocket relay, and SQLCipher path with two timed iterations. This verifies harness paths only and is not a performance result.
- Saved final local validation output is in [`research/artifacts/pytest-python310.txt`](artifacts/pytest-python310.txt); Hypothesis generated 340 passing examples across four property tests as recorded in [`pytest-hypothesis-stats.txt`](artifacts/pytest-hypothesis-stats.txt). The misuse-study LOC, byte, and decision counts are saved in [`misuse-study-loc.txt`](artifacts/misuse-study-loc.txt).
- The required clean-tag 10,000-operation benchmark has not yet been run. No 0.4.0 performance value is available for the paper until raw JSON and its machine manifest are generated from a clean tag.
- The SBOM and dependency license report were generated from the Python 3.10 `[dev,research]` environment. The Cyphra package license remains `UNKNOWN`: the repository has no license file or declared license metadata. No license has been selected or inferred.
- No formal security proof, independent cryptographic audit, multi-machine performance study, or production deployment study exists.

## What is shipped

### Core toolkit

- `cyphra.kem`: mandatory hybrid X25519 + ML-KEM-768 key establishment and transcript-bound key derivation; no classical-only public fallback.
- `cyphra.kdf`: HKDF-SHA384, length-prefixed transcript encoding, context validation, and bounded Argon2id parameters (default 64 MiB, 3 iterations, parallelism 2).
- `cyphra.aead`: AES-256-GCM wrapper.
- `cyphra.sign`: context-separated Ed25519 signing. Ed25519 remains a classical authentication algorithm.
- `cyphra.seal`: v2 signed public bundles, `generate_keypair`, signed `seal`/`open`, a separate anonymous `seal_anonymous`/`open_anonymous` path, strict typed binary parsing, and required expected sender/context checks.
- `cyphra.store`: SQLCipher format version 2, Argon2id-backed database opening, private-keypair persistence and consistency checks, fingerprint-approved v2 public-bundle storage, sealed-box persistence, duplicate message-ID rejection, and rekey/passphrase rotation.
- `cyphra.experimental`: Ed25519 + ML-DSA-65 hybrid signer, deliberately outside the default wire protocol.

### Optional example networking

`cyphra.examples.messaging` contains opaque relay packet framing, transport contracts, HTTP/WebSocket adapters, and a WebSocket broker. The WebSocket broker routes directly to connected recipients; it tracks live sockets and a process-local public-bundle directory but does not queue or persist payloads. Optional HTTP handlers use process-local polling state. Both relay modes expose routing metadata, timing, sizes, and public bundles.

## Current protocol implementation

For each signed v2 message, the sender creates a fresh ephemeral X25519 key and ML-KEM-768 encapsulation, combines both secrets through a domain-separated HKDF-SHA384 transcript, encrypts with AES-256-GCM, and signs the canonical unsigned box with Ed25519. The transcript binds version, suite, ephemeral X25519 public key, ML-KEM ciphertext, recipient public keys, sender/recipient IDs, and application context. The v2 wire fields and exact transcript are specified in [`docs/PROTOCOL.md`](../docs/PROTOCOL.md), with fixed vectors in [`vectors/`](../vectors/).

`open` requires a caller-supplied trusted sender bundle and matching context. Anonymous opening does not establish a sender identity. Opening itself does not maintain replay state; SQLCipher store duplicate detection applies only to stored message IDs and local state.

The database stores v2 keypairs, fingerprint-approved public bundles, and sealed boxes inside SQLCipher. The random Argon2id salt is stored beside the database. Argon2id settings are application-managed, not a self-describing database header.

## Evidence categories

### 1. Implemented and tested

- Hybrid KEM round-trip, exact HKDF vector checked by an independent HMAC implementation, and KDF changes for every variable transcript field.
- Ed25519 context separation, hybrid ML-DSA experimental verification, AES-256-GCM wrapper behavior, signed-bundle and sealed-box round trips.
- Required expected sender, separate anonymous API, application-context mismatch, recipient binding, strict v2 parser, wire vector, all-byte/bit-class mutation rejection, and Hypothesis properties.
- Noncanonical, all-zero, and low-order X25519 input handling in the core KEM.
- SQLCipher database opening, private keypair restore/match validation, approved-bundle fingerprint check, sealed-box persistence, duplicate-message rejection, format version, passphrase rotation, and wrong-key failure.
- Core package import isolation from example networking and store modules.
- Existing legacy v1 API compatibility tests. Legacy exports emit deprecation warnings and are migration-only.

The 75 passing local tests are implementation evidence, not a security proof or audit. The full CI matrix remains pending.

### 2. Implemented but not yet measured

- 0.4.0 encryption/decryption, primitive, SQLCipher, Argon2id, RSS, and WebSocket benchmark harness. It requires a clean tagged commit, 10,000 timed operations after 100 warmups, and records the tag, commit, machine, Python, and dependency versions.
- Baselines expose the same benchmark encrypt/decrypt call shape: X25519-only, ML-KEM-768-only, PyNaCl SealedBox + Ed25519, and Cyphra hybrid. They have distinct wire formats and cryptographic constructions; comparisons are systems measurements, not claims of equivalent security.
- One local macOS/Python 3.10 full run and the second independent machine run are pending. Cross-machine trends must not be stated without both raw artifacts.
- The misuse-study snippets and code-derived line counts exist, but no controlled developer study has been run. LOC is descriptive, not a security or usability metric.

### 3. Proposed research extensions

- Signed, expiring one-time X25519/ML-KEM prekeys with atomic consumption and replay policy.
- A ratcheting session layer and explicit endpoint/device compromise model.
- Post-quantum or hybrid identity authentication using ML-DSA, with independent review before changing the default.
- Multi-machine benchmark replication, an ARM device run, side-channel review, and external protocol/implementation audit.
- A controlled misuse/usability study only after study design and applicable ethics review.

### 4. Explicitly out of scope for 0.4.0

- Signal equivalence, Double Ratchet, asynchronous forward secrecy, or forward secrecy after static recipient-key compromise.
- Post-quantum signatures or authentication; Ed25519 is classical and the experimental signer is not in the default protocol.
- Metadata privacy, anonymity, traffic-analysis resistance, guaranteed delivery, global replay prevention, groups, synchronized devices, account recovery, revocation, or hardware-backed keys.
- Formal verification, FIPS validation, independent security audit, and production-readiness claims.

## Claim boundary and motivation

Cyphra is a Python reference SDK for a PQ/T hybrid sealed-message construction. The opaque relay path does not require access to message plaintext or private keys, assuming trusted endpoint keys and uncompromised endpoints. Do not claim a formal proof of information-theoretic or cryptographic knowledge properties. Do not infer that NIST standardization validates the protocol or the full implementation.

The attached social-media claim that a frontier lab cracked RSA-2048 is unverified and must not appear as fact or as a research premise. Frame motivation as future cryptanalytic risk and harvest-now-decrypt-later exposure, with citations and assumptions.

## Synchronization rule

Every paper statement must map to one of the four evidence categories above. Do not promote unmeasured or proposed work into a result. Update this snapshot and [`CONFERENCE_RESEARCH_PLAN.md`](CONFERENCE_RESEARCH_PLAN.md) before revising the paper. Keep the v2 transcript synchronized with [`docs/PROTOCOL.md`](../docs/PROTOCOL.md).
