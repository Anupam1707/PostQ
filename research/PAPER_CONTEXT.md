# Paper context snapshot: Cyphra SDK 0.4.0

Snapshot date: 7 December 2026. This document is the paper-facing source of truth for implementation, evidence, measured results, and limitations. Update it whenever the source or experiment artifacts change.

## Release and validation state

- Released package version: `0.4.0`; current main prepares `0.4.1` with corrected license metadata. The public API is SDK-first. The terminal messaging client was removed; optional relay and transport examples are isolated under `cyphra.examples.messaging`.
- Local validation on Python 3.10 from the pinned `requirements.lock` plus the declared `[dev,research]` extras: 75 tests passed, strict mypy passed for `cyphra`, Ruff lint/format passed, and `pip check` reported no broken requirements.
- Wheel and source distribution built as `cyphra-0.4.0-py3-none-any.whl` and `cyphra-0.4.0.tar.gz`; both passed `twine check`.
- PyPI publication: the user confirmed the 0.4.0 upload is complete. The noninteractive Twine attempt in this workspace stopped before upload because no API-token credential was configured; status here follows the user's confirmation. The published 0.4.0 wheel has no license metadata and cannot be changed in place; main now prepares version 0.4.1 with Apache-2.0 SPDX metadata and the full `LICENSE` file for the next user-led upload.
- Repository availability: `https://github.com/Anupam1707/PostQ` is public. The repository tip is licensed Apache-2.0; the published 0.4.0 distribution still lacks license metadata, with the correction prepared in the unreleased 0.4.1 source.
- Suggested availability sentence: “The source code and benchmark artifacts for Cyphra are publicly available at https://github.com/Anupam1707/PostQ.” For double-blind review, use an anonymous artifact mirror instead of this identifying URL.
- Packaging preflight for current main: built 0.4.1 sdist and wheel in an isolated build environment, confirmed both contain the license, and passed `twine check`. These artifacts remain local and were not uploaded.
- CI is configured for Linux and macOS with Python 3.10–3.13. The remote matrix has not run yet; local validation is Python 3.10 on macOS only.
- Saved final local validation output is in [`research/artifacts/pytest-python310.txt`](artifacts/pytest-python310.txt); Hypothesis generated 340 passing examples across four property tests as recorded in [`pytest-hypothesis-stats.txt`](artifacts/pytest-hypothesis-stats.txt). The misuse-study LOC, byte, and decision counts are saved in [`misuse-study-loc.txt`](artifacts/misuse-study-loc.txt).
- One full clean-tag benchmark is complete on an Apple M5, 10-core ARM64 Mac (macOS 27.2.1, CPython 3.10.0). The run recorded 68 benchmark records, 10,000 timed operations after 100 warmups per microbenchmark, and 200 bootstrap replicates. Its manifest records clean commit `8b0ca813d7fd2bca6c0edb100271f09ff6ad6481` at tag `v0.4.0-rc.1`. Raw results, separate manifest, generated tables, SVG, compact summary, and run log are in [`research/results/`](results/).
- The benchmark commit differs from the final `v0.4.0` tag commit (`88e4bddca8d3c2655d1790221d6360be90f147bf`), but the release diff is empty for `cyphra/`, `pyproject.toml`, `requirements.lock`, `tests/`, `research/bench/__main__.py`, and `research/bench/baselines.py`. The analyzer gained only an RSS interpretation note after the run. The published source and measured benchmark runner/baselines therefore match; a release-tag rerun is unnecessary.
- The run is one machine only. A second independent Linux/ARM or x86 machine is still required before making cross-machine claims. The in-process RSS series is cumulative across benchmark modes, so it is not a valid per-mode memory comparison; treat those RSS values as process observations only.
- A manual GitHub Actions benchmark workflow is at [`.github/workflows/research-benchmark.yml`](../.github/workflows/research-benchmark.yml). It checks out the clean `v0.4.0` tag on an Ubuntu 24.04 x86-64 hosted runner and archives raw JSON and analysis. The second-machine run is in progress; do not cite results until its artifact is downloaded and inspected.
- Apache-2.0 has been selected for the repository. The main-branch package metadata now uses the PEP 639 SPDX expression and includes `LICENSE`; setuptools is raised to 77 or newer to support that metadata. The previous dependency-license inventory remains a historical snapshot of the 0.4.0 environment, where the package was reported as `UNKNOWN`.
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

### 2. Measured on one machine

The complete evidence set includes the [raw data](results/macos-python310-0.4.0.json), [manifest](results/macos-python310-0.4.0.manifest.json), [generated tables](results/macos-python310-0.4.0.md), [figure](results/macos-python310-0.4.0.svg), [compact summary](results/macos-python310-0.4.0.summary.json), and [execution log](results/macos-python310-0.4.0.log). Comparisons below use separately implemented framing and suites; they describe this workload, not equivalent security constructions or an isolated KEM cost.

- For 256-byte plaintext, hybrid seal p50/p95/p99 was 159.250/165.250/178.084 µs, with a 1,774-byte wire box (6.929688× the plaintext size). Hybrid open p50/p95/p99 was 175.375/185.458/197.833 µs.
- At 256 bytes, X25519-only seal p50 was 53.667 µs, ML-KEM-only was 52.667 µs, and PyNaCl SealedBox + Ed25519 was 501.917 µs. Their wire encodings and protocol guarantees differ from the hybrid implementation.
- For 1 MiB plaintext, hybrid seal p50 was 1,560.500 µs and open p50 was 1,015.875 µs; serialized size was 1,050,094 bytes (1.001448× plaintext size).
- The local WebSocket submit/receive loop measured 12,828.315 completed exchanges/s at concurrency 32, with 2,056.501 µs p50 per exchange. This is loopback behavior, not deployed network capacity.
- SQLCipher p50 was 75.458 µs for insert, 3.917 µs for indexed point read, 816.625 µs for raw-key reopen/close, and 239.000 µs for wrong-key failure. Argon2id at 64 MiB, t=3, p=2 measured 74,480.521 µs p50 and 82,172.650 µs p95.

Treat these as one-machine descriptive measurements. The benchmark reports memory observations, but its sequential modes share a process; no per-construction RSS conclusion is supported by this run.

### 3. Future and not yet measured

- Cross-machine replication and repeatability are pending. The current Mac data must not be generalized to other hardware or operating systems.
- The misuse-study snippets and code-derived line counts exist, but no controlled developer study has been run. LOC is descriptive, not a security or usability metric.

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
