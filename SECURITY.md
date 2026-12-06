# Security policy and operational guidance

Cyphra 0.4.0 is a reference implementation. It has not received an independent cryptographic review, formal verification, or production deployment assessment. NIST-standardized ML-KEM-768 does not validate the whole protocol or implementation.

## Report a vulnerability

Do not disclose exploitable issues in public issue trackers. Report them privately to the repository maintainers through GitHub's security advisory channel. Include affected versions, reproducible steps, and impact. Avoid attaching real user secrets or message contents. Coordinate fixes and disclosure with affected downstream users.

## Safe API use

- Use the default v2 `seal`/`open` flow. Do not implement a classical-only fallback or negotiate a weaker suite.
- Verify a peer's signed `PublicBundle` and establish trust out of band before using it as `expected_sender` or as a recipient.
- Supply the same nonempty application context to seal and open. Scope it to the protocol and conversation or session.
- Use `seal_anonymous`/`open_anonymous` only where lack of sender identity is intentional.
- Rotate static recipient keys after suspected compromise. Recorded messages may be decryptable after compromise of the matching static private key.
- Keep private keys and plaintext out of logs, crash reports, telemetry, and relay processes. Python object destruction cannot guarantee full zeroization.

## Local database

`DatabaseManager.from_passphrase` derives a 32-byte SQLCipher key with Argon2id (64 MiB, 3 iterations, parallelism 2 by default) and stores a random 16-byte salt beside the database. The salt is not secret; preserve it with the database. The v2 store can hold private keypairs, fingerprint-approved public bundles, and sealed boxes. Protect the database, salt association, backups, passphrase, and host environment.

When calling `rotate_passphrase(..., params=...)`, store the selected `Argon2idParams` in application configuration and pass the same settings when reopening. The API does not persist KDF parameters in a self-describing header. SQLCipher protects database pages at rest; it does not protect a running process, unlocked memory, filesystem snapshots, swap, compromised backups, or a stolen passphrase.

## Relay boundary

The relay receives routing identity values, timing, message sizes, public bundles, and opaque sealed-box bytes. The WebSocket example holds live connection references and a process-local public directory; it immediately forwards to connected recipients and does not queue or persist payloads. The HTTP example handlers use process-local polling state. The SDK does not provide metadata privacy, traffic-analysis resistance, durable delivery, or a guarantee that every custom relay is content-blind.

## Cryptographic boundary

The default protocol uses X25519 + ML-KEM-768 for key establishment, HKDF-SHA384, AES-256-GCM, and Ed25519 signatures. Ed25519 authentication is classical. The experimental ML-DSA signer is not part of the default wire format. See [docs/PROTOCOL.md](docs/PROTOCOL.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).
