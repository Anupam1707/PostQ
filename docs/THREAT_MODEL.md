# Cyphra threat model (0.4.0)

## Assets

- Message plaintext and application context.
- Sender signing key, recipient X25519 and ML-KEM private keys, and local database key.
- Integrity of public bundles and sealed-box wire fields.
- Replay state maintained by the integrating application or local store.

## Adversaries

The protocol is designed to limit confidentiality and integrity exposure to a passive recorder, an untrusted relay, and an active network attacker who can observe, delay, reorder, replay, replace, or corrupt packets. It also considers later quantum attacks on recorded key-establishment traffic, assuming ML-KEM-768 remains secure.

The relay is not trusted with plaintext or private keys. It can deny service, observe metadata, drop or reorder packets, and provide malicious directory responses. The receiver must authenticate the sender bundle through application policy; a self-signed bundle fetched from the relay is not a trusted identity.

## Assumptions

- X25519, ML-KEM-768, HKDF-SHA384, AES-256-GCM, and Ed25519 behave as specified and the selected Python/native libraries are not compromised.
- Endpoints and operating systems are not compromised while keys or plaintext are in use.
- Applications protect private keys and database passphrases and verify peer bundles according to an explicit trust policy.
- The user supplies the same protocol-specific context for both seal and open.

## Protected properties

- **Content confidentiality against relay/network observers:** message keys are derived from both fresh ephemeral X25519 DH and ML-KEM-768 encapsulation output; content is encrypted with AES-256-GCM.
- **Transcript and message integrity:** v2 KDF inputs bind protocol version, suite, recipient public-key material, sender/recipient identifiers, context, ephemeral key, and ML-KEM ciphertext. GCM authenticates the header and ciphertext; a sender signature authenticates the serialized message.
- **Sender identity when using `open`:** the caller supplies a separately trusted sender bundle, and the implementation checks bundle, identity, and message signatures.
- **Local database confidentiality at rest:** SQLCipher encrypts the database using a passphrase-derived key, subject to the storage assumptions in `SECURITY.md`.

## Not protected

- Endpoint compromise, key theft, malicious application code, plaintext exposure, keylogging, memory dumps, weak/reused passphrases, or compromised backups.
- Metadata privacy, anonymity, traffic-analysis resistance, availability, delivery ordering, or relay correctness.
- Forward secrecy after compromise of the static recipient private key used to decrypt recorded envelopes.
- Post-quantum authentication. Ed25519 signatures are classical.
- Group or multi-device state, one-time prekeys, ratcheting, account recovery, revocation, or secure key transparency.

## Downgrade and replay

The core v2 API encodes a fixed hybrid suite and rejects unknown versions/suites; it does not negotiate a classical-only mode. `DatabaseManager` rejects duplicate stored message IDs, but applications must define replay policy across devices, backups, and database resets. Anonymous flows intentionally provide no trusted sender identity.

This threat model describes the implementation boundary; it is not a proof that the protocol meets these properties under a formal model.
