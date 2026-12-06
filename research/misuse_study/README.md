# Integration misuse study snippets

These compact examples perform the same nominal task: Alice-side code prepares a 256-byte message for Bob and Bob recovers it. They are illustrative integration examples, not an audit, security ranking, or claim that line count measures safety. Parameters and versions must accompany any paper table.

| Snippet | Construction | Explicit security decisions counted from the snippet | Security work left to the application |
| --- | --- | --- | --- |
| `cyphra_sdk.py` | v2 X25519 + ML-KEM-768, HKDF-SHA384 transcript, AES-256-GCM, Ed25519 sender signature | 2: recipient bundle; application context | Establish bundle trust, protect keys, provide replay/session policy |
| `pynacl_sealedbox.py` | PyNaCl SealedBox (anonymous recipient encryption) | 1: recipient public key | No sender identity, explicit application context, or replay policy; add separate authenticated signing and trust |
| `manual_cryptography.py` | Ephemeral X25519, HKDF-SHA384, AES-256-GCM | 8: X25519, salt, KDF hash/output/info, AEAD, nonce, AAD | No identity binding, signature, transcript, parser, replay handling, or framed ciphertext format |
| `kem_only.py` | ML-KEM-768 encapsulation followed by HKDF | 5: KEM, KDF hash/output/salt/info | Derives a key only; it does not encrypt or authenticate a message |

Run `python -m research.misuse_study` to print physical and nonblank Python LOC, byte counts, the counted decisions, and installed package versions. LOC is calculated from the checked-in source files at runtime. The decision count is a transparent manual classification encoded by the study script, not an objective measure of risk. All examples use a 256-byte payload where they actually encrypt a message. The KEM-only example does not encrypt that payload.

These examples intentionally expose common integration gaps for discussion. Do not copy them as production recipes. The only supported production message API in this package is the Cyphra v2 API; research baselines are not selectable by it.
