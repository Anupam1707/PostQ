# Cyphra protocol transcript binding

This document defines the version-1 message-key derivation used by `CryptoEngine`.
The serialized envelope is canonical JSON, but the KDF transcript is a binary
length-prefixed sequence. Every `len32(x)` is a four-byte unsigned big-endian
length followed by the bytes of `x`.

## Hybrid inputs

The HKDF-SHA-384 inputs are:

```text
salt = kdf_salt

ikm = _KDF_DOMAIN
      || len32(x_shared) || x_shared
      || len32(mlkem_shared) || mlkem_shared

info = _KDF_DOMAIN
       || len32(version_u32_be)
       || len32(suite_utf8)
       || len32(ephemeral_x25519_public_key)
       || len32(mlkem_ciphertext)
       || len32(recipient_x25519_public_key)
       || len32(recipient_mlkem_public_key)
       || len32(sender_id_utf8)
       || len32(recipient_id_utf8)
       || len32(conversation_id_utf8)

message_key = HKDF-SHA-384(
    salt=salt,
    ikm=ikm,
    info=info,
    length=32,
)
```

`version_u32_be` is the protocol version encoded with `struct.pack(">I", version)`.
The fields in `info` must appear in exactly the order shown. The sender passes
the recipient public keys from the verified `PreKeyBundle`; the recipient passes
the same public keys from its local identity bundle. The sender and recipient
also pass the envelope's version, suite, IDs, and conversation ID.

## Key-agreement checks

The X25519 shared secret must be exactly 32 bytes and must not be all zero. A
low-order or otherwise invalid peer public key is rejected before message-key
derivation. ML-KEM-768 ciphertext and shared-secret sizes are validated by the
backend adapter.

## Authentication

Envelope decryption requires an explicitly supplied, independently trusted
`expected_sender` bundle. Verifying only the signing key carried inside the
envelope would authenticate the envelope to itself and is not sufficient.
