# Cyphra 0.4 sealed-box protocol

This document specifies the public 0.4.0 seal/open wire format. All
integers in length prefixes are unsigned 32-bit big-endian (len32(value)).
Version in the wire header is unsigned 16-bit big-endian; version in the HKDF
transcript is unsigned 32-bit big-endian.

## Wire format

A serialized box is the concatenation:

    SEAL_MAGIC = ASCII("CYPHRA-SEAL") || 0x00
    u16be(version = 2)
    len32(suite_utf8)
    len32(message_id)                     # 16 random bytes
    len32(sender_identity_id)             # 32 bytes, or empty for anonymous
    len32(recipient_identity_id)           # 32 bytes
    len32(recipient_key_id)                # 16 bytes
    len32(context_hash)                    # SHA-256(context domain || len32(context))
    len32(sender_signing_public_key)       # 32 bytes, or empty for anonymous
    len32(ephemeral_x25519_public_key)     # 32 bytes
    len32(mlkem_ciphertext)                 # ML-KEM-768: 1088 bytes
    len32(kdf_salt)                        # 32 random bytes
    len32(nonce)                           # 12 random bytes
    len32(ciphertext)                      # AES-256-GCM output, 16-byte tag included
    len32(signature)                       # Ed25519: 64 bytes, or empty for anonymous

The suite is CYPHRA-SEAL-X25519-MLKEM-768-AES-256-GCM-ED25519. No field
is inferred or omitted from the serialized form. Parsers reject truncated
fields, trailing bytes, unsupported versions/suites, invalid lengths, and
boxes larger than MAX_SEALED_BOX_BYTES.

The GCM associated data is the same prefix through kdf_salt, excluding
nonce, ciphertext, and signature. GCM authenticates its nonce as part of the
AEAD operation. The Ed25519 signature covers the full serialized unsigned
box, including nonce and ciphertext, under signing context
cyphra/sealed-box/v2.

## Hybrid key derivation

The shared secret inputs are:

    ikm = _KEM_DOMAIN
          || len32(x25519_shared_secret)
          || len32(mlkem_shared_secret)

    _KEM_DOMAIN = ASCII("Cyphra hybrid KEM v2") || 0x00
    salt = kdf_salt

The exact HKDF-SHA-384 info field order is:

    info = _KEM_DOMAIN
           || len32(version_u32_be)                 # 2 encoded as 00 00 00 02
           || len32(suite_utf8)
           || len32(ephemeral_x25519_public_key)
           || len32(mlkem_ciphertext)
           || len32(recipient_x25519_public_key)
           || len32(recipient_mlkem_public_key)
           || len32(sender_identity_id)             # empty only for anonymous seal
           || len32(recipient_identity_id)
           || len32(application_context)

application_context is required, binary, non-empty, and at most 4096 bytes.
Its domain-separated SHA-256 hash is carried in the box and authenticated as
associated data. Applications should use a stable, unique context such as
b"product/component/version"; changing it prevents opening the box.

    message_key = HKDF-SHA-384(
        salt=kdf_salt,
        ikm=ikm,
        info=info,
        length=32,
    )

The sender and receiver use the recipient public keys from the signed bundle
and the same sender/recipient IDs, context, ephemeral public key, KEM
ciphertext, version, and suite. See
[vectors/cyphra-hybrid-kdf-v2.json](../vectors/cyphra-hybrid-kdf-v2.json)
for a fixed vector checked against an independent HMAC-based HKDF
implementation.

## Signed bundles and sender authentication

A PublicBundle binds the hybrid public key, Ed25519 public key, identity ID,
key ID, version, and suite with a detached Ed25519 signature under context
cyphra/sealed-bundle/v2. Its fingerprint is SHA-256 over its canonical JSON
encoding and is intended for an out-of-band comparison.

open(..., expected_sender=...) requires the caller's independently trusted
bundle and checks both the bundle and the box signature before deriving the
message key. There is no default anonymous opening. Unsigned boxes are created
with the distinct seal_anonymous API and opened with open_anonymous; that API
does not authenticate who created the box.

## KEM-only API

HybridKEM.encapsulate and HybridKEM.decapsulate return a 32-byte context-bound
key and a typed ciphertext object. The caller supplies the same context and
optional sender/recipient IDs on both sides. Raw X25519 and ML-KEM shared
secrets are not returned. Public functions validate ML-KEM sizes, reject
all-zero and non-canonical X25519 points, and fail if X25519 returns an
all-zero shared secret.

## Limits and replay

Opening a box does not maintain replay state: replayed boxes decrypt again.
The application or encrypted store must enforce replay policy. The 0.4
SQLCipher store rejects duplicate box message IDs. The format does not provide
forward secrecy after static recipient-key compromise, post-quantum
authentication, metadata privacy, or a ratchet; see [LIMITATIONS.md](../LIMITATIONS.md).

The 0.3 messaging envelope remains available through deprecated compatibility
imports for one release. Its prior version-1 KDF transcript is retained below
for migration readers; new integrations should use the v2 sealed-box format.

## Legacy 0.3 messaging KDF transcript

The old CryptoEngine format used canonical JSON for its envelope and the
binary transcript below:

    salt = kdf_salt
    ikm = _KDF_DOMAIN || len32(x_shared) || x_shared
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
