import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

bob = X25519PrivateKey.generate()
ephemeral = X25519PrivateKey.generate()
salt = os.urandom(32)
shared = ephemeral.exchange(bob.public_key())
key = HKDF(hashes.SHA384(), 32, salt, b"").derive(shared)
nonce = os.urandom(12)
ephemeral_public = ephemeral.public_key().public_bytes_raw()
ciphertext = AESGCM(key).encrypt(nonce, b"x" * 256, None)
wire = ephemeral_public + nonce + ciphertext
bob_shared = bob.exchange(X25519PublicKey.from_public_bytes(ephemeral_public))
bob_key = HKDF(hashes.SHA384(), 32, salt, b"").derive(bob_shared)
assert AESGCM(bob_key).decrypt(nonce, ciphertext, None) == b"x" * 256
