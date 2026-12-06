from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768

public_key, private_key = ml_kem_768.keygen()
kem_ciphertext, shared_secret = ml_kem_768.encaps(public_key)
message_key = HKDF(hashes.SHA384(), 32, None, b"message").derive(shared_secret)
assert len(message_key) == 32 and len(kem_ciphertext) == 1088
