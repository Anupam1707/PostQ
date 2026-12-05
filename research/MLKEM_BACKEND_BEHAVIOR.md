# ML-KEM-768 backend behavior

The `pqcrypto.kem.ml_kem_768` adapter was exercised by
`tests/test_security_hardening.py::test_mlkem768_sizes_encaps_decaps_and_corruption_behavior`.

- public key: 1184 bytes;
- private key: 2400 bytes;
- ciphertext: 1088 bytes;
- shared secret: 32 bytes;
- corrupted ciphertext observation on 5 December 2026: `different_secret`.

`different_secret` means the installed binding accepted a same-length corrupted
ciphertext and returned a decapsulation result different from the original
shared secret. This is the expected implicit-rejection shape for a KEM
decapsulation API; the envelope's authenticated encryption and signature still
must reject the resulting message. The adapter also rejects malformed key and
ciphertext lengths before invoking the binding.
