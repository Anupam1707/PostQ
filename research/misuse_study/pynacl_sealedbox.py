from nacl.public import PrivateKey, SealedBox

bob = PrivateKey.generate()
wire = SealedBox(bob.public_key).encrypt(b"x" * 256)
message = SealedBox(bob).decrypt(wire)
assert message == b"x" * 256
