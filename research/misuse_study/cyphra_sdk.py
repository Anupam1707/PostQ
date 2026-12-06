from cyphra import generate_keypair, open, seal

alice = generate_keypair()
bob = generate_keypair()
context = b"study/message/v1"
wire = seal(b"x" * 256, recipient=bob.public_bundle(), sender=alice, context=context)
message = open(wire, recipient=bob, expected_sender=alice.public_bundle(), context=context)
assert message == b"x" * 256
