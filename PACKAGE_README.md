# Cyphra

Cyphra is a Python SDK for application-layer encrypted messages. Its default sealed-box protocol combines ephemeral X25519 and NIST ML-KEM-768, derives keys using transcript-bound HKDF-SHA384, encrypts with AES-256-GCM, and signs authenticated messages with Ed25519. The API does not negotiate down to a single KEM.

```python
from cyphra import generate_keypair, open, seal

alice = generate_keypair()
bob = generate_keypair()
context = b"chat-message/v1"
box = seal(
    b"hello",
    recipient=bob.public_bundle(),
    sender=alice,
    context=context,
)
assert (
    open(
        box,
        recipient=bob,
        expected_sender=alice.public_bundle(),
        context=context,
    )
    == b"hello"
)
```

The application is responsible for establishing trust in `expected_sender`. Anonymous messaging is a separate, explicitly weaker API (`seal_anonymous` and `open_anonymous`).

Install with `python -m pip install cyphra`. Python 3.10–3.13 are supported. SQLCipher and ML-KEM-768 are required runtime dependencies. Local persistence is available in `cyphra.store.DatabaseManager` and uses SQLCipher with an Argon2id-derived key. It can store and validate private v2 keypairs and sealed boxes.

The optional relay example lives under `cyphra.examples.messaging`. It forwards opaque payloads but retains transient routing and connection state and exposes metadata. Applications can supply their own transport and user interface.

This is a reference SDK without an independent security audit or formal proof. It does not provide a Double Ratchet, one-time prekeys, post-quantum authentication, metadata privacy, group messaging, or forward secrecy after compromise of static recipient keys. Read the repository security and threat-model documents before deployment.
