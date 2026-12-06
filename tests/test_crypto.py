from dataclasses import replace

import pytest

from cyphra.crypto.engine import CryptoEngine
from cyphra.exceptions import SignatureVerificationError
from cyphra.models import EncryptedEnvelope


def test_mlkem_hybrid_round_trip_and_canonical_wire_encoding() -> None:
    engine = CryptoEngine()
    sender = engine.generate_identity()
    recipient = engine.generate_identity()

    envelope = engine.encrypt_message(
        sender,
        recipient.bundle,
        b"quantum-resistant hello",
        conversation_id="conversation-1",
    )

    assert envelope.suite == "CYPHRA-HYBRID-X25519-MLKEM-768-AES-256-GCM"
    assert len(envelope.ephemeral_x25519_public_key) == 32
    assert len(envelope.mlkem_ciphertext) == 1088
    assert engine.decrypt_message(
        envelope=envelope, recipient=recipient, expected_sender=sender.bundle
    ) == (b"quantum-resistant hello")
    assert EncryptedEnvelope.from_bytes(envelope.to_bytes()).to_bytes() == envelope.to_bytes()


def test_sender_bundle_and_envelope_signatures_are_authenticated() -> None:
    engine = CryptoEngine()
    sender = engine.generate_identity()
    recipient = engine.generate_identity()
    envelope = engine.encrypt_message(
        sender, recipient.bundle, b"authenticated", conversation_id="c"
    )

    with pytest.raises(SignatureVerificationError):
        engine.decrypt_message(
            recipient,
            envelope,
            expected_sender=replace(
                sender.bundle, signing_public_key=recipient.bundle.signing_public_key
            ),
        )

    tampered = replace(
        envelope, ciphertext=envelope.ciphertext[:-1] + bytes([envelope.ciphertext[-1] ^ 1])
    )
    with pytest.raises(SignatureVerificationError):
        engine.decrypt_message(recipient, tampered, expected_sender=sender.bundle)

    # A forged ciphertext with a copied signature must fail before plaintext is returned.
    unsigned_tamper = replace(
        envelope, kdf_salt=bytes([envelope.kdf_salt[0] ^ 1]) + envelope.kdf_salt[1:]
    )
    with pytest.raises(SignatureVerificationError):
        engine.decrypt_message(recipient, unsigned_tamper, expected_sender=sender.bundle)


def test_wrong_hybrid_recipient_cannot_decrypt() -> None:
    engine = CryptoEngine()
    sender = engine.generate_identity()
    recipient = engine.generate_identity()
    wrong_recipient = engine.generate_identity()
    envelope = engine.encrypt_message(sender, recipient.bundle, b"secret", conversation_id="c")

    with pytest.raises(Exception) as error:
        engine.decrypt_message(wrong_recipient, envelope, expected_sender=sender.bundle)
    assert error.type.__name__ in {"EnvelopeError", "MessageAuthenticationError"}
