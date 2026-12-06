from __future__ import annotations

import hashlib
import hmac
from dataclasses import replace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from hypothesis import given, settings
from hypothesis import strategies as st

from cyphra.constants import MAX_MESSAGE_BYTES, MAX_RELAY_FRAME_BYTES
from cyphra.crypto.backend import default_mlkem_backend
from cyphra.crypto.engine import CryptoEngine
from cyphra.examples.messaging.protocol import RelayPacket
from cyphra.exceptions import (
    CyphraError,
    InvalidKeyMaterial,
    ReplayDetectedError,
    SignatureVerificationError,
)
from cyphra.models import EncryptedEnvelope, PreKeyBundle, b64encode, canonical_json


def _flip(value: bytes) -> bytes:
    return bytes([value[0] ^ 1]) + value[1:]


def _flip_hex(value: str) -> str:
    replacement = "0" if value[0] != "0" else "1"
    return replacement + value[1:]


def _fixture() -> tuple[CryptoEngine, object, object, EncryptedEnvelope]:
    engine = CryptoEngine()
    sender = engine.generate_identity()
    recipient = engine.generate_identity()
    envelope = engine.encrypt_message(
        sender, recipient.bundle, b"mutation fixture", conversation_id="fixture"
    )
    return engine, sender, recipient, envelope


def _resign(sender: object, envelope: EncryptedEnvelope, **changes: object) -> EncryptedEnvelope:
    changed = replace(envelope, **changes, signature=b"")
    private_key = Ed25519PrivateKey.from_private_bytes(sender.signing_private_key)
    return replace(changed, signature=private_key.sign(canonical_json(changed.unsigned_dict())))


def _derive_for_envelope(
    engine: CryptoEngine, recipient: object, envelope: EncryptedEnvelope
) -> bytes:
    private_key = X25519PrivateKey.from_private_bytes(recipient.x25519_private_key)
    x_shared = private_key.exchange(
        X25519PublicKey.from_public_bytes(envelope.ephemeral_x25519_public_key)
    )
    mlkem_shared = engine._mlkem.decapsulate(recipient.mlkem_private_key, envelope.mlkem_ciphertext)
    return engine._derive_message_key(
        x_shared,
        mlkem_shared,
        envelope.kdf_salt,
        version=envelope.version,
        suite=envelope.suite,
        ephemeral_x25519_public_key=envelope.ephemeral_x25519_public_key,
        mlkem_ciphertext=envelope.mlkem_ciphertext,
        recipient_x25519_public_key=recipient.bundle.x25519_public_key,
        recipient_mlkem_public_key=recipient.bundle.mlkem_public_key,
        sender_id=envelope.sender_id,
        recipient_id=envelope.recipient_id,
        conversation_id=envelope.conversation_id,
    )


@pytest.mark.parametrize(
    ("field", "change"),
    [
        ("version", lambda e: replace(e, version=e.version + 1)),
        ("suite", lambda e: replace(e, suite=e.suite + "-MUTATED")),
        ("message_id", lambda e: replace(e, message_id=_flip_hex(e.message_id))),
        ("conversation_id", lambda e: replace(e, conversation_id=e.conversation_id + "-mutated")),
        ("created_at_ms", lambda e: replace(e, created_at_ms=e.created_at_ms ^ 1)),
        ("sender_id", lambda e: replace(e, sender_id=_flip_hex(e.sender_id))),
        ("recipient_id", lambda e: replace(e, recipient_id=_flip_hex(e.recipient_id))),
        ("recipient_key_id", lambda e: replace(e, recipient_key_id=_flip_hex(e.recipient_key_id))),
        (
            "sender_signing_public_key",
            lambda e: replace(e, sender_signing_public_key=_flip(e.sender_signing_public_key)),
        ),
        (
            "ephemeral_x25519_public_key",
            lambda e: replace(e, ephemeral_x25519_public_key=_flip(e.ephemeral_x25519_public_key)),
        ),
        ("mlkem_ciphertext", lambda e: replace(e, mlkem_ciphertext=_flip(e.mlkem_ciphertext))),
        ("kdf_salt", lambda e: replace(e, kdf_salt=_flip(e.kdf_salt))),
        ("nonce", lambda e: replace(e, nonce=_flip(e.nonce))),
        ("ciphertext", lambda e: replace(e, ciphertext=_flip(e.ciphertext))),
        ("signature", lambda e: replace(e, signature=_flip(e.signature))),
    ],
)
def test_every_envelope_field_mutation_is_rejected(field: str, change) -> None:
    engine, sender, recipient, envelope = _fixture()
    with pytest.raises(CyphraError):
        engine.decrypt_message(recipient, change(envelope), expected_sender=sender.bundle)


def test_decryption_requires_an_explicit_expected_sender() -> None:
    engine, _sender, recipient, envelope = _fixture()
    with pytest.raises(TypeError):
        engine.decrypt_message(recipient, envelope)  # type: ignore[call-arg]


@pytest.mark.parametrize(
    ("field", "change"),
    [
        ("version", lambda k: 2),
        ("suite", lambda k: k + "-changed"),
        ("ephemeral_x25519_public_key", lambda k: _flip(k)),
        ("mlkem_ciphertext", lambda k: _flip(k)),
        ("recipient_x25519_public_key", lambda k: _flip(k)),
        ("recipient_mlkem_public_key", lambda k: _flip(k)),
        ("sender_id", lambda k: _flip_hex(k)),
        ("recipient_id", lambda k: _flip_hex(k)),
        ("conversation_id", lambda k: k + "-changed"),
    ],
)
def test_each_kdf_transcript_field_changes_the_derived_key(field: str, change) -> None:
    engine, sender, recipient, envelope = _fixture()
    shared_x = b"x" * 32
    shared_pq = b"p" * 32
    kwargs = {
        "version": envelope.version,
        "suite": envelope.suite,
        "ephemeral_x25519_public_key": envelope.ephemeral_x25519_public_key,
        "mlkem_ciphertext": envelope.mlkem_ciphertext,
        "recipient_x25519_public_key": recipient.bundle.x25519_public_key,
        "recipient_mlkem_public_key": recipient.bundle.mlkem_public_key,
        "sender_id": sender.identity_id,
        "recipient_id": recipient.identity_id,
        "conversation_id": envelope.conversation_id,
    }
    baseline = engine._derive_message_key(shared_x, shared_pq, envelope.kdf_salt, **kwargs)
    kwargs[field] = change(kwargs[field])
    mutated = engine._derive_message_key(shared_x, shared_pq, envelope.kdf_salt, **kwargs)
    assert mutated != baseline, field


def test_key_commitment_rejects_changed_epk_or_kem_ciphertext_without_signature_check() -> None:
    engine, _sender, recipient, envelope = _fixture()
    original_aad = canonical_json(envelope.aad_dict())

    changed_epk = _flip(envelope.ephemeral_x25519_public_key)
    epk_envelope = replace(envelope, ephemeral_x25519_public_key=changed_epk)
    wrong_epk_key = _derive_for_envelope(engine, recipient, epk_envelope)
    with pytest.raises(InvalidTag):
        AESGCM(wrong_epk_key).decrypt(envelope.nonce, envelope.ciphertext, original_aad)

    changed_ct = _flip(envelope.mlkem_ciphertext)
    ct_envelope = replace(envelope, mlkem_ciphertext=changed_ct)
    try:
        wrong_ct_key = _derive_for_envelope(engine, recipient, ct_envelope)
    except InvalidKeyMaterial:
        # Some ML-KEM backends reject malformed ciphertexts instead of using
        # implicit rejection. Either behavior is a decryption failure.
        return
    with pytest.raises(InvalidTag):
        AESGCM(wrong_ct_key).decrypt(envelope.nonce, envelope.ciphertext, original_aad)


@pytest.mark.parametrize(
    "bad_ephemeral_key",
    [
        b"\x00" * 32,
        (2**255 - 19).to_bytes(32, "little"),
    ],
)
def test_low_order_and_noncanonical_ephemeral_keys_are_rejected(bad_ephemeral_key: bytes) -> None:
    engine, sender, recipient, envelope = _fixture()
    tampered = _resign(sender, envelope, ephemeral_x25519_public_key=bad_ephemeral_key)
    with pytest.raises(CyphraError):
        engine.decrypt_message(recipient, tampered, expected_sender=sender.bundle)


def test_forged_bundle_signature_and_substituted_expected_sender_are_rejected() -> None:
    engine, sender, recipient, envelope = _fixture()
    forged_bundle = replace(sender.bundle, signature=_flip(sender.bundle.signature))
    with pytest.raises(SignatureVerificationError):
        engine.verify_bundle(forged_bundle)
    with pytest.raises(SignatureVerificationError):
        engine.decrypt_message(recipient, envelope, expected_sender=recipient.bundle)


def test_rotated_recipient_key_is_rejected() -> None:
    engine, sender, recipient, envelope = _fixture()
    rotated = engine.generate_identity()
    rotated_same_identity = replace(rotated, identity_id=recipient.identity_id)
    with pytest.raises(CyphraError):
        engine.decrypt_message(rotated_same_identity, envelope, expected_sender=sender.bundle)


def test_stale_and_future_timestamps_are_rejected() -> None:
    now = 1_000.0
    engine = CryptoEngine(clock=lambda: now, max_message_age_seconds=60, max_future_skew_seconds=5)
    sender = engine.generate_identity()
    recipient = engine.generate_identity()
    envelope = engine.encrypt_message(
        sender,
        recipient.bundle,
        b"timestamp",
        conversation_id="clock",
        created_at_ms=int(now * 1000),
    )
    with pytest.raises(ReplayDetectedError):
        engine.decrypt_message(
            recipient,
            replace(envelope, created_at_ms=0),
            expected_sender=sender.bundle,
        )
    with pytest.raises(ReplayDetectedError):
        engine.decrypt_message(
            recipient,
            replace(envelope, created_at_ms=int((now + 10) * 1000)),
            expected_sender=sender.bundle,
        )


def test_malformed_serialized_inputs_raise_sdk_errors() -> None:
    engine, _sender, _recipient, envelope = _fixture()
    malformed_values = [b"", b"{", b"[]", b"not-json", b'{"version":']
    for value in malformed_values:
        with pytest.raises(CyphraError):
            EncryptedEnvelope.from_bytes(value)
        with pytest.raises(CyphraError):
            PreKeyBundle.from_bytes(value)

    envelope_dict = envelope.to_dict()
    envelope_dict["nonce"] = "%%%"
    with pytest.raises(CyphraError):
        EncryptedEnvelope.from_dict(envelope_dict)

    envelope_dict = envelope.to_dict()
    envelope_dict["ciphertext"] = b64encode(b"x" * (MAX_MESSAGE_BYTES + 17))
    with pytest.raises(CyphraError):
        EncryptedEnvelope.from_dict(envelope_dict)

    with pytest.raises(ValueError):
        RelayPacket.from_mapping(
            {
                "type": "relay",
                "version": 1,
                "message_id": "m",
                "sender_id": envelope.sender_id,
                "recipient_id": envelope.recipient_id,
                "payload": b64encode(b"x" * (MAX_RELAY_FRAME_BYTES + 1)),
            }
        )


@pytest.mark.parametrize(
    "field_value",
    [
        ("version", "1"),
        ("version", True),
        ("suite", 1),
        ("message_id", 1),
        ("conversation_id", None),
        ("created_at_ms", "1"),
        ("created_at_ms", True),
        ("sender_signing_public_key", 1),
        ("ciphertext", None),
    ],
)
def test_wrong_envelope_field_types_are_rejected(field_value: tuple[str, object]) -> None:
    _engine, _sender, _recipient, envelope = _fixture()
    field, value = field_value
    malformed = envelope.to_dict()
    malformed[field] = value
    with pytest.raises(CyphraError):
        EncryptedEnvelope.from_dict(malformed)


@settings(max_examples=50, deadline=None)
@given(
    payload=st.binary(min_size=1, max_size=1024),
    conversation_id=st.text(
        alphabet=st.characters(blacklist_categories=("Cs",)),
        min_size=1,
        max_size=64,
    ),
)
def test_property_hybrid_round_trip(payload: bytes, conversation_id: str) -> None:
    engine = CryptoEngine()
    sender = engine.generate_identity()
    recipient = engine.generate_identity()
    envelope = engine.encrypt_message(
        sender, recipient.bundle, payload, conversation_id=conversation_id
    )
    assert engine.decrypt_message(recipient, envelope, expected_sender=sender.bundle) == payload


@settings(max_examples=50, deadline=None)
@given(data=st.binary(max_size=4096))
def test_property_random_and_mutated_parsers_only_raise_sdk_errors(data: bytes) -> None:
    for parser in (EncryptedEnvelope.from_bytes, PreKeyBundle.from_bytes):
        try:
            parser(data)
        except CyphraError:
            pass
        except Exception as exc:  # pragma: no cover - assertion gives the failure detail
            pytest.fail(f"parser raised non-SDK exception {type(exc).__name__}: {exc}")


def test_rfc7748_x25519_vector() -> None:
    alice_private = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    )
    bob_private = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    expected_alice_public = bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    )
    expected_bob_public = bytes.fromhex(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    )
    expected_shared = bytes.fromhex(
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    )
    alice = X25519PrivateKey.from_private_bytes(alice_private)
    bob = X25519PrivateKey.from_private_bytes(bob_private)
    alice_public = alice.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    bob_public = bob.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    assert alice_public == expected_alice_public
    assert bob_public == expected_bob_public
    assert alice.exchange(bob.public_key()) == expected_shared
    assert bob.exchange(alice.public_key()) == expected_shared


def test_rfc8032_ed25519_vector() -> None:
    secret = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    expected_public = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    expected_signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    private = Ed25519PrivateKey.from_private_bytes(secret)
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    assert public == expected_public
    assert private.sign(b"") == expected_signature


def test_nist_aes256_gcm_vector() -> None:
    key = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    nonce = bytes.fromhex("cafebabefacedbaddecaf888")
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    plaintext = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39"
    )
    expected_ciphertext = bytes.fromhex(
        "522dc1f099567d07f47f37a32a84427d"
        "643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838"
        "c5f61e6393ba7a0abcc9f662"
    )
    expected_tag = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")
    encrypted = AESGCM(key).encrypt(nonce, plaintext, aad)
    assert encrypted[:-16] == expected_ciphertext
    assert encrypted[-16:] == expected_tag


def _independent_hkdf_sha384(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha384).digest()
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha384).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def test_hkdf_sha384_matches_independent_hmac_implementation() -> None:
    ikm = bytes(range(1, 65))
    salt = bytes(range(65, 97))
    info = b"cyphra-independent-hkdf-test"
    expected = _independent_hkdf_sha384(ikm, salt, info, 96)
    actual = HKDF(algorithm=hashes.SHA384(), length=96, salt=salt, info=info).derive(ikm)
    assert actual == expected


def test_mlkem768_sizes_encaps_decaps_and_corruption_behavior(capsys) -> None:
    backend = default_mlkem_backend()
    public_key, private_key = backend.generate_keypair()
    ciphertext, shared_secret = backend.encapsulate(public_key)
    assert len(public_key) == 1184
    assert len(private_key) == 2400
    assert len(ciphertext) == 1088
    assert len(shared_secret) == 32
    assert backend.decapsulate(private_key, ciphertext) == shared_secret

    corrupted = _flip(ciphertext)
    try:
        corrupted_secret = backend.decapsulate(private_key, corrupted)
    except InvalidKeyMaterial:
        behavior = "exception"
    else:
        assert corrupted_secret != shared_secret
        behavior = "different_secret"
    print(f"mlkem_corrupted_ciphertext_behavior={behavior}")
