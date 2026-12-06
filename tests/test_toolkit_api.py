from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from cyphra import generate_keypair, open, open_anonymous, seal, seal_anonymous
from cyphra.aead import decrypt as aead_decrypt
from cyphra.aead import encrypt as aead_encrypt
from cyphra.constants import SEAL_SUITE
from cyphra.exceptions import (
    ContextMismatchError,
    CyphraError,
    ReplayDetectedError,
    SignatureVerificationError,
)
from cyphra.experimental import HybridEd25519MLDSA65Signer
from cyphra.kdf import (
    Argon2idParams,
    derive_argon2id,
    length_prefix,
)
from cyphra.kem import HybridKEM, HybridKEMCiphertext, HybridKEMPublicKey, _derive_key
from cyphra.seal import PublicBundle, SealedBox
from cyphra.sign import Ed25519Signer
from cyphra.store import DatabaseManager


def test_signed_seal_open_and_context_binding() -> None:
    sender = generate_keypair()
    recipient = generate_keypair()
    ciphertext = seal(
        b"hello toolkit",
        recipient=recipient.public_bundle(),
        sender=sender,
        context=b"example/app/v1",
    )
    assert (
        open(
            ciphertext,
            recipient=recipient,
            expected_sender=sender.public_bundle(),
            context=b"example/app/v1",
        )
        == b"hello toolkit"
    )
    with pytest.raises(ContextMismatchError):
        open(
            ciphertext,
            recipient=recipient,
            expected_sender=sender.public_bundle(),
            context=b"example/app/v2",
        )


def test_expected_sender_is_mandatory_and_anonymous_is_separate() -> None:
    sender = generate_keypair()
    recipient = generate_keypair()
    box = seal_anonymous(b"unsigned", recipient=recipient.public_bundle(), context=b"app/v1")
    with pytest.raises(CyphraError):
        seal(b"unsigned", recipient=recipient.public_bundle(), sender=None, context=b"app/v1")
    with pytest.raises(TypeError):
        open(box, recipient=recipient, context=b"app/v1")  # type: ignore[call-arg]
    with pytest.raises(SignatureVerificationError):
        open(box, recipient=recipient, expected_sender=sender.public_bundle(), context=b"app/v1")
    assert open_anonymous(box, recipient=recipient, context=b"app/v1") == b"unsigned"


def test_open_allows_replay_but_store_rejects_duplicate(tmp_path: Path) -> None:
    sender = generate_keypair()
    recipient = generate_keypair()
    box = seal(
        b"same message", recipient=recipient.public_bundle(), sender=sender, context=b"app/v1"
    )
    assert (
        open(box, recipient=recipient, expected_sender=sender.public_bundle(), context=b"app/v1")
        == b"same message"
    )
    assert (
        open(box, recipient=recipient, expected_sender=sender.public_bundle(), context=b"app/v1")
        == b"same message"
    )
    database = DatabaseManager.from_passphrase(
        tmp_path / "sealed.db", "a sufficiently long passphrase"
    )
    database.save_sealed_box(box)
    assert database.has_sealed_box(SealedBox.from_bytes(box).message_id)
    assert database.load_sealed_box(SealedBox.from_bytes(box).message_id) == box
    with pytest.raises(ReplayDetectedError):
        database.save_sealed_box(box)
    assert database.format_version == 2
    assert database.check_format_version()
    database.close()


def test_store_rekey_and_passphrase_rotation(tmp_path: Path) -> None:
    path = tmp_path / "rotation.db"
    database = DatabaseManager.from_passphrase(path, "old sufficiently long passphrase")
    database.rotate_passphrase("new sufficiently long passphrase")
    database.close()
    with pytest.raises(CyphraError):
        DatabaseManager.from_passphrase(path, "old sufficiently long passphrase")
    reopened = DatabaseManager.from_passphrase(path, "new sufficiently long passphrase")
    assert reopened.check_format_version(2)
    reopened.close()


def test_store_keypair_round_trip_and_message_open(tmp_path: Path) -> None:
    sender = generate_keypair()
    recipient = generate_keypair()
    database = DatabaseManager.from_passphrase(
        tmp_path / "identities.db", "a separate long database passphrase"
    )
    database.save_keypair(recipient)
    restored = database.load_keypair()
    assert restored.public_bundle() == recipient.public_bundle()
    trusted = sender.public_bundle()
    with pytest.raises(CyphraError):
        database.save_trusted_bundle(trusted, expected_fingerprint="unapproved")
    database.save_trusted_bundle(trusted, expected_fingerprint=trusted.fingerprint)
    assert database.load_trusted_bundle(trusted.identity_id) == trusted
    box = seal(
        b"persisted identity",
        recipient=recipient.public_bundle(),
        sender=sender,
        context=b"store-test/v1",
    )
    assert (
        open(
            box,
            recipient=restored,
            expected_sender=sender.public_bundle(),
            context=b"store-test/v1",
        )
        == b"persisted identity"
    )
    database.close()


def test_ed25519_context_separated_signer() -> None:
    signer = Ed25519Signer.generate()
    message = b"signed bytes"
    signature = signer.sign(message, context=b"test/a")
    Ed25519Signer.verify(signer.public_key, message, signature, context=b"test/a")
    with pytest.raises(CyphraError):
        Ed25519Signer.verify(signer.public_key, message, signature, context=b"test/b")
    assert "redacted" in repr(signer)


def test_experimental_hybrid_signer_binding() -> None:
    signer = HybridEd25519MLDSA65Signer.generate()
    message = b"hybrid signature test"
    signature = signer.sign(message, context=b"test/ml-dsa")
    HybridEd25519MLDSA65Signer.verify(
        signer.public_key,
        message,
        signature,
        context=b"test/ml-dsa",
    )
    with pytest.raises(CyphraError):
        HybridEd25519MLDSA65Signer.verify(
            signer.public_key,
            message + b"!",
            signature,
            context=b"test/ml-dsa",
        )
    assert "redacted" in repr(signer)


def test_aes256_gcm_wrapper_round_trip() -> None:
    key = bytes(range(32))
    value = aead_encrypt(key, b"plaintext", aad=b"application")
    assert aead_decrypt(key, value, aad=b"application") == b"plaintext"
    with pytest.raises(CyphraError):
        aead_decrypt(key, value, aad=b"different")
    assert repr(value) == "AeadCiphertext(<redacted>)"


def test_argon2id_known_answer_vector() -> None:
    result = derive_argon2id(
        b"correct horse battery staple",
        salt=bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        params=Argon2idParams(memory_cost_kib=32, time_cost=2, parallelism=1, hash_length=32),
    )
    assert result.hex() == "1e5579a1bb8d903890049babb3a95c6076d72c05490b19f5efd7a2fe3ec6b924"


def test_seal_wire_format_vector() -> None:
    vector_path = Path(__file__).parents[1] / "vectors" / "cyphra-seal-v2-wire.json"
    vector = json.loads(vector_path.read_text())
    fields = vector["fields"]

    def repeated(name: str) -> bytes:
        pattern = fields[name]
        return bytes.fromhex(pattern["byte_hex"]) * pattern["repeat"]

    box = SealedBox(
        suite=SEAL_SUITE,
        message_id=bytes.fromhex(fields["message_id_hex"]),
        sender_identity_id=bytes.fromhex(fields["sender_identity_id_hex"]),
        recipient_identity_id=repeated("recipient_identity_id_pattern"),
        recipient_key_id=repeated("recipient_key_id_pattern"),
        context_hash=repeated("context_hash_pattern"),
        sender_signing_public_key=bytes.fromhex(fields["sender_signing_public_key_hex"]),
        ephemeral_x25519_public_key=repeated("ephemeral_x25519_public_key_pattern"),
        mlkem_ciphertext=repeated("mlkem_ciphertext_pattern"),
        kdf_salt=repeated("kdf_salt_pattern"),
        nonce=repeated("nonce_pattern"),
        ciphertext=bytes.fromhex(fields["ciphertext_hex"]),
        signature=bytes.fromhex(fields["signature_hex"]),
    )
    raw = box.to_bytes()
    assert len(raw) == vector["expected_wire_bytes"]
    assert hashlib.sha256(raw).hexdigest() == vector["expected_wire_sha256"]
    assert SealedBox.from_bytes(raw) == box


def test_hybrid_kdf_vector_matches_independent_hmac_hkdf() -> None:
    vector = json.loads(
        (Path(__file__).parents[1] / "vectors" / "cyphra-hybrid-kdf-v2.json").read_text()
    )
    fields = vector["info_fields_in_order"]
    info_values = []
    for field in fields:
        if "hex" in field:
            info_values.append(bytes.fromhex(field["hex"]))
        elif "utf8" in field:
            info_values.append(field["utf8"].encode("utf-8"))
        else:
            info_values.append(bytes.fromhex(field["byte_hex"]) * field["repeat"])
    x_shared, mlkem_shared = (
        bytes.fromhex(item["byte_hex"]) * item["repeat"] for item in vector["ikm_fields"]
    )
    salt_pattern = vector["salt_pattern"]
    salt = bytes.fromhex(salt_pattern["byte_hex"]) * salt_pattern["repeat"]
    ikm = (
        bytes.fromhex(vector["domain_hex"]) + length_prefix(x_shared) + length_prefix(mlkem_shared)
    )
    info = bytes.fromhex(vector["domain_hex"]) + b"".join(
        length_prefix(value) for value in info_values
    )
    prk = hmac.new(salt, ikm, hashlib.sha384).digest()
    independent = hmac.new(prk, info + b"\x01", hashlib.sha384).digest()[: vector["output_bytes"]]
    assert independent.hex() == vector["expected_key_hex"]

    recipient = HybridKEMPublicKey(b"\x06" * 32, b"\x07" * 1184)
    protocol_fields = info_values
    result = _derive_key(
        x_shared,
        mlkem_shared,
        salt=salt,
        ephemeral_x25519_public_key=protocol_fields[2],
        mlkem_ciphertext=protocol_fields[3],
        recipient=recipient,
        sender_id=protocol_fields[6],
        recipient_id=protocol_fields[7],
        context=protocol_fields[8],
    )
    assert result == independent


def test_hybrid_kdf_binds_each_variable_transcript_field() -> None:
    kem = HybridKEM()
    recipient = kem.generate_keypair().public_key
    alternate_recipient = kem.generate_keypair().public_key
    values = {
        "x_shared": b"x" * 32,
        "mlkem_shared": b"m" * 32,
        "salt": b"s" * 32,
        "ephemeral_x25519_public_key": recipient.x25519_public_key,
        "mlkem_ciphertext": b"c" * 1088,
        "recipient": recipient,
        "sender_id": b"sender-1",
        "recipient_id": b"recipient-1",
        "context": b"context-1",
    }

    def derive(**changes: object) -> bytes:
        arguments = {**values, **changes}
        return _derive_key(
            arguments["x_shared"],
            arguments["mlkem_shared"],
            salt=arguments["salt"],
            ephemeral_x25519_public_key=arguments["ephemeral_x25519_public_key"],
            mlkem_ciphertext=arguments["mlkem_ciphertext"],
            recipient=arguments["recipient"],
            sender_id=arguments["sender_id"],
            recipient_id=arguments["recipient_id"],
            context=arguments["context"],
        )

    baseline = derive()
    mutations = (
        {"x_shared": b"X" * 32},
        {"mlkem_shared": b"M" * 32},
        {"salt": b"S" * 32},
        {"ephemeral_x25519_public_key": alternate_recipient.x25519_public_key},
        {"mlkem_ciphertext": b"C" * 1088},
        {
            "recipient": HybridKEMPublicKey(
                alternate_recipient.x25519_public_key, recipient.mlkem_public_key
            )
        },
        {
            "recipient": HybridKEMPublicKey(
                recipient.x25519_public_key, alternate_recipient.mlkem_public_key
            )
        },
        {"sender_id": b"sender-2"},
        {"recipient_id": b"recipient-2"},
        {"context": b"context-2"},
    )
    assert all(derive(**mutation) != baseline for mutation in mutations)


def test_hybrid_kem_context_and_low_order_key_checks() -> None:
    kem = HybridKEM()
    recipient = kem.generate_keypair()
    ciphertext, key = kem.encapsulate(
        recipient.public_key,
        context=b"library/v1",
        sender_id=b"sender",
        recipient_id=b"recipient",
    )
    assert (
        kem.decapsulate(
            recipient.private_key,
            ciphertext,
            context=b"library/v1",
            sender_id=b"sender",
            recipient_id=b"recipient",
        )
        == key
    )
    assert (
        kem.decapsulate(
            recipient.private_key,
            ciphertext,
            context=b"library/v2",
            sender_id=b"sender",
            recipient_id=b"recipient",
        )
        != key
    )
    for bad in (b"\x00" * 32, (2**255 - 19).to_bytes(32, "little")):
        with pytest.raises(CyphraError):
            HybridKEMCiphertext(bad, ciphertext.mlkem_ciphertext, ciphertext.kdf_salt)
    low_order = HybridKEMPublicKey(b"\x01" + b"\x00" * 31, recipient.public_key.mlkem_public_key)
    with pytest.raises(CyphraError):
        kem.encapsulate(low_order, context=b"library/v1")


def test_every_wire_byte_and_bit_class_mutation_is_typed_failure() -> None:
    sender = generate_keypair()
    recipient = generate_keypair()
    raw = seal(
        b"mutate every bit class",
        recipient=recipient.public_bundle(),
        sender=sender,
        context=b"fuzz/v1",
    )
    for offset in range(len(raw)):
        for bit in (1, 2, 4, 8, 16, 32, 64, 128):
            changed = bytearray(raw)
            changed[offset] ^= bit
            with pytest.raises(CyphraError):
                open(
                    bytes(changed),
                    recipient=recipient,
                    expected_sender=sender.public_bundle(),
                    context=b"fuzz/v1",
                )


@settings(max_examples=40, deadline=None)
@given(plaintext=st.binary(min_size=1, max_size=512), context=st.binary(min_size=1, max_size=64))
def test_hypothesis_seal_round_trip(plaintext: bytes, context: bytes) -> None:
    sender = generate_keypair()
    recipient = generate_keypair()
    box = seal(plaintext, recipient=recipient.public_bundle(), sender=sender, context=context)
    assert (
        open(box, recipient=recipient, expected_sender=sender.public_bundle(), context=context)
        == plaintext
    )


@settings(max_examples=200, deadline=None)
@given(data=st.binary(max_size=4096))
def test_hypothesis_parser_never_raises_untyped_error(data: bytes) -> None:
    try:
        SealedBox.from_bytes(data)
    except CyphraError:
        pass


def test_public_bundle_wire_round_trip_and_fingerprint() -> None:
    keys = generate_keypair()
    bundle = keys.public_bundle()
    parsed = PublicBundle.from_bytes(bundle.to_bytes())
    assert parsed == bundle
    assert parsed.fingerprint == bundle.fingerprint
