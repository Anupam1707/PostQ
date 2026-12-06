import logging
from pathlib import Path

import pytest

from cyphra.crypto.engine import CryptoEngine
from cyphra.exceptions import ConfigurationError, ReplayDetectedError
from cyphra.store import DatabaseManager


def test_sqlcipher_persists_ciphertext_only_and_reopens(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    database_path = tmp_path / "alice.db"
    engine = CryptoEngine()
    sender = engine.generate_identity()
    recipient = engine.generate_identity()
    envelope = engine.encrypt_message(
        sender, recipient.bundle, b"local plaintext", conversation_id="c"
    )

    database = DatabaseManager.from_passphrase(
        database_path, "a sufficiently long local passphrase"
    )
    database.save_identity(sender)
    database.save_envelope(envelope, direction="outgoing")
    database.close()

    for sidecar in tmp_path.glob("alice.db*"):
        assert b"local plaintext" not in sidecar.read_bytes()
    salt_file = tmp_path / "alice.db.salt"
    assert salt_file.exists()
    assert b"local plaintext" not in salt_file.read_bytes()
    assert "local plaintext" not in caplog.text

    reopened = DatabaseManager.from_passphrase(
        database_path, "a sufficiently long local passphrase"
    )
    assert reopened.load_identity().identity_id == sender.identity_id
    assert reopened.list_envelopes()[0].message_id == envelope.message_id
    reopened.close()

    with pytest.raises(ConfigurationError):
        DatabaseManager.from_passphrase(database_path, "a different long passphrase")


def test_duplicate_message_ids_are_rejected(tmp_path: Path) -> None:
    engine = CryptoEngine()
    sender = engine.generate_identity()
    recipient = engine.generate_identity()
    envelope = engine.encrypt_message(sender, recipient.bundle, b"one", conversation_id="c")
    database = DatabaseManager.from_passphrase(
        tmp_path / "replay.db", "a sufficiently long local passphrase"
    )
    database.save_envelope(envelope, direction="outgoing")
    with pytest.raises(ReplayDetectedError):
        database.save_envelope(envelope, direction="incoming")
    database.close()
