from pathlib import Path

import pytest

from cyphra.crypto.engine import CryptoEngine
from cyphra.exceptions import ConfigurationError, ReplayDetectedError
from cyphra.storage.database import DatabaseManager


def test_sqlcipher_persists_ciphertext_only_and_reopens(tmp_path: Path) -> None:
    database_path = tmp_path / "alice.db"
    engine = CryptoEngine()
    sender = engine.generate_identity()
    recipient = engine.generate_identity()
    envelope = engine.encrypt_message(sender, recipient.bundle, b"local plaintext", conversation_id="c")

    database = DatabaseManager.from_passphrase(database_path, "a sufficiently long local passphrase")
    database.save_identity(sender)
    database.save_envelope(envelope, direction="outgoing")
    database.close()

    raw_file = database_path.read_bytes()
    assert not raw_file.startswith(b"SQLite format 3")
    assert b"local plaintext" not in raw_file

    reopened = DatabaseManager.from_passphrase(database_path, "a sufficiently long local passphrase")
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
    database = DatabaseManager.from_passphrase(tmp_path / "replay.db", "a sufficiently long local passphrase")
    database.save_envelope(envelope, direction="outgoing")
    with pytest.raises(ReplayDetectedError):
        database.save_envelope(envelope, direction="incoming")
    database.close()

