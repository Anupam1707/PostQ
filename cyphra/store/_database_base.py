"""Core SQLCipher-backed local store.

This module owns persistence only.  It never receives plaintext and has no
dependency on the WebSocket broker.  A missing SQLCipher driver is a fatal
configuration error; silently falling back to SQLite would violate the
platform's at-rest encryption guarantee.
"""

from __future__ import annotations

import os
import stat
import threading
import time
from pathlib import Path
from typing import Any

from argon2.low_level import Type, hash_secret_raw

from cyphra.exceptions import (
    ConfigurationError,
    DependencyUnavailableError,
    InvalidKeyMaterial,
    ReplayDetectedError,
)
from cyphra.models import (
    EncryptedEnvelope,
    PreKeyBundle,
    PrivateIdentityMaterial,
)

try:
    from sqlcipher3 import dbapi2 as _sqlcipher
except ImportError:  # pragma: no cover - exercised on installations without the extra
    try:
        from pysqlcipher3 import dbapi2 as _sqlcipher
    except ImportError:  # pragma: no cover
        _sqlcipher = None


class _DatabaseManagerBase:
    """Thread-safe SQLCipher store for identities, trust records, and envelopes."""

    SCHEMA_VERSION = 1

    def __init__(self, path: str | os.PathLike[str], key_material: bytes) -> None:
        if _sqlcipher is None:
            raise DependencyUnavailableError(
                "SQLCipher driver is required; install sqlcipher3 or pysqlcipher3"
            )
        if not isinstance(key_material, bytes) or len(key_material) != 32:
            raise InvalidKeyMaterial("DatabaseManager requires a 32-byte SQLCipher key")
        self.path = str(path)
        self._key_material = bytes(key_material)
        self._lock = threading.RLock()
        self._connection: Any | None = None
        self._open()

    @classmethod
    def from_passphrase(
        cls,
        path: str | os.PathLike[str],
        passphrase: str | bytes,
        *,
        salt_path: str | os.PathLike[str] | None = None,
    ) -> _DatabaseManagerBase:
        """Derive the SQLCipher key with Argon2id and persist only its salt.

        The salt is intentionally outside the encrypted database.  It contains
        no secret and lets the same passphrase reopen the database after a
        process restart.
        """

        if isinstance(passphrase, str):
            secret = passphrase.encode("utf-8")
        elif isinstance(passphrase, bytes):
            secret = passphrase
        else:
            raise TypeError("passphrase must be str or bytes")
        if len(secret) < 12:
            raise ConfigurationError("database passphrases must contain at least 12 bytes")

        path_value = str(path)
        if path_value == ":memory:":
            salt = os.urandom(16)
        else:
            salt_file = Path(salt_path) if salt_path is not None else Path(f"{path_value}.salt")
            salt = cls._load_or_create_salt(salt_file)
        key = hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=3,
            memory_cost=64 * 1024,
            parallelism=2,
            hash_len=32,
            type=Type.ID,
        )
        return cls(path_value, key)

    @staticmethod
    def _load_or_create_salt(salt_file: Path) -> bytes:
        salt_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            descriptor = os.open(salt_file, flags, 0o600)
        except FileExistsError:
            salt = salt_file.read_bytes()
            if len(salt) != 16:
                raise ConfigurationError("database salt file has an invalid length") from None
            return salt
        try:
            salt = os.urandom(16)
            os.write(descriptor, salt)
            os.fchmod(descriptor, stat.S_IRUSR | stat.S_IWUSR)
            return salt
        finally:
            os.close(descriptor)

    def _open(self) -> None:
        if self.path != ":memory:":
            database_path = Path(self.path)
            database_path.parent.mkdir(parents=True, exist_ok=True)
            if database_path.exists():
                os.chmod(database_path, stat.S_IRUSR | stat.S_IWUSR)
        try:
            connection = _sqlcipher.connect(self.path, check_same_thread=False)
            # SQLCipher's x'...' syntax avoids interpolating a passphrase into
            # SQL and ensures the key is interpreted as raw key bytes.
            connection.execute(f"PRAGMA key = \"x'{self._key_material.hex()}'\"")
            # Force authentication before making any schema query.
            connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
            connection.execute("PRAGMA cipher_memory_security = ON")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 5000")
            connection.execute("PRAGMA journal_mode = WAL")
            self._connection = connection
            self._migrate()
            if self.path != ":memory:":
                os.chmod(self.path, stat.S_IRUSR | stat.S_IWUSR)
        except Exception as exc:
            try:
                connection.close()
            except (UnboundLocalError, AttributeError):
                pass
            raise ConfigurationError(
                "unable to open SQLCipher database; key may be wrong or file is not SQLCipher"
            ) from exc

    def _require_connection(self) -> Any:
        if self._connection is None:
            raise ConfigurationError("database is closed")
        return self._connection

    def _migrate(self) -> None:
        connection = self._require_connection()
        with self._lock:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS identity_keys (
                    key_id TEXT PRIMARY KEY,
                    identity_id TEXT NOT NULL,
                    key_material BLOB NOT NULL,
                    is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
                    created_at_ms INTEGER NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS identity_current_idx
                    ON identity_keys(is_current) WHERE is_current = 1;

                CREATE TABLE IF NOT EXISTS trusted_contacts (
                    identity_id TEXT PRIMARY KEY,
                    key_id TEXT NOT NULL,
                    bundle_json BLOB NOT NULL,
                    fingerprint TEXT NOT NULL,
                    approved_at_ms INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS envelopes (
                    message_id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL,
                    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
                    sender_id TEXT NOT NULL,
                    recipient_id TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    delivered INTEGER NOT NULL DEFAULT 0 CHECK (delivered IN (0, 1))
                );
                CREATE INDEX IF NOT EXISTS envelopes_conversation_idx
                    ON envelopes(conversation_id, created_at_ms);
                CREATE INDEX IF NOT EXISTS envelopes_delivery_idx
                    ON envelopes(direction, delivered, created_at_ms);
                """
            )
            connection.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")
            connection.commit()

    def save_identity(
        self, material: PrivateIdentityMaterial, *, make_current: bool = True
    ) -> None:
        """Store private identity material inside SQLCipher and optionally rotate it in."""

        payload = material.to_bytes()
        with self._lock:
            connection = self._require_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                if make_current:
                    connection.execute("UPDATE identity_keys SET is_current = 0")
                connection.execute(
                    """
                    INSERT INTO identity_keys
                        (key_id, identity_id, key_material, is_current, created_at_ms)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(key_id) DO UPDATE SET
                        identity_id = excluded.identity_id,
                        key_material = excluded.key_material,
                        is_current = excluded.is_current,
                        created_at_ms = excluded.created_at_ms
                    """,
                    (
                        material.key_id,
                        material.identity_id,
                        payload,
                        1 if make_current else 0,
                        int(time.time() * 1000),
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def load_identity(self, key_id: str | None = None) -> PrivateIdentityMaterial:
        with self._lock:
            connection = self._require_connection()
            if key_id is None:
                row = connection.execute(
                    "SELECT key_material FROM identity_keys WHERE is_current = 1"
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT key_material FROM identity_keys WHERE key_id = ?", (key_id,)
                ).fetchone()
        if row is None:
            raise ConfigurationError("no matching local identity is stored")
        return PrivateIdentityMaterial.from_bytes(bytes(row[0]))

    def save_trusted_contact(self, bundle: PreKeyBundle, fingerprint: str) -> None:
        with self._lock:
            connection = self._require_connection()
            connection.execute(
                """
                INSERT INTO trusted_contacts
                    (identity_id, key_id, bundle_json, fingerprint, approved_at_ms)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(identity_id) DO UPDATE SET
                    key_id = excluded.key_id,
                    bundle_json = excluded.bundle_json,
                    fingerprint = excluded.fingerprint,
                    approved_at_ms = excluded.approved_at_ms
                """,
                (
                    bundle.identity_id,
                    bundle.key_id,
                    bundle.to_bytes(),
                    fingerprint,
                    int(time.time() * 1000),
                ),
            )
            connection.commit()

    def load_trusted_contact(self, identity_id: str) -> PreKeyBundle | None:
        with self._lock:
            row = (
                self._require_connection()
                .execute(
                    "SELECT bundle_json FROM trusted_contacts WHERE identity_id = ?",
                    (identity_id,),
                )
                .fetchone()
            )
        return None if row is None else PreKeyBundle.from_bytes(bytes(row[0]))

    def has_envelope(self, message_id: str) -> bool:
        with self._lock:
            row = (
                self._require_connection()
                .execute("SELECT 1 FROM envelopes WHERE message_id = ?", (message_id,))
                .fetchone()
            )
        return row is not None

    def save_envelope(
        self, envelope: EncryptedEnvelope, *, direction: str, delivered: bool = False
    ) -> None:
        if direction not in {"incoming", "outgoing"}:
            raise ValueError("direction must be incoming or outgoing")
        payload = envelope.to_bytes()
        with self._lock:
            connection = self._require_connection()
            try:
                connection.execute(
                    """
                    INSERT INTO envelopes
                        (message_id, conversation_id, direction, sender_id, recipient_id,
                         payload, created_at_ms, delivered)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        envelope.message_id,
                        envelope.conversation_id,
                        direction,
                        envelope.sender_id,
                        envelope.recipient_id,
                        payload,
                        envelope.created_at_ms,
                        1 if delivered else 0,
                    ),
                )
                connection.commit()
            except Exception as exc:
                connection.rollback()
                if _sqlcipher is not None and isinstance(exc, _sqlcipher.IntegrityError):
                    raise ReplayDetectedError("message identifier has already been stored") from exc
                raise

    def mark_delivered(self, message_id: str) -> None:
        with self._lock:
            connection = self._require_connection()
            connection.execute(
                "UPDATE envelopes SET delivered = 1 WHERE message_id = ?", (message_id,)
            )
            connection.commit()

    def list_envelopes(
        self,
        *,
        direction: str | None = None,
        conversation_id: str | None = None,
        limit: int = 100,
    ) -> list[EncryptedEnvelope]:
        if limit < 1 or limit > 10_000:
            raise ValueError("limit must be between 1 and 10000")
        clauses: list[str] = []
        parameters: list[Any] = []
        if direction is not None:
            if direction not in {"incoming", "outgoing"}:
                raise ValueError("direction must be incoming or outgoing")
            clauses.append("direction = ?")
            parameters.append(direction)
        if conversation_id is not None:
            clauses.append("conversation_id = ?")
            parameters.append(conversation_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._lock:
            rows = (
                self._require_connection()
                .execute(
                    f"SELECT payload FROM envelopes{where} ORDER BY created_at_ms ASC LIMIT ?",
                    (*parameters, limit),
                )
                .fetchall()
            )
        return [EncryptedEnvelope.from_bytes(bytes(row[0])) for row in rows]

    def close(self) -> None:
        with self._lock:
            if self._connection is not None:
                self._connection.close()
                self._connection = None
            self._key_material = b"\x00" * len(self._key_material)

    def __enter__(self) -> _DatabaseManagerBase:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


__all__ = ["_DatabaseManagerBase", "_sqlcipher"]
