"""SQLCipher store with explicit format checks and key rotation."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import TYPE_CHECKING

from cyphra.exceptions import (
    ConfigurationError,
    InvalidKeyMaterial,
    ReplayDetectedError,
)
from cyphra.kdf import DEFAULT_ARGON2ID_PARAMS, Argon2idParams, derive_argon2id
from cyphra.store._database_base import _DatabaseManagerBase, _sqlcipher

if TYPE_CHECKING:
    from cyphra.seal import KeyPair, PublicBundle


class DatabaseManager(_DatabaseManagerBase):
    """Core store API; the older storage import remains a compatibility path."""

    SCHEMA_VERSION = 2
    _passphrase_salt: bytes | None
    _salt_path: Path | None
    _argon2id_params: Argon2idParams

    def _migrate(self) -> None:
        super()._migrate()
        connection = self._require_connection()
        with self._lock:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS sealed_boxes (
                    message_id BLOB PRIMARY KEY,
                    payload BLOB NOT NULL,
                    created_at_ms INTEGER NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS hybrid_keypairs (
                    identity_id BLOB PRIMARY KEY,
                    key_id BLOB NOT NULL,
                    key_material BLOB NOT NULL,
                    is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
                    created_at_ms INTEGER NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS hybrid_keypair_current_idx "
                "ON hybrid_keypairs(is_current) WHERE is_current = 1"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS hybrid_trusted_bundles (
                    identity_id BLOB PRIMARY KEY,
                    key_id BLOB NOT NULL,
                    bundle BLOB NOT NULL,
                    fingerprint TEXT NOT NULL,
                    approved_at_ms INTEGER NOT NULL
                )
                """
            )
            connection.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")
            connection.commit()

    @classmethod
    def from_passphrase(
        cls,
        path: str | os.PathLike[str],
        passphrase: str | bytes,
        *,
        salt_path: str | os.PathLike[str] | None = None,
        params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
    ) -> DatabaseManager:
        if isinstance(passphrase, str):
            secret = passphrase.encode("utf-8")
        elif isinstance(passphrase, bytes):
            secret = passphrase
        else:
            raise TypeError("passphrase must be str or bytes")
        path_value = str(path)
        salt_file = (
            None
            if path_value == ":memory:"
            else Path(salt_path if salt_path is not None else f"{path_value}.salt")
        )
        salt = os.urandom(16) if salt_file is None else cls._load_or_create_salt(salt_file)
        key = derive_argon2id(secret, salt=salt, params=params)
        result = cls(path_value, key)
        result._passphrase_salt = salt
        result._salt_path = salt_file
        result._argon2id_params = params
        return result

    @property
    def format_version(self) -> int:
        connection = self._require_connection()
        row = connection.execute("PRAGMA user_version").fetchone()
        return int(row[0]) if row else 0

    def check_format_version(self, expected: int | None = None) -> bool:
        """Return whether the encrypted store has the expected schema version."""

        return self.format_version == (self.SCHEMA_VERSION if expected is None else expected)

    def save_keypair(self, keypair: KeyPair, *, make_current: bool = True) -> None:
        """Store a v2 private keypair inside the SQLCipher database."""

        from cyphra.seal import KeyPair

        if not isinstance(keypair, KeyPair):
            raise InvalidKeyMaterial("save_keypair requires a Cyphra KeyPair")
        bundle = keypair.public_bundle()
        payload = keypair._to_store_bytes()
        with self._lock:
            connection = self._require_connection()
            try:
                connection.execute("BEGIN IMMEDIATE")
                if make_current:
                    connection.execute("UPDATE hybrid_keypairs SET is_current = 0")
                connection.execute(
                    """
                    INSERT INTO hybrid_keypairs
                        (identity_id, key_id, key_material, is_current, created_at_ms)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(identity_id) DO UPDATE SET
                        key_material = excluded.key_material,
                        is_current = excluded.is_current,
                        created_at_ms = excluded.created_at_ms
                    """,
                    (
                        bundle.identity_id,
                        bundle.key_id,
                        payload,
                        1 if make_current else 0,
                        int(time.time() * 1000),
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def load_keypair(self, identity_id: bytes | None = None) -> KeyPair:
        """Load and validate a v2 private keypair from SQLCipher storage."""

        from cyphra.seal import KeyPair

        if identity_id is not None and (
            not isinstance(identity_id, bytes) or len(identity_id) != 32
        ):
            raise InvalidKeyMaterial("identity identifiers must be 32 bytes")
        with self._lock:
            connection = self._require_connection()
            if identity_id is None:
                row = connection.execute(
                    "SELECT identity_id, key_material FROM hybrid_keypairs WHERE is_current = 1"
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT identity_id, key_material FROM hybrid_keypairs WHERE identity_id = ?",
                    (identity_id,),
                ).fetchone()
        if row is None:
            raise ConfigurationError("no matching Cyphra keypair is stored")
        result = KeyPair._from_store_bytes(bytes(row[1]))
        if result.public_bundle().identity_id != bytes(row[0]):
            raise InvalidKeyMaterial("stored keypair identity identifier does not match")
        return result

    def save_trusted_bundle(
        self,
        bundle: PublicBundle,
        *,
        expected_fingerprint: str,
        approved_at_ms: int | None = None,
    ) -> None:
        """Persist a v2 public bundle only after an explicit fingerprint check."""

        from cyphra.seal import PublicBundle

        if not isinstance(bundle, PublicBundle):
            raise InvalidKeyMaterial("save_trusted_bundle requires a v2 PublicBundle")
        bundle.verify()
        if not isinstance(expected_fingerprint, str) or expected_fingerprint != bundle.fingerprint:
            raise InvalidKeyMaterial("public bundle fingerprint has not been approved")
        with self._lock:
            connection = self._require_connection()
            try:
                connection.execute(
                    """
                    INSERT INTO hybrid_trusted_bundles
                        (identity_id, key_id, bundle, fingerprint, approved_at_ms)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(identity_id) DO UPDATE SET
                        key_id = excluded.key_id,
                        bundle = excluded.bundle,
                        fingerprint = excluded.fingerprint,
                        approved_at_ms = excluded.approved_at_ms
                    """,
                    (
                        bundle.identity_id,
                        bundle.key_id,
                        bundle.to_bytes(),
                        bundle.fingerprint,
                        int(time.time() * 1000) if approved_at_ms is None else approved_at_ms,
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def load_trusted_bundle(self, identity_id: bytes) -> PublicBundle | None:
        """Load a previously approved v2 public bundle by identity identifier."""

        from cyphra.seal import PublicBundle

        if not isinstance(identity_id, bytes) or len(identity_id) != 32:
            raise InvalidKeyMaterial("identity identifiers must be 32 bytes")
        with self._lock:
            row = (
                self._require_connection()
                .execute(
                    "SELECT bundle, fingerprint FROM hybrid_trusted_bundles WHERE identity_id = ?",
                    (identity_id,),
                )
                .fetchone()
            )
        if row is None:
            return None
        bundle = PublicBundle.from_bytes(bytes(row[0]))
        if bundle.identity_id != identity_id or bundle.fingerprint != str(row[1]):
            raise InvalidKeyMaterial("stored trusted bundle does not match its approval record")
        return bundle

    def save_sealed_box(self, box: bytes, *, created_at_ms: int | None = None) -> None:
        """Persist one sealed box and reject duplicate message identifiers."""

        from cyphra.seal import SealedBox

        parsed = SealedBox.from_bytes(box)
        with self._lock:
            connection = self._require_connection()
            try:
                connection.execute(
                    "INSERT INTO sealed_boxes "
                    "(message_id, payload, created_at_ms) VALUES (?, ?, ?)",
                    (
                        parsed.message_id,
                        box,
                        int(time.time() * 1000) if created_at_ms is None else created_at_ms,
                    ),
                )
                connection.commit()
            except Exception as exc:
                connection.rollback()
                if _sqlcipher is not None and isinstance(exc, _sqlcipher.IntegrityError):
                    raise ReplayDetectedError("sealed box has already been stored") from exc
                raise

    def has_sealed_box(self, message_id: bytes) -> bool:
        if not isinstance(message_id, bytes) or len(message_id) != 16:
            raise InvalidKeyMaterial("sealed-box message identifiers must be 16 bytes")
        with self._lock:
            row = (
                self._require_connection()
                .execute("SELECT 1 FROM sealed_boxes WHERE message_id = ?", (message_id,))
                .fetchone()
            )
        return row is not None

    def load_sealed_box(self, message_id: bytes) -> bytes | None:
        if not isinstance(message_id, bytes) or len(message_id) != 16:
            raise InvalidKeyMaterial("sealed-box message identifiers must be 16 bytes")
        with self._lock:
            row = (
                self._require_connection()
                .execute("SELECT payload FROM sealed_boxes WHERE message_id = ?", (message_id,))
                .fetchone()
            )
        return None if row is None else bytes(row[0])

    def rekey(self, key_material: bytes) -> None:
        """Rotate the raw 32-byte SQLCipher key in place."""

        if not isinstance(key_material, bytes) or len(key_material) != 32:
            raise InvalidKeyMaterial("SQLCipher keys must be 32 bytes")
        with self._lock:
            connection = self._require_connection()
            try:
                connection.execute(f"PRAGMA rekey = \"x'{key_material.hex()}'\"")
                connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
                connection.commit()
                self._key_material = bytes(key_material)
            except Exception as exc:
                raise ConfigurationError("SQLCipher key rotation failed") from exc

    def rotate_passphrase(
        self,
        passphrase: str | bytes,
        *,
        params: Argon2idParams | None = None,
    ) -> None:
        """Rotate the passphrase and optionally upgrade its Argon2id settings.

        The caller must persist the selected ``params`` alongside its local
        configuration and provide them to ``from_passphrase`` after reopening.
        """

        salt = getattr(self, "_passphrase_salt", None)
        if not isinstance(salt, bytes) or len(salt) != 16:
            raise ConfigurationError("passphrase rotation requires a passphrase-backed store")
        selected_params = params or getattr(self, "_argon2id_params", DEFAULT_ARGON2ID_PARAMS)
        if not isinstance(selected_params, Argon2idParams):
            raise ConfigurationError("invalid stored Argon2id parameters")
        key = derive_argon2id(passphrase, salt=salt, params=selected_params)
        self.rekey(key)
        self._argon2id_params = selected_params


__all__ = ["DatabaseManager"]
