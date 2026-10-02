"""High-level client composition root.

This is the only layer that composes the three independent boundaries:
``CryptoEngine`` (client-only secrets), ``DatabaseManager`` (encrypted local
state), and ``BrokerTransport`` (opaque network frames).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from cyphra.crypto.engine import CryptoEngine
from cyphra.exceptions import (
    EnvelopeError,
    ReplayDetectedError,
    SignatureVerificationError,
    TrustRequiredError,
)
from cyphra.models import EncryptedEnvelope, PreKeyBundle
from cyphra.network.client import BrokerTransport
from cyphra.network.protocol import RelayPacket
from cyphra.storage.database import DatabaseManager


@dataclass(frozen=True, slots=True)
class ReceivedMessage:
    """A decrypted message returned to application code; never persisted."""

    envelope: EncryptedEnvelope
    plaintext: bytes


class CyphraClient:
    """Compose crypto, storage, and transport without leaking plaintext."""

    def __init__(
        self,
        engine: CryptoEngine,
        database: DatabaseManager,
        transport: BrokerTransport,
    ) -> None:
        self.engine = engine
        self.database = database
        self.transport = transport
        self._pending_packets: deque[RelayPacket] = deque()

    @classmethod
    def provision_identity(cls, engine: CryptoEngine, database: DatabaseManager) -> bytes:
        """Generate and store a new local identity; return its public bundle."""

        material = engine.generate_identity()
        database.save_identity(material)
        return material.bundle.to_bytes()

    async def connect(self) -> None:
        material = self.database.load_identity()
        self.engine.validate_identity(material)
        await self.transport.connect(material.identity_id, material.bundle.to_bytes())

    async def discover_contact(self, identity_id: str) -> tuple[PreKeyBundle, str]:
        """Fetch a public bundle and return it with a fingerprint for approval."""

        raw = await self.transport.get_bundle(identity_id)
        bundle = PreKeyBundle.from_bytes(raw)
        self.engine.verify_bundle(bundle)
        if bundle.identity_id != identity_id:
            raise SignatureVerificationError("directory returned a different identity")
        return bundle, self.engine.identity_fingerprint(bundle)

    def approve_contact(self, bundle: PreKeyBundle, fingerprint: str) -> None:
        """Persist an explicitly verified contact binding.

        The fingerprint should have been compared out of band (for example by
        scanning a QR code or reading a verified channel).  The relay is not a
        trust anchor.
        """

        self.engine.verify_bundle(bundle)
        expected = self.engine.identity_fingerprint(bundle)
        if fingerprint != expected:
            raise SignatureVerificationError("contact fingerprint does not match the bundle")
        self.database.save_trusted_contact(bundle, fingerprint)

    async def send_message(
        self,
        recipient_id: str,
        plaintext: bytes,
        *,
        conversation_id: str,
        recipient_bundle: PreKeyBundle | None = None,
    ) -> EncryptedEnvelope:
        """Encrypt locally, persist only ciphertext, and relay the opaque bytes."""

        if recipient_bundle is None:
            recipient_bundle = self.database.load_trusted_contact(recipient_id)
        if recipient_bundle is None:
            discovered, fingerprint = await self.discover_contact(recipient_id)
            raise TrustRequiredError(
                f"contact is not approved; verify fingerprint {fingerprint} and call approve_contact"
            )
        if recipient_bundle.identity_id != recipient_id:
            raise SignatureVerificationError("recipient bundle identity mismatch")
        self.engine.verify_bundle(recipient_bundle)
        sender = self.database.load_identity()
        envelope = self.engine.encrypt_message(
            sender,
            recipient_bundle,
            plaintext,
            conversation_id=conversation_id,
        )
        self.database.save_envelope(envelope, direction="outgoing", delivered=False)
        await self.transport.send(
            RelayPacket(
                message_id=envelope.message_id,
                sender_id=envelope.sender_id,
                recipient_id=envelope.recipient_id,
                payload=envelope.to_bytes(),
            )
        )
        self.database.mark_delivered(envelope.message_id)
        return envelope

    async def receive_message(self) -> ReceivedMessage:
        """Receive, authenticate, decrypt, and return one message in memory."""

        packet = self._pending_packets.popleft() if self._pending_packets else await self.transport.receive()
        try:
            envelope = EncryptedEnvelope.from_bytes(packet.payload)
        except EnvelopeError:
            raise
        if (
            envelope.message_id != packet.message_id
            or envelope.sender_id != packet.sender_id
            or envelope.recipient_id != packet.recipient_id
        ):
            raise EnvelopeError("relay metadata does not match the encrypted envelope")
        if self.database.has_envelope(envelope.message_id):
            raise ReplayDetectedError("message identifier has already been accepted")

        trusted_sender = self.database.load_trusted_contact(envelope.sender_id)
        if trusted_sender is None:
            self._pending_packets.appendleft(packet)
            _bundle, fingerprint = await self.discover_contact(envelope.sender_id)
            raise TrustRequiredError(
                f"sender is not approved; verify fingerprint {fingerprint} and call approve_contact"
            )

        recipient = self.database.load_identity(envelope.recipient_key_id)
        plaintext = self.engine.decrypt_message(
            recipient,
            envelope,
            expected_sender=trusted_sender,
        )
        self.database.save_envelope(envelope, direction="incoming", delivered=True)
        return ReceivedMessage(envelope=envelope, plaintext=plaintext)

    async def close(self) -> None:
        await self.transport.close()

