from pathlib import Path

import pytest
from websockets.asyncio.client import connect

import cyphra
from cyphra.crypto.engine import CryptoEngine
from cyphra.exceptions import RecipientUnavailableError
from cyphra.models import EncryptedEnvelope
from cyphra.models import b64encode, json_loads
from cyphra.network.protocol import RelayPacket
from cyphra.network.protocol import frame
from cyphra.network.transports import WebSocketRelayTransport
from cyphra.network.websocket_broker import WebSocketBroker
from cyphra.storage.database import DatabaseManager


def _provision(engine: CryptoEngine, database: DatabaseManager):
    material = engine.generate_identity()
    database.save_identity(material)
    return material


@pytest.mark.asyncio
async def test_sdk_exports_no_interactive_client_surface() -> None:
    assert not hasattr(cyphra, "CyphraClient")
    assert not hasattr(cyphra, "HttpBrokerClient")
    assert not hasattr(cyphra, "WebSocketBrokerClient")


@pytest.mark.asyncio
async def test_broker_relays_opaque_payload_without_offline_queue() -> None:
    broker = WebSocketBroker(port=0, allow_insecure_dev=True)
    await broker.start()
    try:
        engine = CryptoEngine()
        alice = engine.generate_identity()
        bob = engine.generate_identity()
        alice_transport = WebSocketRelayTransport(
            f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
        )
        bob_transport = WebSocketRelayTransport(
            f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
        )
        await alice_transport.register(alice.identity_id, alice.bundle.to_bytes())
        await bob_transport.register(bob.identity_id, bob.bundle.to_bytes())
        await alice_transport.submit(
            RelayPacket("message-1", alice.identity_id, bob.identity_id, b"opaque payload")
        )
        assert (await bob_transport.receive()).payload == b"opaque payload"

        offline = engine.generate_identity()
        with pytest.raises(RecipientUnavailableError):
            await alice_transport.submit(
                RelayPacket("message-2", alice.identity_id, offline.identity_id, b"not queued")
            )
        await alice_transport.close()
        await bob_transport.close()
    finally:
        await broker.close()


@pytest.mark.asyncio
async def test_broker_rejects_sender_spoofing_without_inspecting_payload() -> None:
    broker = WebSocketBroker(port=0, allow_insecure_dev=True)
    await broker.start()
    socket = None
    try:
        engine = CryptoEngine()
        claimed_connection = engine.generate_identity()
        spoofed_sender = engine.generate_identity()
        socket = await connect(f"ws://127.0.0.1:{broker.bound_port}", compression=None)
        await socket.send(
            frame(
                {
                    "type": "register",
                    "version": 1,
                    "identity_id": claimed_connection.identity_id,
                    "bundle": b64encode(b"opaque-bundle"),
                }
            )
        )
        assert json_loads(await socket.recv())["type"] == "registered"
        await socket.send(
            RelayPacket(
                "spoofed-message",
                spoofed_sender.identity_id,
                claimed_connection.identity_id,
                b"ciphertext-only",
            ).to_json()
        )
        response = json_loads(await socket.recv())
        assert response == {
            "code": "sender_mismatch",
            "request_id": None,
            "type": "error",
            "version": 1,
        }
    finally:
        if socket is not None:
            await socket.close()
        await broker.close()


@pytest.mark.asyncio
async def test_sdk_primitives_compose_without_application_client(tmp_path: Path) -> None:
    broker = WebSocketBroker(port=0, allow_insecure_dev=True)
    await broker.start()
    alice_db = bob_db = None
    alice_transport = bob_transport = None
    try:
        engine = CryptoEngine()
        alice_db = DatabaseManager.from_passphrase(tmp_path / "alice.db", "alice long passphrase")
        bob_db = DatabaseManager.from_passphrase(tmp_path / "bob.db", "bob long passphrase")
        alice = _provision(engine, alice_db)
        bob = _provision(engine, bob_db)
        alice_db.save_trusted_contact(bob.bundle, engine.identity_fingerprint(bob.bundle))
        bob_db.save_trusted_contact(alice.bundle, engine.identity_fingerprint(alice.bundle))

        alice_transport = WebSocketRelayTransport(
            f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
        )
        bob_transport = WebSocketRelayTransport(
            f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
        )
        await alice_transport.register(alice.identity_id, alice.bundle.to_bytes())
        await bob_transport.register(bob.identity_id, bob.bundle.to_bytes())

        plaintext = b"only the endpoints can read this"
        envelope = engine.encrypt_message(
            alice,
            bob.bundle,
            plaintext,
            conversation_id="alice-bob",
        )
        alice_db.save_envelope(envelope, direction="outgoing", delivered=False)
        await alice_transport.submit(
            RelayPacket(
                envelope.message_id,
                envelope.sender_id,
                envelope.recipient_id,
                envelope.to_bytes(),
            )
        )
        alice_db.mark_delivered(envelope.message_id)

        packet = await bob_transport.receive()
        received = EncryptedEnvelope.from_bytes(packet.payload)
        assert received.message_id == packet.message_id
        decrypted = engine.decrypt_message(
            bob,
            received,
            expected_sender=bob_db.load_trusted_contact(alice.identity_id),
        )
        bob_db.save_envelope(received, direction="incoming", delivered=True)
        assert decrypted == plaintext
        assert plaintext not in received.to_bytes()
        assert plaintext not in (tmp_path / "alice.db").read_bytes()
        assert plaintext not in (tmp_path / "bob.db").read_bytes()
    finally:
        if alice_transport is not None:
            await alice_transport.close()
        if bob_transport is not None:
            await bob_transport.close()
        if alice_db is not None:
            alice_db.close()
        if bob_db is not None:
            bob_db.close()
        await broker.close()
