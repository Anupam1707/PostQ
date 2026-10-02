from pathlib import Path

import pytest

from cyphra.client import CyphraClient
from cyphra.crypto.engine import CryptoEngine
from cyphra.exceptions import RecipientUnavailableError
from cyphra.network.client import WebSocketBrokerClient
from cyphra.network.protocol import RelayPacket
from cyphra.network.websocket_broker import WebSocketBroker
from cyphra.storage.database import DatabaseManager


@pytest.mark.asyncio
async def test_broker_relays_opaque_payload_without_offline_queue() -> None:
    broker = WebSocketBroker(port=0, allow_insecure_dev=True)
    await broker.start()
    try:
        engine = CryptoEngine()
        alice = engine.generate_identity()
        bob = engine.generate_identity()
        alice_transport = WebSocketBrokerClient(
            f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
        )
        bob_transport = WebSocketBrokerClient(
            f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
        )
        await alice_transport.connect(alice.identity_id, alice.bundle.to_bytes())
        await bob_transport.connect(bob.identity_id, bob.bundle.to_bytes())
        await alice_transport.send(
            RelayPacket("message-1", alice.identity_id, bob.identity_id, b"opaque payload")
        )
        assert (await bob_transport.receive()).payload == b"opaque payload"

        offline = engine.generate_identity()
        with pytest.raises(RecipientUnavailableError):
            await alice_transport.send(
                RelayPacket("message-2", alice.identity_id, offline.identity_id, b"not queued")
            )
        await alice_transport.close()
        await bob_transport.close()
    finally:
        await broker.close()


@pytest.mark.asyncio
async def test_end_to_end_client_path_keeps_plaintext_out_of_relay_and_database(tmp_path: Path) -> None:
    broker = WebSocketBroker(port=0, allow_insecure_dev=True)
    await broker.start()
    alice_db = bob_db = None
    alice_transport = bob_transport = None
    try:
        engine = CryptoEngine()
        alice_db = DatabaseManager.from_passphrase(tmp_path / "alice.db", "alice long passphrase")
        bob_db = DatabaseManager.from_passphrase(tmp_path / "bob.db", "bob long passphrase")
        alice_transport = WebSocketBrokerClient(
            f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
        )
        bob_transport = WebSocketBrokerClient(
            f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
        )
        alice = CyphraClient(engine, alice_db, alice_transport)
        bob = CyphraClient(engine, bob_db, bob_transport)
        CyphraClient.provision_identity(engine, alice_db)
        CyphraClient.provision_identity(engine, bob_db)
        alice_material = alice_db.load_identity()
        bob_material = bob_db.load_identity()
        await alice.connect()
        await bob.connect()
        alice.approve_contact(bob_material.bundle, engine.identity_fingerprint(bob_material.bundle))
        bob.approve_contact(alice_material.bundle, engine.identity_fingerprint(alice_material.bundle))

        plaintext = b"only the endpoints can read this"
        await alice.send_message(
            bob_material.identity_id,
            plaintext,
            conversation_id="alice-bob",
        )
        message = await bob.receive_message()
        assert message.plaintext == plaintext
        assert plaintext not in message.envelope.to_bytes()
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

