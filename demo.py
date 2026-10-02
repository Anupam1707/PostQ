import asyncio

from cyphra.client import CyphraClient
from cyphra.crypto.engine import CryptoEngine
from cyphra.network.client import WebSocketBrokerClient
from cyphra.storage.database import DatabaseManager


async def main():
    engine = CryptoEngine()

    alice_db = DatabaseManager.from_passphrase(
        "alice.db",
        "alice secure passphrase",
    )
    bob_db = DatabaseManager.from_passphrase(
        "bob.db",
        "bob secure passphrase",
    )

    alice_transport = WebSocketBrokerClient(
        "ws://127.0.0.1:8765",
        allow_insecure=True,
    )
    bob_transport = WebSocketBrokerClient(
        "ws://127.0.0.1:8765",
        allow_insecure=True,
    )

    alice = CyphraClient(engine, alice_db, alice_transport)
    bob = CyphraClient(engine, bob_db, bob_transport)

    try:
        CyphraClient.provision_identity(engine, alice_db)
        CyphraClient.provision_identity(engine, bob_db)

        alice_identity = alice_db.load_identity()
        bob_identity = bob_db.load_identity()

        await alice.connect()
        await bob.connect()

        # Approve each other's public identities.
        alice.approve_contact(
            bob_identity.bundle,
            engine.identity_fingerprint(bob_identity.bundle),
        )
        bob.approve_contact(
            alice_identity.bundle,
            engine.identity_fingerprint(alice_identity.bundle),
        )

        await alice.send_message(
            bob_identity.identity_id,
            b"Hello Bob",
            conversation_id="alice-and-bob",
        )

        received = await bob.receive_message()
        print(received.plaintext.decode())

    finally:
        await alice.close()
        await bob.close()
        alice_db.close()
        bob_db.close()


asyncio.run(main())