# Cyphra

Cyphra is a Python reference implementation of client-side, end-to-end encrypted messaging. This repository contains a one-to-one terminal chat client, reusable SDK components, a local WebSocket relay, and HTTP handlers for the hosted Vercel relay.

The package is named `cyphra`; the repository is [PostQ](https://github.com/Anupam1707/PostQ). The package description published with a distribution is maintained in [`PACKAGE_README.md`](PACKAGE_README.md).

## Features

- Hybrid message encryption using ephemeral X25519 and ML-KEM-768, with HKDF-SHA384 and AES-256-GCM.
- Ed25519 signatures on public key bundles and encrypted message envelopes.
- Explicit contact approval after comparing identity fingerprints through a trusted channel outside the relay.
- SQLCipher-backed local storage, with an Argon2id-derived database key.
- HTTP and WebSocket transports behind a common SDK interface.

## Project layout

| Path | Purpose |
| --- | --- |
| `cyphra/cli.py` | `cyphra` chat and `cyphra-server` command-line entry points |
| `cyphra/client.py` | Coordinates cryptography, local storage, and relay transport |
| `cyphra/crypto/` | Identity management, hybrid encryption, signatures, and ML-KEM backend |
| `cyphra/storage/` | SQLCipher database for identities, approved contacts, and encrypted envelopes |
| `cyphra/network/` | Relay protocol, HTTP and WebSocket clients, and local WebSocket server |
| `api/` | Vercel HTTP relay handlers |
| `tests/` | Crypto, storage, client, and local relay tests |
| `PACKAGE_README.md` | Description used for the built Python package |

## Install from source

Cyphra requires Python 3.10 or newer. From the repository root, create an environment and install the project with its development dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
```

The `dev` extra includes pytest and package build tools. To install only runtime dependencies, use `python -m pip install -e .`.

## Run the terminal client

Open two terminals in the same environment and start one client in each:

```bash
cyphra chat --name Alice
```

```bash
cyphra chat --name Bob
```

The client connects to the fixed hosted relay at `https://post-q.vercel.app`; it does not accept a relay URL. It lists connected identities; select the other person by number. If no one is listed yet, press `r` to refresh or `q` to quit.

On first use, the client asks you to create a database passphrase of at least 12 characters and creates a local identity. It stores the encrypted database at `~/.cyphra/<name>.db` and the database salt beside it at `~/.cyphra/<name>.db.salt`. Keep both files together to reopen that profile. Use `--db PATH` to choose a different database path. If you lose the passphrase, the local identity cannot be opened.

Before approving a contact, compare the fingerprint displayed by Cyphra with that person's fingerprint through a separate trusted channel, such as an in-person exchange. Only then type `yes` at the approval prompt. Both people should verify and approve each other before chatting. Type `/quit` to leave an active chat.

## Use the SDK

The public package exports `CyphraClient`, `CryptoEngine`, `DatabaseManager`, `EncryptedEnvelope`, `PreKeyBundle`, and `PrivateIdentityMaterial`.

```python
from cyphra import CyphraClient, CryptoEngine, DatabaseManager
from cyphra.network import HttpBrokerClient

engine = CryptoEngine()
database = DatabaseManager.from_passphrase(
    "alice.db",
    "replace this with a local passphrase of 12 or more characters",
)

# Run once when creating a new local profile. Omit this for an existing profile.
CyphraClient.provision_identity(engine, database)

transport = HttpBrokerClient("https://post-q.vercel.app")
client = CyphraClient(engine, database, transport)
```

The SDK workflow is asynchronous: call `await client.connect()` to register the public identity, then `await client.discover_contact(identity_id)` to obtain a peer bundle and fingerprint. Compare the fingerprint out of band before calling `client.approve_contact(bundle, fingerprint)`. Send bytes with `await client.send_message(peer_id, plaintext, conversation_id=...)` and receive a `ReceivedMessage` with `await client.receive_message()`. Close the transport with `await client.close()` and the database with `database.close()` when finished. The returned plaintext is held by application code; Cyphra persists the encrypted envelope, not the plaintext message.

`HttpBrokerClient` talks to the hosted relay over HTTPS. For a custom transport, the SDK also provides `WebSocketBrokerClient` and the `BrokerTransport` interface.

## Relay options

### Hosted HTTP relay

The terminal client uses `https://post-q.vercel.app`. The Vercel handlers provide health, registration, public-bundle lookup, active-peer lookup, packet submission, and polling routes:

| Method | Route | Purpose |
| --- | --- | --- |
| `GET` | `/` | Health check |
| `POST` | `/api/register` | Register a public identity bundle |
| `GET` | `/api/directory?identity_id=…` | Look up a public bundle |
| `GET` | `/api/peers?identity_id=…` | List recently active identities |
| `POST` | `/api/relay` | Submit an opaque encrypted packet |
| `GET` | `/api/poll?identity_id=…` | Poll for a packet |

The handler keeps bundles, presence, and temporary packet queues in process memory; no external database is configured. That state can disappear on restart and is not shared reliably across serverless instances. The hosted relay is for demonstrations and controlled testing, and does not guarantee delivery.

### Local WebSocket relay

Run the local relay for development or tests:

```bash
cyphra-server --insecure-dev --host 127.0.0.1 --port 8765
```

`--insecure-dev` permits unencrypted `ws://` and is intended only for local development. Without it, `cyphra-server` requires a TLS certificate and private key. The local relay holds public bundles and active connections in memory, supports at most two identities, and does not queue messages for offline recipients.

The `cyphra chat` command always uses the hosted HTTPS relay. To connect an SDK client to the local WebSocket relay, construct `WebSocketBrokerClient("ws://127.0.0.1:8765", allow_insecure=True)` and pass it to `CyphraClient`.

## Security model and limits

The client encrypts messages before sending them. The required suite combines X25519 and ML-KEM-768 shared secrets through HKDF-SHA384, then encrypts with AES-256-GCM. Ed25519 authenticates bundles and message envelopes. There is no classical-only fallback. Contacts must be authenticated by comparing fingerprints through a channel independent of the relay.

The relay handles public bundles and opaque ciphertext, but can observe identity IDs, connection and message timing, packet sizes, and routing metadata. Private keys, database passphrases, and message plaintext should remain on client devices. The local database uses SQLCipher and derives its key from the passphrase with Argon2id; its `.salt` file is required to reopen it.

Cyphra does not provide anonymity, traffic-analysis protection, group messaging, multi-device synchronization, account recovery, or reliable offline delivery. It is a reference implementation and has not had an independent security audit; review it before relying on it for sensitive or production use.

## Development

Run the test suite from the repository root after installing `.[dev]`:

```bash
python -m pytest -q
```
