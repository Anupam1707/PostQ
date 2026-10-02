# PostQ

PostQ is a Python reference implementation of a zero-knowledge, end-to-end encrypted messaging platform. The application layer uses a mandatory hybrid construction:

`X25519 ephemeral DH || ML-KEM-768 encapsulation -> HKDF-SHA384 -> AES-256-GCM`

The object-oriented design artifacts are collected in [docs/README.md](docs/README.md).

Every message also carries an Ed25519 signature over its canonical envelope. The broker can route messages and publish public key bundles, but it never receives plaintext, private keys, an AEAD key, or a persistent message queue.

## Architecture

```text
                  untrusted network
   ┌───────────────┐   opaque frames   ┌────────────────┐
   │  PostQClient  │◄─────────────────►│ WebSocketBroker│
   └──────┬────────┘                   └────────────────┘
          │ composes
   ┌──────▼────────┐       ciphertext-only local state
   │  CryptoEngine │◄──────────────────────────────┐
   └───────────────┘                               │
                                      ┌────────────▼─────────┐
                                      │   DatabaseManager    │
                                      │      SQLCipher       │
                                      └──────────────────────┘
```

- `CryptoEngine` is independent of networking and storage. It generates Ed25519, X25519, and ML-KEM-768 keys, verifies signed bundles, and performs hybrid encryption/decryption.
- `WebSocketBroker` only parses routing metadata and relays an opaque base64 payload. It keeps no offline queue and has no `CryptoEngine` dependency.
- `DatabaseManager` uses SQLCipher and Argon2id-derived 256-bit keys. It stores private identity material, approved public contacts, and encrypted envelopes only; it has no plaintext column or plaintext API.
- `PostQClient` is the composition layer. Contact approval is explicit: compare the displayed fingerprint through a trusted out-of-band channel before calling `approve_contact`.

## Run locally

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pip install pqcrypto pytest-asyncio
pytest
```

## Realtime two-person terminal chat

Install the package in editable mode with `python -m pip install -e .` (rerun
this if the package was installed before adding the CLI), then open two
terminals. Each terminal starts the local client UI with its own name. The first
screen lists active people; choose a numbered person to begin a conversation.

Terminal 1:

```bash
postq chat --name Alice
```

Terminal 2:

```bash
postq chat --name Bob
```

Each person creates a local database passphrase on first run. The terminal UI
shows connected identity IDs and accepts `r` to refresh or `q` to quit. After
selecting a person, compare the displayed fingerprint through a trusted channel
and type `yes` before chatting. Messages arrive live. Type `/quit` to leave.
Each name uses its own encrypted database under `~/.postq/`; use `--db` to
choose another path.

The chat client always uses the fixed deployed Vercel relay. No broker URL is
requested from the user.

For local development only:

```bash
postq-server --insecure-dev --host 127.0.0.1 --port 8765
```

## Deploy the relay to Vercel

The repository includes a Vercel HTTP relay in `api/index.py`. Import
`Anupam1707/PostQ` through the Vercel GitHub integration, keep the framework as
**Other**, and deploy the `main` branch. No external database configuration is
required; the relay uses transient process memory only.

The fixed deployed relay is `https://post-q.vercel.app`. The client uses this
URL internally:

```bash
postq chat --name Alice
postq chat --name Bob
```

The relay temporarily forwards encrypted envelopes for polling. Persistent
identities, contacts, and encrypted envelopes remain in each client's local
SQLCipher database. Because relay memory is process-local, messages can be
lost when a Vercel instance sleeps or requests reach another instance. This is
appropriate for a controlled demonstration, not reliable offline delivery.

## Minimal client composition

```python
from postq.client import PostQClient
from postq.crypto.engine import CryptoEngine
from postq.network.client import WebSocketBrokerClient
from postq.storage.database import DatabaseManager

engine = CryptoEngine()  # fails closed if ML-KEM-768 is unavailable
database = DatabaseManager.from_passphrase("alice.db", "a long local passphrase")
PostQClient.provision_identity(engine, database)
transport = WebSocketBrokerClient("wss://relay.example", allow_insecure=False)
client = PostQClient(engine, database, transport)
```

Before sending or accepting a contact, call `discover_contact`, compare its `sha256:` fingerprint out of band, and then call `approve_contact`. The broker is a directory and relay, not a trust anchor.

## Security notes

- There is no classical-only downgrade path. ML-KEM-768 is mandatory for identity generation and message encryption.
- Each message gets a fresh X25519 ephemeral key, fresh ML-KEM encapsulation, random HKDF salt, and random AES-GCM nonce.
- The relay sees routing metadata, timing, sizes, and the opaque ciphertext. It cannot hide those traffic-analysis side channels; deployments needing metadata privacy should add padding, batching, and a mixnet layer.
- Offline delivery is intentionally not provided by the broker. A separate store-and-forward service may persist opaque envelopes only, but it must be treated as an additional audited component.
- This repository is a security-focused reference implementation, not a substitute for independent cryptographic review, key lifecycle review, abuse controls, certificate management, backups, and operational monitoring before internet deployment.
