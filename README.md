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

For local WebSocket development, start the first terminal with `--host` and
the second with `--broker ws://127.0.0.1:8765 --insecure-dev`. For two different
machines, run the host with an appropriate bind address and `--insecure-dev`,
then connect the other terminal with `--broker ws://<host-address>:8765
--insecure-dev`. Use the fixed HTTPS relay for deployment beyond local
development.

For local development only:

```bash
postq-server --insecure-dev --host 127.0.0.1 --port 8765
```

## Deploy the relay to Vercel

The repository includes a Vercel HTTP relay in `api/index.py`. It uses Upstash
Redis for the public-key directory and encrypted message queues because Vercel
functions are stateless. Configure these Vercel environment variables:

```text
UPSTASH_REDIS_REST_URL=https://your-database.upstash.io
UPSTASH_REDIS_REST_TOKEN=your-token
```

Deploy with the Vercel CLI from the repository root:

```bash
npx vercel
npx vercel --prod
```

Then set `DEFAULT_BROKER_URL` in `postq/constants.py` to the fixed Vercel
hostname. The CLI selects the HTTP transport automatically and does not require
the URL at runtime:

```bash
postq chat --name Alice
postq chat --name Bob
```

The `--broker` option remains available for local development and testing.

The Vercel relay queues encrypted envelopes for later polling. It can see
identity IDs, public bundles, message timing, and ciphertext sizes, but it
does not receive plaintext, private keys, or decryption keys. Use a separate
Upstash database per environment and protect the Vercel project and Redis
credentials as production infrastructure.

Production deployments must use TLS 1.3:

```bash
postq-server --host 0.0.0.0 --port 8765 --cert server.crt --key server.key
```

Clients must use `wss://`. `ws://` is rejected unless the caller explicitly enables `allow_insecure=True` for a local test.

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
