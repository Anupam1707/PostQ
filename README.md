# Cyphra 0.4.0

Cyphra is a Python SDK for constructing encrypted application messages. Its default sealed-box suite combines ephemeral X25519 with ML-KEM-768, derives an AEAD key with HKDF-SHA384, encrypts with AES-256-GCM, and authenticates signed messages with Ed25519. The production API has no single-algorithm fallback.

The SDK contains reusable cryptographic and SQLCipher storage components. The messaging relay and transports live under `cyphra.examples.messaging`; they are optional examples and can be replaced by an application's own networking layer.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install cyphra
```

Python 3.10 through 3.13 are supported. The runtime requires the ML-KEM-768 and SQLCipher backends. Missing cryptographic backends fail closed.

## Quick start

```python
from cyphra import generate_keypair, open, seal

alice = generate_keypair()
bob = generate_keypair()
context = b"chat-message/v1"

wire = seal(
    b"Hello, Bob",
    recipient=bob.public_bundle(),
    sender=alice,
    context=context,
)

message = open(
    wire,
    recipient=bob,
    expected_sender=alice.public_bundle(),
    context=context,
)
assert message == b"Hello, Bob"
```

Applications must verify and approve a sender's signed `PublicBundle` through their chosen trust process before passing it as `expected_sender`. `open` requires that trusted bundle and the same application context used by `seal`. The context should identify the protocol, purpose, and relevant session or conversation scope; it is authenticated as part of key derivation.

Anonymous messages use the distinct `seal_anonymous` and `open_anonymous` functions. Anonymous mode does not authenticate who sent a message. `open_anonymous` can check an embedded signature when one exists, but that alone does not establish a trusted identity.

## Components

| Package | Responsibility |
| --- | --- |
| `cyphra.kem` | X25519 + ML-KEM-768 hybrid key establishment |
| `cyphra.kdf` | Transcript-bound HKDF-SHA384 and Argon2id |
| `cyphra.aead` | AES-256-GCM encryption and authentication |
| `cyphra.sign` | Context-separated Ed25519 signatures |
| `cyphra.seal` | Signed bundles, strict v2 wire parser, `seal`/`open` |
| `cyphra.store` | SQLCipher local storage, replay index, format versioning, rekey |
| `cyphra.examples.messaging` | Optional opaque relay protocol, HTTP/WebSocket transports, broker example |

The core package does not import the example relay, networking compatibility modules, or SQLCipher store unless the application imports those components. Deprecated imports from the pre-0.4 SDK remain for migration and issue `DeprecationWarning`.

## Encrypted local storage

```python
from cyphra import SealedBox
from cyphra.store import DatabaseManager

db = DatabaseManager.from_passphrase("local.db", "a long unique passphrase")
db.save_keypair(bob)
db.save_sealed_box(wire)
assert db.load_sealed_box(SealedBox.from_bytes(wire).message_id) == wire
restored_bob = db.load_keypair()
db.close()
```

The default passphrase KDF is Argon2id with 64 MiB memory, three iterations, and parallelism two. The random salt is stored beside the database and is not secret; retain it with the encrypted database. `save_keypair` stores private identity material in SQLCipher; `load_keypair` checks that the restored keys match their signed public bundle. `save_trusted_bundle` requires an explicit approved fingerprint, and `load_trusted_bundle` verifies the stored approval record. `rotate_passphrase` can also upgrade Argon2id settings. Persist the selected parameters in the application's own configuration and pass them when reopening the database. See [storage lifecycle notes](SECURITY.md).

Python key handling cannot guarantee erasure of every copy. Cyphra redacts secret representations and overwrites owned mutable buffers on a best-effort basis; applications should minimize key lifetime and avoid logging private objects.

## Optional messaging example

The example broker forwards opaque bytes and routing fields immediately to connected recipients. It does not have Cyphra decryption keys, parse sealed-box payloads, queue offline messages, or persist message bytes. It tracks live connections and an in-memory public-bundle directory. It still sees sender/recipient identifiers, timing, and payload sizes.

```bash
cyphra-messaging-demo --insecure-dev --host 127.0.0.1 --port 8765
```

The `--insecure-dev` flag is for loopback development. Deployments must configure TLS. The example relay is not part of the core cryptographic API.

## Protocol and security scope

The v2 binary wire format and exact KDF transcript are documented in [docs/PROTOCOL.md](docs/PROTOCOL.md), with checked vectors in [vectors/](vectors/). Read [SECURITY.md](SECURITY.md), the [threat model](docs/THREAT_MODEL.md), and [limitations](docs/LIMITATIONS.md) before using Cyphra in a product.

Cyphra is a reference SDK, not a formally verified protocol, and it has not undergone independent security review. It does not implement a Double Ratchet, one-time prekey lifecycle, post-quantum signatures, account recovery, group messaging, or metadata privacy. Static recipient keys do not provide forward secrecy against later key compromise. See [research/PAPER_CONTEXT.md](research/PAPER_CONTEXT.md) for paper-safe claims and evidence status.

## Development

```bash
python -m pip install -e '.[dev,research]'
pytest -q
ruff check cyphra tests
python -m mypy --strict cyphra
```

The research benchmark requires a clean Git working tree, records the source commit and machine manifest, and writes raw measurements rather than embedding hand-entered results:

```bash
python -m research.bench --out results/<machine>-0.4.0.json
```
