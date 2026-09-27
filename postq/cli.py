"""Operational entry point for the relay."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
import logging
import re
import ssl
import sys
from pathlib import Path
from urllib.parse import urlparse

from postq.client import PostQClient
from postq.crypto.engine import CryptoEngine
from postq.exceptions import BrokerError, ConfigurationError, PostQError
from postq.network.client import WebSocketBrokerClient
from postq.network.websocket_broker import WebSocketBroker
from postq.storage.database import DatabaseManager


def server_main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the PostQ zero-knowledge relay")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--cert", help="PEM server certificate")
    parser.add_argument("--key", dest="key_file", help="PEM private key")
    parser.add_argument(
        "--insecure-dev",
        action="store_true",
        help="allow ws:// for local development; never use this in production",
    )
    parser.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    args = parser.parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level))

    if bool(args.cert) != bool(args.key_file):
        parser.error("--cert and --key must be supplied together")
    if not args.insecure_dev and not args.cert:
        parser.error("TLS is required; provide --cert/--key or explicitly pass --insecure-dev")

    tls_context: ssl.SSLContext | None = None
    if args.cert:
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_3
        tls_context.load_cert_chain(args.cert, args.key_file)

    broker = WebSocketBroker(
        args.host,
        args.port,
        ssl_context=tls_context,
        allow_insecure_dev=args.insecure_dev,
    )
    try:
        asyncio.run(broker.serve_forever())
    except KeyboardInterrupt:
        pass


def main(argv: list[str] | None = None) -> None:
    """Interactive two-user terminal chat entry point."""

    parser = argparse.ArgumentParser(prog="postq", description="PostQ encrypted terminal chat")
    subparsers = parser.add_subparsers(dest="command", required=True)
    chat_parser = subparsers.add_parser("chat", help="join a two-person realtime chat")
    chat_parser.add_argument("--name", required=True, help="local display name and default database name")
    chat_parser.add_argument("--db", type=Path, help="encrypted identity database path")
    chat_parser.add_argument(
        "--broker",
        help="relay URI (defaults to ws://127.0.0.1:8765 for local use)",
    )
    chat_parser.add_argument(
        "--host",
        action="store_true",
        help="start the local two-user relay in this terminal",
    )
    chat_parser.add_argument(
        "--listen-host",
        default="127.0.0.1",
        help="relay bind address when using --host (default: loopback only)",
    )
    chat_parser.add_argument("--port", type=int, default=8765)
    chat_parser.add_argument(
        "--insecure-dev",
        action="store_true",
        help="allow unencrypted ws:// connections beyond localhost; development only",
    )
    args = parser.parse_args(argv)

    try:
        asyncio.run(_chat(args))
    except KeyboardInterrupt:
        print("\nChat ended.")
    except EOFError:
        print("\nChat ended.")
    except (PostQError, OSError, ValueError) as exc:
        print(f"postq: {exc}", file=sys.stderr)


async def _chat(args: argparse.Namespace) -> None:
    name = args.name.strip() or "user"
    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", name).strip("_") or "user"
    database_path = args.db or (Path.home() / ".postq" / f"{safe_name}.db")
    broker_uri = args.broker or f"ws://127.0.0.1:{args.port}"
    parsed_uri = urlparse(broker_uri)
    local_ws = parsed_uri.scheme == "ws" and _is_loopback_host(parsed_uri.hostname)
    allow_insecure = args.insecure_dev or local_ws
    if args.host and args.broker:
        raise ConfigurationError("--broker cannot be combined with --host; use --port for the local relay")
    if args.host and not _is_loopback_host(args.listen_host) and not args.insecure_dev:
        raise ConfigurationError("binding the relay beyond localhost requires --insecure-dev")
    if parsed_uri.scheme == "ws" and not allow_insecure:
        raise ConfigurationError("ws:// is disabled for non-local relays; use wss:// or --insecure-dev")

    passphrase = _prompt_database_passphrase(database_path)
    database = DatabaseManager.from_passphrase(database_path, passphrase)
    relay: WebSocketBroker | None = None
    client: PostQClient | None = None
    receiver_task: asyncio.Task[None] | None = None
    try:
        engine = CryptoEngine()
        try:
            material = database.load_identity()
        except ConfigurationError as exc:
            if str(exc) != "no matching local identity is stored":
                raise
            PostQClient.provision_identity(engine, database)
            material = database.load_identity()

        if args.host:
            relay = WebSocketBroker(
                args.listen_host,
                args.port,
                allow_insecure_dev=True,
            )
            await relay.start()
            print(f"Local relay listening on ws://127.0.0.1:{relay.bound_port}")
            broker_uri = f"ws://127.0.0.1:{relay.bound_port}"

        transport = WebSocketBrokerClient(broker_uri, allow_insecure=allow_insecure)
        client = PostQClient(engine, database, transport)
        await client.connect()
        own_fingerprint = engine.identity_fingerprint(material.bundle)
        print(f"Connected as {name}")
        print(f"Your identity ID: {material.identity_id}")
        print(f"Your fingerprint: {own_fingerprint}")
        print("This relay accepts two identities. Waiting for the other user...")

        peer_id = await _wait_for_peer(transport)
        peer_bundle, fingerprint = await client.discover_contact(peer_id)
        print(f"Peer identity ID: {peer_id}")
        print(f"Peer fingerprint: {fingerprint}")
        print("Compare this fingerprint with your peer through a trusted channel before approving.")
        try:
            approval = await asyncio.to_thread(input, "Approve this peer? Type yes to continue: ")
        except EOFError:
            print("\nChat closed before peer approval.")
            return
        if approval.strip().lower() != "yes":
            print("Peer was not approved. Chat closed.")
            return
        client.approve_contact(peer_bundle, fingerprint)

        conversation_id = hashlib.sha256(
            "\0".join(sorted((material.identity_id, peer_id))).encode("ascii")
        ).hexdigest()
        print(f"Chat with {peer_id[:12]} is ready. Type /quit to leave.")
        receiver_task = asyncio.create_task(
            _receive_chat_messages(client, peer_id),
            name="postq-chat-receiver",
        )
        while True:
            try:
                line = await asyncio.to_thread(input, f"{name}> ")
            except EOFError:
                break
            if line.strip() == "/quit":
                break
            if not line:
                continue
            try:
                await client.send_message(peer_id, line.encode("utf-8"), conversation_id=conversation_id)
                print(f"you> {line}")
            except (PostQError, ValueError) as exc:
                print(f"Message not sent: {exc}")
    finally:
        if receiver_task is not None:
            receiver_task.cancel()
            try:
                await receiver_task
            except asyncio.CancelledError:
                pass
        if client is not None:
            await client.close()
        database.close()
        if relay is not None:
            await relay.close()


async def _wait_for_peer(transport: WebSocketBrokerClient) -> str:
    while True:
        peers = await transport.list_peers()
        if peers:
            return peers[0]
        await asyncio.sleep(1)


async def _receive_chat_messages(client: PostQClient, peer_id: str) -> None:
    while True:
        try:
            received = await client.receive_message()
        except asyncio.CancelledError:
            raise
        except BrokerError as exc:
            print(f"\nRelay connection ended: {exc}")
            return
        except PostQError as exc:
            print(f"\nCould not accept a message: {exc}")
            continue
        message = received.plaintext.decode("utf-8", errors="replace")
        print(f"\n{peer_id[:12]}> {message}")


def _prompt_database_passphrase(path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    is_existing = path.exists()
    while True:
        prompt = "Database passphrase: " if is_existing else "Create a database passphrase (12+ characters): "
        passphrase = getpass.getpass(prompt)
        if len(passphrase.encode("utf-8")) < 12:
            print("Use at least 12 characters.")
            continue
        if is_existing:
            return passphrase
        confirmation = getpass.getpass("Confirm passphrase: ")
        if passphrase == confirmation:
            return passphrase
        print("Passphrases did not match.")


def _is_loopback_host(host: str | None) -> bool:
    if host is None:
        return False
    if host.lower() == "localhost":
        return True
    try:
        import ipaddress

        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
