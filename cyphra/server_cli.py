"""Command-line entry point for the optional local relay server."""

from __future__ import annotations

import argparse
import asyncio
import logging
import ssl

from cyphra.examples.messaging.websocket_broker import WebSocketBroker


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the Cyphra opaque relay")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--cert", help="PEM server certificate")
    parser.add_argument("--key", dest="key_file", help="PEM private key")
    parser.add_argument(
        "--insecure-dev",
        action="store_true",
        help="allow ws:// for local development; never use this in production",
    )
    parser.add_argument("--max-identities", type=int)
    parser.add_argument(
        "--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"]
    )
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
        max_identities=args.max_identities,
    )
    try:
        asyncio.run(broker.serve_forever())
    except KeyboardInterrupt:
        pass
