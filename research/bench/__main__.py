"""Run the reproducible Cyphra research benchmark suite.

Example:

    python -m research.bench --out results/<machine>.json

The default is deliberately substantial: 10,000 timed operations per
microbenchmark after a 100-operation warm-up.  The output contains raw latency
samples, percentile summaries, bootstrap confidence intervals, and a separate
machine manifest.  Research results must be generated, never hand-entered.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.metadata
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cyphra import SealedBox, generate_keypair, seal
from cyphra import open as open_box
from cyphra.crypto.backend import default_mlkem_backend
from cyphra.examples.messaging.protocol import RelayPacket
from cyphra.examples.messaging.transports import WebSocketRelayTransport
from cyphra.examples.messaging.websocket_broker import WebSocketBroker
from cyphra.models import b64decode, b64encode
from cyphra.store import DatabaseManager
from research.bench.baselines import (
    MLKEMOnlyAdapter,
    PyNaClSealedBoxAdapter,
    X25519OnlyAdapter,
)

DEFAULT_SIZES = (1, 256, 4 * 1024, 64 * 1024, 1024 * 1024)
PERCENTILES = (50.0, 95.0, 99.0)


def _package_versions() -> dict[str, str | None]:
    packages = (
        "cyphra",
        "argon2-cffi",
        "certifi",
        "cryptography",
        "pqcrypto",
        "sqlcipher3",
        "websockets",
        "hypothesis",
        "PyNaCl",
        "psutil",
    )
    versions: dict[str, str | None] = {}
    for package in packages:
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    return versions


def _run_text_command(command: list[str]) -> str | None:
    try:
        result = subprocess.run(command, check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip() or None


def _git_manifest() -> dict[str, Any]:
    commit = _run_text_command(["git", "rev-parse", "HEAD"])
    describe = _run_text_command(["git", "describe", "--tags", "--always", "--dirty"])
    tags_at_head = _run_text_command(["git", "tag", "--points-at", "HEAD"])
    status = _run_text_command(["git", "status", "--porcelain"])
    return {
        "git_commit_hash": commit,
        "git_describe": describe,
        "git_tags_at_head": tags_at_head.splitlines() if tags_at_head else [],
        "working_tree_dirty_at_start": bool(status),
    }


def _cpu_model() -> str | None:
    if sys.platform == "darwin":
        return _run_text_command(["sysctl", "-n", "machdep.cpu.brand_string"])
    if sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return platform.processor() or None


def machine_manifest() -> dict[str, Any]:
    return {
        **_git_manifest(),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version,
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_model": _cpu_model(),
        "cpu_count": os.cpu_count(),
        "packages": _package_versions(),
        "mlkem_backend": (
            "pqcrypto.kem.ml_kem_768 (binding does not expose hardware-acceleration status)"
        ),
        "random_seed_policy": (
            "os.urandom for cryptographic inputs; fixed seed only for bootstrap resampling"
        ),
        "memory_measurement": (
            "process RSS sampled every 100 operations; "
            "Python tracemalloc peak is recorded separately"
        ),
    }


def _percentile(values: Iterable[float], percentile: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("percentile requires at least one sample")
    position = (len(ordered) - 1) * percentile / 100.0
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _bootstrap_ci(
    values: list[float],
    *,
    seed: int,
    replicates: int,
    resample_size: int,
) -> dict[str, list[float]]:
    rng = random.Random(seed)
    resample_size = min(resample_size, len(values))
    distributions = {f"p{int(percentile)}": [] for percentile in PERCENTILES}
    for _ in range(replicates):
        sample = [values[rng.randrange(len(values))] for _ in range(resample_size)]
        for percentile in PERCENTILES:
            distributions[f"p{int(percentile)}"].append(_percentile(sample, percentile))
    return {
        key: [
            round(_percentile(samples, 2.5), 3),
            round(_percentile(samples, 97.5), 3),
        ]
        for key, samples in distributions.items()
    }


def _latency_summary(
    samples_us: list[float],
    *,
    bootstrap_seed: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
) -> dict[str, Any]:
    return {
        "count": len(samples_us),
        "mean_us": round(statistics.fmean(samples_us), 3),
        "p50_us": round(_percentile(samples_us, 50), 3),
        "p95_us": round(_percentile(samples_us, 95), 3),
        "p99_us": round(_percentile(samples_us, 99), 3),
        "bootstrap_95ci_us": _bootstrap_ci(
            samples_us,
            seed=bootstrap_seed,
            replicates=bootstrap_replicates,
            resample_size=bootstrap_resample_size,
        ),
        "samples_us": [round(value, 3) for value in samples_us],
    }


def _measure_sync(
    *,
    benchmark: str,
    mode: str,
    operation: str,
    callback: Callable[[], Any],
    operations: int,
    warmup: int,
    bootstrap_seed: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
    payload_size_bytes: int | None = None,
    output_size: Callable[[Any], int] | None = None,
) -> dict[str, Any]:
    last_result: Any = None
    for _ in range(warmup):
        last_result = callback()
    samples_us: list[float] = []
    for _ in range(operations):
        start = time.perf_counter_ns()
        last_result = callback()
        samples_us.append((time.perf_counter_ns() - start) / 1_000.0)
    record: dict[str, Any] = {
        "benchmark": benchmark,
        "mode": mode,
        "operation": operation,
        "payload_size_bytes": payload_size_bytes,
        "operations": operations,
        "warmup_operations": warmup,
        "latency": _latency_summary(
            samples_us,
            bootstrap_seed=bootstrap_seed,
            bootstrap_replicates=bootstrap_replicates,
            bootstrap_resample_size=bootstrap_resample_size,
        ),
    }
    if output_size is not None:
        record["output_bytes"] = output_size(last_result)
        if payload_size_bytes:
            record["expansion_factor"] = round(record["output_bytes"] / payload_size_bytes, 6)
    return record


async def _measure_async(
    *,
    benchmark: str,
    mode: str,
    operation: str,
    callback: Callable[[int], Any],
    operations: int,
    warmup: int,
    bootstrap_seed: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
    payload_size_bytes: int | None = None,
) -> dict[str, Any]:
    for index in range(warmup):
        await callback(index)
    samples_us: list[float] = []
    for index in range(operations):
        start = time.perf_counter_ns()
        await callback(index + warmup)
        samples_us.append((time.perf_counter_ns() - start) / 1_000.0)
    return {
        "benchmark": benchmark,
        "mode": mode,
        "operation": operation,
        "payload_size_bytes": payload_size_bytes,
        "operations": operations,
        "warmup_operations": warmup,
        "latency": _latency_summary(
            samples_us,
            bootstrap_seed=bootstrap_seed,
            bootstrap_replicates=bootstrap_replicates,
            bootstrap_resample_size=bootstrap_resample_size,
        ),
    }


async def _measure_concurrent_async(
    *,
    benchmark: str,
    mode: str,
    operation: str,
    callback: Callable[[int], Any],
    operations: int,
    concurrency: int,
    warmup: int,
    bootstrap_seed: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
    payload_size_bytes: int | None = None,
) -> dict[str, Any]:
    async def timed(index: int) -> float:
        start = time.perf_counter_ns()
        await callback(index)
        return (time.perf_counter_ns() - start) / 1_000.0

    for offset in range(0, warmup, concurrency):
        await asyncio.gather(
            *(timed(index) for index in range(offset, min(offset + concurrency, warmup)))
        )
    samples_us: list[float] = []
    throughput_started = time.perf_counter_ns()
    for offset in range(0, operations, concurrency):
        samples_us.extend(
            await asyncio.gather(
                *(
                    timed(index + warmup)
                    for index in range(offset, min(offset + concurrency, operations))
                )
            )
        )
    throughput_elapsed_seconds = (time.perf_counter_ns() - throughput_started) / 1_000_000_000
    return {
        "benchmark": benchmark,
        "mode": mode,
        "operation": operation,
        "payload_size_bytes": payload_size_bytes,
        "operations": operations,
        "warmup_operations": warmup,
        "concurrency": concurrency,
        "throughput_messages_per_second": operations / throughput_elapsed_seconds,
        "throughput_semantics": (
            "completed submit-and-receive exchanges / operation-phase wall time; "
            "local loopback with the recorded concurrency"
        ),
        "latency": _latency_summary(
            samples_us,
            bootstrap_seed=bootstrap_seed,
            bootstrap_replicates=bootstrap_replicates,
            bootstrap_resample_size=bootstrap_resample_size,
        ),
    }


class _HybridAdapter:
    name = "x25519-mlkem-768-hybrid"
    context = b"research-benchmark/v2"

    def __init__(self) -> None:
        self.sender = generate_keypair()
        self.recipient = generate_keypair()

    def generate_identity(self) -> Any:
        return generate_keypair()

    def encrypt_message(self, payload: bytes) -> bytes:
        return seal(
            payload,
            recipient=self.recipient.public_bundle(),
            sender=self.sender,
            context=self.context,
        )

    def decrypt_message(self, envelope: bytes) -> bytes:
        return open_box(
            envelope,
            recipient=self.recipient,
            expected_sender=self.sender.public_bundle(),
            context=self.context,
        )


class _BaselineAdapter:
    def __init__(
        self,
        implementation: X25519OnlyAdapter | MLKEMOnlyAdapter | PyNaClSealedBoxAdapter,
    ) -> None:
        self.implementation = implementation
        self.name = implementation.name
        self.sender = implementation.generate_identity()
        self.recipient = implementation.generate_identity()

    def generate_identity(self) -> Any:
        return self.implementation.generate_identity()

    def encrypt_message(self, payload: bytes) -> Any:
        return self.implementation.encrypt_message(
            self.sender,
            self.recipient,
            payload,
            conversation_id="research-benchmark",
        )

    def decrypt_message(self, envelope: Any) -> bytes:
        return self.implementation.decrypt_message(
            self.recipient,
            envelope,
            expected_sender=self.sender,
            conversation_id="research-benchmark",
        )


def _wire_size(value: Any) -> int:
    return len(value) if isinstance(value, bytes) else len(value.to_bytes())


def _crypto_benchmarks(
    *,
    sizes: tuple[int, ...],
    operations: int,
    warmup: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
) -> list[dict[str, Any]]:
    adapters = (
        _BaselineAdapter(X25519OnlyAdapter()),
        _BaselineAdapter(MLKEMOnlyAdapter()),
        _BaselineAdapter(PyNaClSealedBoxAdapter()),
        _HybridAdapter(),
    )
    records: list[dict[str, Any]] = []
    for adapter_index, adapter in enumerate(adapters):
        records.append(
            _measure_sync(
                benchmark="crypto",
                mode=adapter.name,
                operation="generate_identity",
                callback=adapter.generate_identity,
                operations=operations,
                warmup=warmup,
                bootstrap_seed=10_000 + adapter_index,
                bootstrap_replicates=bootstrap_replicates,
                bootstrap_resample_size=bootstrap_resample_size,
            )
        )
        for size_index, size in enumerate(sizes):
            payload = b"\xa5" * size
            encrypted = adapter.encrypt_message(payload)
            records.append(
                _measure_sync(
                    benchmark="crypto",
                    mode=adapter.name,
                    operation="encrypt",
                    callback=lambda payload=payload, adapter=adapter: adapter.encrypt_message(
                        payload
                    ),
                    operations=operations,
                    warmup=warmup,
                    bootstrap_seed=20_000 + adapter_index * 100 + size_index,
                    bootstrap_replicates=bootstrap_replicates,
                    bootstrap_resample_size=bootstrap_resample_size,
                    payload_size_bytes=size,
                    output_size=_wire_size,
                )
            )
            records.append(
                _measure_sync(
                    benchmark="crypto",
                    mode=adapter.name,
                    operation="decrypt",
                    callback=lambda encrypted=encrypted, adapter=adapter: adapter.decrypt_message(
                        encrypted
                    ),
                    operations=operations,
                    warmup=warmup,
                    bootstrap_seed=30_000 + adapter_index * 100 + size_index,
                    bootstrap_replicates=bootstrap_replicates,
                    bootstrap_resample_size=bootstrap_resample_size,
                    payload_size_bytes=size,
                )
            )
    return records


def _primitive_benchmarks(
    *,
    operations: int,
    warmup: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
) -> list[dict[str, Any]]:
    backend = default_mlkem_backend()
    mlkem_public, mlkem_private = backend.generate_keypair()
    mlkem_ciphertext, _ = backend.encapsulate(mlkem_public)
    x_private = X25519PrivateKey.generate()
    x_peer = X25519PrivateKey.generate()
    signer = Ed25519PrivateKey.generate()
    signed_data = b"cyphra primitive benchmark v2"
    signature = signer.sign(signed_data)
    aead = AESGCM(os.urandom(32))
    nonce = os.urandom(12)
    payload = b"\xa5" * 256
    encrypted_payload = aead.encrypt(nonce, payload, b"primitive-context")
    identity = generate_keypair()
    recipient = generate_keypair()
    wire = seal(
        payload,
        recipient=recipient.public_bundle(),
        sender=identity,
        context=b"primitive-wire/v2",
    )
    encoded_wire = b64encode(wire)
    shared_secret = os.urandom(64)

    def derive_hkdf() -> bytes:
        return HKDF(
            algorithm=hashes.SHA384(),
            length=32,
            salt=os.urandom(32),
            info=b"cyphra primitive benchmark",
        ).derive(shared_secret)

    callbacks: tuple[tuple[str, Callable[[], Any]], ...] = (
        ("x25519_keygen", X25519PrivateKey.generate),
        ("x25519_exchange", lambda: x_private.exchange(x_peer.public_key())),
        ("mlkem768_keygen", backend.generate_keypair),
        ("mlkem768_encapsulate", lambda: backend.encapsulate(mlkem_public)),
        (
            "mlkem768_decapsulate",
            lambda: backend.decapsulate(mlkem_private, mlkem_ciphertext),
        ),
        ("ed25519_sign", lambda: signer.sign(signed_data)),
        (
            "ed25519_verify",
            lambda: signer.public_key().verify(signature, signed_data),
        ),
        (
            "aes256gcm_encrypt_256_bytes",
            lambda: aead.encrypt(os.urandom(12), payload, b"primitive-context"),
        ),
        (
            "aes256gcm_decrypt_256_bytes",
            lambda: aead.decrypt(nonce, encrypted_payload, b"primitive-context"),
        ),
        ("hkdf_sha384_64_to_32_bytes", derive_hkdf),
        ("sealed_box_parse_256_bytes", lambda: SealedBox.from_bytes(wire)),
        ("sealed_box_serialize_256_bytes", lambda: SealedBox.from_bytes(wire).to_bytes()),
        ("base64_encode_sealed_box", lambda: b64encode(wire)),
        ("base64_decode_sealed_box", lambda: b64decode(encoded_wire)),
    )
    return [
        _measure_sync(
            benchmark="primitive",
            mode="production-backend",
            operation=name,
            callback=callback,
            operations=operations,
            warmup=warmup,
            bootstrap_seed=70_000 + index,
            bootstrap_replicates=bootstrap_replicates,
            bootstrap_resample_size=bootstrap_resample_size,
            payload_size_bytes=256 if "256_bytes" in name else None,
        )
        for index, (name, callback) in enumerate(callbacks)
    ]


def _memory_benchmarks(
    *,
    operations: int,
    warmup: int,
) -> list[dict[str, Any]]:
    import tracemalloc

    import psutil

    adapters = (
        _BaselineAdapter(X25519OnlyAdapter()),
        _BaselineAdapter(MLKEMOnlyAdapter()),
        _BaselineAdapter(PyNaClSealedBoxAdapter()),
        _HybridAdapter(),
    )
    payload = b"\xa5" * 256
    process = psutil.Process()
    records: list[dict[str, Any]] = []
    for adapter in adapters:
        for _ in range(warmup):
            adapter.encrypt_message(payload)
        baseline_rss = process.memory_info().rss
        peak_rss = baseline_rss
        tracemalloc.start()
        for index in range(operations):
            adapter.encrypt_message(payload)
            if index % 100 == 0:
                peak_rss = max(peak_rss, process.memory_info().rss)
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        records.append(
            {
                "benchmark": "memory",
                "mode": adapter.name,
                "operation": "encrypt_peak_tracemalloc",
                "payload_size_bytes": len(payload),
                "operations": operations,
                "warmup_operations": warmup,
                "current_traced_bytes": current,
                "peak_traced_bytes": peak,
                "rss_before_bytes": baseline_rss,
                "peak_rss_bytes_sampled": peak_rss,
                "rss_sampling_interval_operations": 100,
            }
        )
    return records


async def _websocket_benchmark_async(
    *,
    operations: int,
    warmup: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
) -> dict[str, Any]:
    broker = WebSocketBroker(port=0, allow_insecure_dev=True)
    await broker.start()
    sender_transport = WebSocketRelayTransport(
        f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
    )
    recipient_transport = WebSocketRelayTransport(
        f"ws://127.0.0.1:{broker.bound_port}", allow_insecure=True
    )
    try:
        sender = generate_keypair()
        recipient = generate_keypair()
        sender_id = sender.public_bundle().identity_id.hex()
        recipient_id = recipient.public_bundle().identity_id.hex()
        await sender_transport.register(sender_id, sender.public_bundle().to_bytes())
        await recipient_transport.register(recipient_id, recipient.public_bundle().to_bytes())
        payload = b"\xa5" * 256

        async def exchange(index: int) -> None:
            packet = RelayPacket(
                f"benchmark-{index}-{uuid.uuid4().hex}",
                sender_id,
                recipient_id,
                payload,
            )
            await sender_transport.submit(packet)
            received = await recipient_transport.receive()
            if received.payload != payload:
                raise RuntimeError("relay benchmark payload mismatch")

        return await _measure_concurrent_async(
            benchmark="transport",
            mode="websocket-broker-opaque-relay",
            operation="concurrent_submit_and_receive",
            callback=exchange,
            operations=operations,
            concurrency=32,
            warmup=warmup,
            bootstrap_seed=40_000,
            bootstrap_replicates=bootstrap_replicates,
            bootstrap_resample_size=bootstrap_resample_size,
            payload_size_bytes=len(payload),
        )
    finally:
        await sender_transport.close()
        await recipient_transport.close()
        await broker.close()


def _websocket_benchmark(**kwargs: Any) -> dict[str, Any]:
    return asyncio.run(_websocket_benchmark_async(**kwargs))


def _sqlcipher_benchmarks(
    *,
    operations: int,
    warmup: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    sender = generate_keypair()
    recipient = generate_keypair()
    with tempfile.TemporaryDirectory(prefix="cyphra-bench-") as directory:
        path = Path(directory) / "bench.db"
        database = DatabaseManager.from_passphrase(path, "benchmark passphrase 1234")
        key_material = bytes(database._key_material)

        boxes = [
            seal(
                b"\xa5" * 256,
                recipient=recipient.public_bundle(),
                sender=sender,
                context=b"research-storage/v2",
            )
            for _ in range(operations + warmup)
        ]
        box_iterator = iter(boxes)
        message_id = SealedBox.from_bytes(boxes[0]).message_id

        records = [
            _measure_sync(
                benchmark="sqlcipher",
                mode="sqlcipher3",
                operation="insert_envelope",
                callback=lambda: database.save_sealed_box(next(box_iterator)),
                operations=operations,
                warmup=warmup,
                bootstrap_seed=50_000,
                bootstrap_replicates=bootstrap_replicates,
                bootstrap_resample_size=bootstrap_resample_size,
                payload_size_bytes=256,
            ),
            _measure_sync(
                benchmark="sqlcipher",
                mode="sqlcipher3",
                operation="read_envelope",
                callback=lambda: database.load_sealed_box(message_id),
                operations=operations,
                warmup=warmup,
                bootstrap_seed=50_001,
                bootstrap_replicates=bootstrap_replicates,
                bootstrap_resample_size=bootstrap_resample_size,
                payload_size_bytes=256,
            ),
        ]
        database.close()

        records.append(
            _measure_sync(
                benchmark="sqlcipher",
                mode="sqlcipher3",
                operation="reopen_close_raw_key",
                callback=lambda: _open_close_database(path, key_material),
                operations=operations,
                warmup=warmup,
                bootstrap_seed=50_002,
                bootstrap_replicates=bootstrap_replicates,
                bootstrap_resample_size=bootstrap_resample_size,
            )
        )
        wrong_key = bytes(value ^ 1 for value in key_material)
        records.append(
            _measure_sync(
                benchmark="sqlcipher",
                mode="sqlcipher3",
                operation="wrong_key_failure",
                callback=lambda: _wrong_key_failure(path, wrong_key),
                operations=operations,
                warmup=warmup,
                bootstrap_seed=50_003,
                bootstrap_replicates=bootstrap_replicates,
                bootstrap_resample_size=bootstrap_resample_size,
            )
        )
        artifacts = {
            "database_bytes_after_insert": path.stat().st_size,
            "salt_bytes": (
                Path(f"{path}.salt").stat().st_size if Path(f"{path}.salt").exists() else None
            ),
            "sidecar_files": sorted(item.name for item in path.parent.glob(f"{path.name}*")),
            "payload_size_bytes": 256,
        }
    return records, artifacts


def _open_close_database(path: Path, key_material: bytes) -> None:
    database = DatabaseManager(path, key_material)
    database.close()


def _wrong_key_failure(path: Path, key_material: bytes) -> None:
    try:
        DatabaseManager(path, key_material)
    except Exception:
        return
    raise RuntimeError("wrong SQLCipher key unexpectedly opened the database")


def _argon2_benchmark(
    *,
    operations: int,
    warmup: int,
    bootstrap_replicates: int,
    bootstrap_resample_size: int,
) -> dict[str, Any]:
    secret = b"benchmark passphrase 1234"
    salt = b"0123456789abcdef"

    def derive() -> bytes:
        return hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=3,
            memory_cost=64 * 1024,
            parallelism=2,
            hash_len=32,
            type=Type.ID,
        )

    return _measure_sync(
        benchmark="argon2",
        mode="argon2id-64MiB-t3-p2",
        operation="derive_32_byte_sqlcipher_key",
        callback=derive,
        operations=operations,
        warmup=warmup,
        bootstrap_seed=60_000,
        bootstrap_replicates=bootstrap_replicates,
        bootstrap_resample_size=bootstrap_resample_size,
    )


def run(args: argparse.Namespace) -> dict[str, Any]:
    if args.operations < 10_000:
        raise ValueError("--operations must be at least 10000")
    sizes = tuple(args.sizes)
    manifest = machine_manifest()
    if manifest["working_tree_dirty_at_start"]:
        raise RuntimeError("benchmark requires a clean Git working tree")
    if not manifest["git_tags_at_head"]:
        raise RuntimeError("benchmark requires HEAD to have a Git tag")
    config = {
        "sizes_bytes": list(sizes),
        "operations_per_microbenchmark": args.operations,
        "warmup_operations": args.warmup,
        "bootstrap_replicates": args.bootstrap_replicates,
        "bootstrap_resample_size": args.bootstrap_resample_size,
        "bootstrap_confidence": 0.95,
        "timing_clock": "time.perf_counter_ns",
    }
    records: list[dict[str, Any]] = []
    print("Benchmark stage: comparative message sealing/opening", flush=True)
    records.extend(
        _crypto_benchmarks(
            sizes=sizes,
            operations=args.operations,
            warmup=args.warmup,
            bootstrap_replicates=args.bootstrap_replicates,
            bootstrap_resample_size=args.bootstrap_resample_size,
        )
    )
    print("Benchmark stage: primitive operations", flush=True)
    records.extend(
        _primitive_benchmarks(
            operations=args.operations,
            warmup=args.warmup,
            bootstrap_replicates=args.bootstrap_replicates,
            bootstrap_resample_size=args.bootstrap_resample_size,
        )
    )
    print("Benchmark stage: memory and RSS sampling", flush=True)
    records.extend(_memory_benchmarks(operations=args.operations, warmup=args.warmup))
    print("Benchmark stage: local WebSocket relay", flush=True)
    records.append(
        _websocket_benchmark(
            operations=args.operations,
            warmup=args.warmup,
            bootstrap_replicates=args.bootstrap_replicates,
            bootstrap_resample_size=args.bootstrap_resample_size,
        )
    )
    print("Benchmark stage: SQLCipher operations", flush=True)
    sqlcipher_records, sqlcipher_artifacts = _sqlcipher_benchmarks(
        operations=args.operations,
        warmup=args.warmup,
        bootstrap_replicates=args.bootstrap_replicates,
        bootstrap_resample_size=args.bootstrap_resample_size,
    )
    records.extend(sqlcipher_records)
    print("Benchmark stage: Argon2id derivation", flush=True)
    records.append(
        _argon2_benchmark(
            operations=args.operations,
            warmup=args.warmup,
            bootstrap_replicates=args.bootstrap_replicates,
            bootstrap_resample_size=args.bootstrap_resample_size,
        )
    )
    print("Benchmark stages complete", flush=True)
    return {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "manifest": manifest,
        "config": config,
        "artifacts": {"sqlcipher": sqlcipher_artifacts},
        "benchmarks": records,
        "limitations": [
            "Single-process local measurements; no claim about network-wide capacity.",
            "Baselines share message API semantics but use separate wire encodings and suites.",
            "The ML-KEM binding does not expose hardware-acceleration information.",
            "SQLCipher storage benchmarks use a 256-byte envelope payload to bound disk use.",
            "RSS peak is sampled every 100 operations and may miss short-lived allocations.",
        ],
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="raw JSON output path")
    parser.add_argument("--operations", type=int, default=10_000)
    parser.add_argument("--warmup", type=int, default=100)
    parser.add_argument("--bootstrap-replicates", type=int, default=200)
    parser.add_argument("--bootstrap-resample-size", type=int, default=1_024)
    parser.add_argument(
        "--sizes",
        type=int,
        nargs="+",
        default=list(DEFAULT_SIZES),
        help="payload sizes in bytes; default is 1 256 4096 65536 1048576",
    )
    return parser


def main() -> None:
    args = _parser().parse_args()
    result = run(args)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    manifest_path = args.out.with_suffix(".manifest.json")
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": result["schema_version"],
                "manifest": result["manifest"],
                "config": result["config"],
            },
            indent=2,
        )
        + "\n"
    )
    print(f"wrote {args.out}")
    print(f"wrote {manifest_path}")


if __name__ == "__main__":
    main()
