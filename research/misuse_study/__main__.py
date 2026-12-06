from __future__ import annotations

import importlib.metadata
from pathlib import Path

SNIPPETS = (
    "cyphra_sdk.py",
    "pynacl_sealedbox.py",
    "manual_cryptography.py",
    "kem_only.py",
)
SECURITY_DECISIONS = {
    "cyphra_sdk.py": (
        "recipient bundle",
        "application context",
    ),
    "pynacl_sealedbox.py": ("recipient public key",),
    "manual_cryptography.py": (
        "X25519 exchange",
        "32-byte random salt",
        "HKDF-SHA384",
        "32-byte derived key",
        "empty HKDF info",
        "AES-256-GCM",
        "12-byte random nonce",
        "no associated data",
    ),
    "kem_only.py": (
        "ML-KEM-768",
        "HKDF-SHA384",
        "32-byte derived key",
        "no salt",
        "fixed HKDF info string",
    ),
}


def main() -> None:
    root = Path(__file__).parent
    for name in SNIPPETS:
        source = (root / name).read_text()
        lines = source.splitlines()
        print(
            f"{name}: physical_lines={len(lines)} "
            f"nonblank_lines={sum(bool(line.strip()) for line in lines)} "
            f"bytes={len(source.encode())} "
            f"security_decisions={len(SECURITY_DECISIONS[name])} "
            f"decision_list={'; '.join(SECURITY_DECISIONS[name])}"
        )
    for distribution in ("cyphra", "PyNaCl", "cryptography", "pqcrypto"):
        try:
            version = importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:
            version = "not-installed"
        print(f"{distribution}=={version}")


if __name__ == "__main__":
    main()
