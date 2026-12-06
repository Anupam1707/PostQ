from __future__ import annotations

import subprocess
import sys


def test_core_import_does_not_load_examples_network_or_store() -> None:
    code = (
        "import sys, cyphra; "
        "blocked = ('cyphra.examples', 'cyphra.network', 'cyphra.store', 'cyphra.storage'); "
        "assert not any(name == prefix or name.startswith(prefix + '.') "
        "for name in sys.modules for prefix in blocked)"
    )
    subprocess.run([sys.executable, "-c", code], check=True)
