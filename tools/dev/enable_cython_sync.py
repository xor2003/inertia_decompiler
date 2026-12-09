"""Layer: Development tooling.

Responsibility: enable automatic Cython synchronization in the checkout's virtualenv.
"""

from __future__ import annotations

import os
import sys
import sysconfig
from pathlib import Path

from tools.dev.cython_sync import ROOT


def main() -> int:
    """Atomically register the workspace import guard for future virtualenv processes."""
    if sys.prefix == sys.base_prefix:
        raise SystemExit("Run with the project virtualenv Python")
    path = Path(sysconfig.get_path("purelib")) / "inertia_cython_sync.pth"
    staged = path.with_suffix(f".{os.getpid()}.tmp")
    try:
        hook = ROOT / "tools/dev/cython_sync.py"
        staged.write_text(f"import runpy; runpy.run_path({str(hook)!r})['enable']()\n")
        staged.replace(path)
    finally:
        staged.unlink(missing_ok=True)
    print(f"Enabled Cython synchronization via {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
