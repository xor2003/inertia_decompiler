#!/usr/bin/env python3
"""Layer: Tooling/build.

Responsibility: rebuild one compiled-tree module in place through the shared
``build_cython_vex`` machinery (its directives, compile flags and content-keyed
cache are the one build truth), then install the extension beside the
authoritative source so the import shadow matches the rest of the compiled
tree. Never run it while a case is executing: the cache-source digest of live
workers would change under them.
"""

from __future__ import annotations

import argparse
import fcntl
import os
import shutil
import sys
from pathlib import Path

ROOT: Path = Path(__file__).resolve().parents[2]
# The content-keyed cache holds multi-megabyte generated C and objects per module;
# a full home partition must be able to move it to another filesystem.
CACHE: Path = Path(os.environ.get("INERTIA_CYTHON_MODULE_CACHE") or ROOT / ".cache/cython-tree")


def module_source(module: str) -> Path:
    """Resolve a dotted module name to its authoritative Python source."""
    return ROOT.joinpath(*module.split(".")).with_suffix(".py")


def install_module(module: str, *, force: bool = False) -> Path:
    """Build ``module`` and install its extension beside the source; return the installed path."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from tools.dev.build_cython_vex import build

    source = module_source(module)
    if not source.is_file():
        raise SystemExit(f"Missing authoritative source: {source}")
    CACHE.mkdir(parents=True, exist_ok=True)
    with (CACHE / "build.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        artifact = build(force=force, source=source, module=module, cache=CACHE)
    destination = source.parent / artifact.name
    staged = destination.with_name(f"{destination.name}.{os.getpid()}.staged")
    shutil.copy2(artifact, staged)
    staged.replace(destination)
    return destination


def main(argv: list[str] | None = None) -> int:
    """Install each named compiled-tree module; refuse names outside the package."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", nargs="+", help="Dotted module name, e.g. inertia.cli.cli_decompilation")
    parser.add_argument("--force", action="store_true", help="Regenerate C and rebuild even when the cache matches")
    args = parser.parse_args(argv)
    for name in args.module:
        if not name.startswith("inertia.") and not name.startswith("tools."):
            raise SystemExit(f"Module outside the compiled tree: {name}")
        installed = install_module(name, force=args.force)
        print(f"INSTALLED {installed} {installed.stat().st_size}")
    for cohort in CACHE.glob("*/"):
        # Generated C and objects are rebuilt from the receipt-verified extension;
        # keeping them would hold tens of megabytes per module for nothing.
        shutil.rmtree(cohort / "cgen", ignore_errors=True)
        shutil.rmtree(cohort / "temp", ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
