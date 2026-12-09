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
import json
import os
import shutil
import sys
import sysconfig
from pathlib import Path

ROOT: Path = Path(__file__).resolve().parents[2]
# The content-keyed cache holds multi-megabyte generated C and objects per module;
# a full home partition must be able to move it to another filesystem.
CACHE: Path = Path(os.environ.get("INERTIA_CYTHON_MODULE_CACHE") or ROOT / ".cache/cython-tree")


def module_source(module: str) -> Path:
    """Resolve a dotted module name to its authoritative Python source."""
    path = ROOT.joinpath(*module.split("."))
    return path / "__init__.py" if path.is_dir() else path.with_suffix(".py")


def install_module(module: str, *, force: bool = False, only_stale: bool = False) -> Path:
    """Build ``module`` and install its extension beside the source; return the installed path."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from tools.dev.build_cython_vex import build
    from tools.dev.cython_sync import STAMP, needs_build, source_digest

    source = module_source(module)
    if not source.is_file():
        raise SystemExit(f"Missing authoritative source: {source}")
    CACHE.mkdir(parents=True, exist_ok=True)
    with (CACHE / "build.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        destination = source.with_suffix(sysconfig.get_config_var("EXT_SUFFIX"))
        if only_stale and destination.exists() and not needs_build(module, source, destination, CACHE):
            return destination
        artifact = build(force=force, source=source, module=module, cache=CACHE)
        cohort = CACHE / artifact.relative_to(CACHE).parts[0]
        receipt = json.loads((cohort / "receipt.json").read_text())
        digest = source_digest(source)
        if receipt["source_sha256"].encode("ascii") != digest:
            raise RuntimeError(f"{source} changed before activation")
        staged = destination.with_name(f"{destination.name}.{os.getpid()}.staged")
        try:
            shutil.copy2(artifact, staged)
            os.setxattr(staged, STAMP, digest + b":" + receipt["extension_sha256"].encode("ascii"))
            staged.replace(destination)
        finally:
            staged.unlink(missing_ok=True)
        for intermediate in ("cgen", "temp"):
            if (cohort / intermediate).is_dir():
                shutil.rmtree(cohort / intermediate)
    return destination


def main(argv: list[str] | None = None) -> int:
    """Install each named compiled-tree module; refuse names outside the package."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", nargs="+", help="Dotted module name, e.g. inertia.cli.cli_decompilation")
    parser.add_argument("--force", action="store_true", help="Regenerate C and rebuild even when the cache matches")
    parser.add_argument("--only-stale", action="store_true", help="Recheck after acquiring the build lock")
    args = parser.parse_args(argv)
    for name in args.module:
        if name != "inertia" and not name.startswith(("inertia.", "tools.")):
            raise SystemExit(f"Module outside the compiled tree: {name}")
        installed = install_module(name, force=args.force, only_stale=args.only_stale)
        print(f"INSTALLED {installed} {installed.stat().st_size}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
