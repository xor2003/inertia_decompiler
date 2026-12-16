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
from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

ROOT: Path = Path(__file__).resolve().parents[2]
# The content-keyed cache holds multi-megabyte generated C and objects per module;
# a full home partition must be able to move it to another filesystem.
CACHE: Path = Path(os.environ.get("INERTIA_CYTHON_MODULE_CACHE") or ROOT / ".cache/cython-tree")


def module_source(module: str) -> Path:
    """Resolve a dotted module name to its authoritative Python source."""
    path = ROOT.joinpath(*module.split("."))
    return path / "__init__.py" if path.is_dir() else path.with_suffix(".py")


@dataclass(frozen=True)
class _Installation:
    """Outcome of checking or replacing a single extension under the build lock."""

    path: Path
    replaced: bool


def install_module(module: str, *, force: bool = False, only_stale: bool = False) -> Path:
    """Return the installed path, preserving a verified, unchanged extension."""
    return _install_module(module, force=force, only_stale=only_stale).path


@contextmanager
def _module_build_locks() -> Generator[None]:
    """Protect both the cache and the shared checkout when a build uses a relocated cache."""
    directories = {CACHE.resolve(), (ROOT / ".cache/cython-tree").resolve()}
    with ExitStack() as locks:
        for directory in sorted(directories):
            directory.mkdir(parents=True, exist_ok=True)
            lock = locks.enter_context((directory / "build.lock").open("a"))
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


def _install_module(module: str, *, force: bool, only_stale: bool) -> _Installation:
    """Resolve the build identity and install only a different or damaged binary."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from tools.dev.build_cython_vex import build
    from tools.dev.cython_sync import needs_build, source_digest

    source = module_source(module)
    if not source.is_file():
        raise SystemExit(f"Missing authoritative source: {source}")
    with _module_build_locks():
        destination = source.with_suffix(sysconfig.get_config_var("EXT_SUFFIX"))
        if only_stale and not force and destination.exists() and not needs_build(module, source, destination, CACHE):
            return _Installation(destination, replaced=False)
        artifact = build(force=force, source=source, module=module, cache=CACHE)
        cohort = CACHE / artifact.relative_to(CACHE).parts[0]
        receipt = json.loads((cohort / "receipt.json").read_text())
        digest = source_digest(source)
        if receipt["source_sha256"].encode("ascii") != digest:
            raise RuntimeError(f"{source} changed before activation")
        expected_binary = receipt["extension_sha256"].encode("ascii")
        result = _activate(source, destination, artifact, digest, expected_binary, force=force)
        for intermediate in ("cgen", "temp"):
            if (cohort / intermediate).is_dir():
                shutil.rmtree(cohort / intermediate)
        return result


def _activate(
    source: Path,
    destination: Path,
    artifact: Path,
    expected_source: bytes,
    expected_binary: bytes,
    *,
    force: bool,
) -> _Installation:
    """Keep the installed inode on a full match and verify staged bytes before replacement."""
    from tools.dev.cython_sync import STAMP, source_digest

    stamp = expected_source + b":" + expected_binary
    if (
        not force
        and destination.is_file()
        and STAMP in os.listxattr(destination)
        and os.getxattr(destination, STAMP) == stamp
        and source_digest(destination) == expected_binary
    ):
        return _Installation(destination, replaced=False)
    staged = destination.with_name(f"{destination.name}.{os.getpid()}.staged")
    try:
        shutil.copy2(artifact, staged)
        if source_digest(staged) != expected_binary:
            raise RuntimeError(f"{artifact} changed before activation")
        os.setxattr(staged, STAMP, stamp)
        if source_digest(source) != expected_source:
            raise RuntimeError(f"{source} changed before activation")
        staged.replace(destination)
    finally:
        staged.unlink(missing_ok=True)
    return _Installation(destination, replaced=True)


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
        result = _install_module(name, force=args.force, only_stale=args.only_stale)
        action = "INSTALLED" if result.replaced else "REUSED"
        print(f"{action} {result.path} {result.path.stat().st_size}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
