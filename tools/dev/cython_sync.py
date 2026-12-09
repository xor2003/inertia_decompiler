"""Layer: Development tooling.

Responsibility: refresh in-place Inertia extensions before CPython loads them.
"""

from __future__ import annotations

import hashlib
import importlib.machinery as machinery
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from functools import lru_cache
from importlib.machinery import ModuleSpec
from pathlib import Path
from types import ModuleType

ROOT: Path = Path(__file__).resolve().parents[2]
STAMP: str = "user.inertia.source_sha256"
TREE: Path = ROOT / "inertia"


def source_digest(source: Path) -> bytes:
    """Hash authoritative source bytes, including edits with preserved timestamps."""
    return hashlib.sha256(source.read_bytes()).hexdigest().encode("ascii")


@lru_cache(maxsize=1)
def _recorded_extensions(cache: Path) -> dict[str, set[tuple[str, str]]]:
    """Index historical content pairs once per process for legacy installations."""
    pairs: dict[str, set[tuple[str, str]]] = {}
    for path in cache.glob("*/receipt.json"):
        try:
            record = json.loads(path.read_bytes())
        except (FileNotFoundError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(record, dict) and record.get("receipt_schema") == 1:
            module, source, binary = (record.get(k) for k in ("module", "source_sha256", "extension_sha256"))
            if isinstance(module, str) and isinstance(source, str) and isinstance(binary, str):
                pairs.setdefault(module, set()).add((source, binary))
    return pairs


def needs_build(module: str, source: Path, extension: Path, cache: Path) -> bool:
    """Require a build stamp or a historical receipt matching both installed files."""
    digest = source_digest(source)
    if STAMP in os.listxattr(extension):
        return os.getxattr(extension, STAMP) != digest + b":" + source_digest(extension)
    candidates = _recorded_extensions(cache).get(module)
    return not candidates or (digest.decode("ascii"), source_digest(extension).decode("ascii")) not in candidates


class CythonSyncFinder:
    """Refresh workspace binaries before the extension loader maps them."""

    @staticmethod
    def find_spec(fullname: str, path: Sequence[str] | None = None,
                  target: ModuleType | None = None) -> ModuleSpec | None:
        """Intercept only extensions whose sibling source belongs to this checkout."""
        if fullname != "inertia" and not fullname.startswith("inertia."):
            return None
        spec = machinery.PathFinder.find_spec(fullname, path, target)
        if spec is None or not isinstance(spec.loader, machinery.ExtensionFileLoader) or not spec.origin:
            return None
        extension = Path(spec.origin)
        if not extension.is_relative_to(TREE):
            return None
        source = extension.with_name(extension.name.split(".", 1)[0] + ".py")
        cache = Path(os.environ.get("INERTIA_CYTHON_MODULE_CACHE") or ROOT / ".cache/cython-tree").resolve()
        if source.is_file() and needs_build(fullname, source, extension, cache):
            subprocess.run(
                [sys.executable, "-m", "tools.dev.build_cython_module", "--only-stale", fullname],
                cwd=ROOT, check=True, stdout=2, env={**os.environ, "INERTIA_CYTHON_MODULE_CACHE": str(cache)},
            )
        return spec


def enable() -> None:
    """Install once, preserving custom finders ahead of the standard path finder."""
    if CythonSyncFinder not in sys.meta_path:
        sys.meta_path.insert(sys.meta_path.index(machinery.PathFinder), CythonSyncFinder)
