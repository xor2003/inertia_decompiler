# cython: language_level=3, infer_types=True
"""Locate and build optional helper signature catalogs for CLI runs.

Layer: CLI/fallback/reporting.
Responsibility: prepare optional signature catalogs without making signatures required semantic evidence.
"""

from __future__ import annotations

import builtins
import os
from functools import lru_cache
from pathlib import Path

import cython

from tools.signatures.signature_matching_policy import signature_matching_disabled


@cython.ccall
def _catalog_manifest_path(output_path: Path) -> Path:
    """Locate the input fingerprint manifest beside the generated catalog."""
    return output_path.parent / "repo_signature_catalog.sources.txt"


@cython.ccall
def _catalog_tool_manifest_path(output_path: Path) -> Path:
    """Locate the builder fingerprint manifest used for policy invalidation."""
    return output_path.parent / "repo_signature_catalog.tools.txt"


@cython.ccall
def _catalog_source_lines(catalog_root: Path) -> tuple[str, ...]:
    """Fingerprint source inputs, excluding generated catalog caches."""
    from tools.signatures.signature_catalog import discover_signature_inputs

    path: object
    lines: list[str] = []
    for path in discover_signature_inputs((catalog_root,), recursive=True):
        if ".signature_catalog_cache" in path.parts:
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        lines.append(f"{path.resolve()}|{stat.st_size}|{stat.st_mtime_ns}")
    return tuple(lines)


@cython.ccall
def _catalog_tool_lines(root: Path) -> tuple[str, ...]:
    """Fingerprint every implementation that controls the generated catalog."""
    path: object
    tool_paths = (
        Path(__file__).resolve(),
        root / "tools/signatures/signature_catalog.py",
        root / "tools/signatures/omf_pat.py",
        root / "tools/signatures/flair_paths.py",
        root / "tools/signatures/signature_matching_policy.py",
    )
    lines: list[str] = []
    for path in tool_paths:
        try:
            resolved = path.resolve()
            stat = resolved.stat()
        except OSError:
            continue
        lines.append(f"{resolved}|{stat.st_size}|{stat.st_mtime_ns}")
    return tuple(lines)


def _manifest_matches(manifest_path: Path, source_lines: object) -> cython.bint:
    """Check whether a stored fingerprint set matches the current inputs."""
    if not manifest_path.exists():
        return False
    try:
        existing = tuple(line.strip() for line in builtins.iter(manifest_path.read_text().splitlines()) if line.strip())
    except OSError:
        return False
    return existing == source_lines


def _write_manifest(manifest_path: Path, source_lines: object) -> None:
    """Persist catalog fingerprints after successful generation."""
    manifest_path.write_text("".join(f"{line}\n" for line in iter(source_lines)))


@lru_cache(maxsize=2)
def default_signature_catalog_path(repo_root: Path | None = None) -> Path | None:
    """Return an automatic runtime catalog requiring library-archive provenance.

    Sample OBJ and unknown PAT origins are not evidence for library exclusion.
    Explicit caller-selected catalogs remain independent of this default policy.
    """

    def _impl() -> Path | None:
        if signature_matching_disabled():
            return None
        root = repo_root or Path(__file__).resolve().parents[2]
        catalog_root = root / "signature_catalogs"
        if not catalog_root.exists():
            return None
        cache_dir = catalog_root / ".signature_catalog_cache"
        output_path = cache_dir / "repo_signature_catalog.pat"
        manifest_path = _catalog_manifest_path(output_path)
        tool_manifest_path = _catalog_tool_manifest_path(output_path)
        force_refresh = os.environ.get("INERTIA_REBUILD_SIGNATURE_CATALOG", "").strip() not in {
            "",
            "0",
            "false",
            "False",
        }
        tool_lines = _catalog_tool_lines(root)
        if (
            output_path.exists()
            and manifest_path.exists()
            and _manifest_matches(tool_manifest_path, tool_lines)
            and not force_refresh
        ):
            return output_path
        source_lines = _catalog_source_lines(catalog_root)
        try:
            from tools.signatures.signature_catalog import build_signature_catalog

            build_signature_catalog(
                (catalog_root,), output_path, recursive=True, cache_dir=cache_dir,
                library_only=True,
            )
            _write_manifest(manifest_path, source_lines)
            _write_manifest(tool_manifest_path, tool_lines)
        except Exception:
            return None
        return output_path if output_path.exists() else None

    return _impl()
