# cython: language_level=3, infer_types=True
"""Locate and build optional helper signature catalogs for CLI runs.

Layer: CLI/fallback/reporting.
Responsibility: prepare optional signature catalogs without making signatures required semantic evidence.
"""

from __future__ import annotations

import fcntl
import filecmp
import logging
import os
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory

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


def _artifact_identity(path: Path) -> str:
    """Detect edits and replacements, including edits with restored mtimes."""
    resolved = path.resolve()
    stat = resolved.stat()
    return (
        f"{resolved}|{stat.st_size}|{stat.st_mtime_ns}|{stat.st_dev}|"
        f"{stat.st_ino}|{stat.st_ctime_ns}"
    )


def _catalog_source_lines(catalog_root: Path) -> tuple[str, ...]:
    """Fingerprint all selected inputs, excluding generated catalog caches."""
    from tools.signatures.signature_catalog import discover_signature_inputs

    return tuple(_artifact_identity(path) for path in discover_signature_inputs((catalog_root,), recursive=True))


def _catalog_tool_lines(root: Path) -> tuple[str, ...]:
    """Fingerprint every implementation that controls the generated catalog."""
    tool_paths = (
        Path(__file__),
        root / "tools/signatures/signature_catalog.py",
        root / "tools/signatures/omf_pat.py",
        root / "tools/signatures/flair_paths.py",
        root / "tools/signatures/signature_matching_policy.py",
    )
    return tuple(_artifact_identity(path) for path in tool_paths if path.is_file())


def _manifest_matches(manifest_path: Path, expected: tuple[str, ...]) -> bool:
    """Check the complete manifest without treating partial writes as hits."""
    try:
        return tuple(manifest_path.read_text().splitlines()) == expected
    except (FileNotFoundError, UnicodeDecodeError):
        return False


def _publish_manifest(staged: Path, destination: Path, lines: tuple[str, ...]) -> None:
    """Publish complete catalog metadata by renaming a sibling file."""
    staged.write_text("".join(f"{line}\n" for line in lines))
    staged.replace(destination)


def _catalog_current(output: Path, sources: tuple[str, ...], tools: tuple[str, ...]) -> bool:
    """Require the selected inputs, builder and actual output to agree."""
    return (
        output.is_file()
        and _manifest_matches(_catalog_tool_manifest_path(output), tools)
        and _manifest_matches(_catalog_manifest_path(output), (*sources, _artifact_identity(output)))
    )


def _build_catalog(root: Path, output: Path, sources: tuple[str, ...], tools: tuple[str, ...]) -> None:
    """Stage a library-only catalog and preserve cached specs for identical bytes."""
    from tools.signatures.signature_catalog import build_signature_catalog

    catalog_root = root / "signature_catalogs"
    with TemporaryDirectory(dir=output.parent, prefix="build-") as directory:
        candidate = Path(directory) / output.name
        build_signature_catalog(
            (catalog_root,), candidate, recursive=True, cache_dir=output.parent, library_only=True,
        )
        if sources != _catalog_source_lines(catalog_root) or tools != _catalog_tool_lines(root):
            raise OSError(f"signature inputs changed while building {output}")
        # The pattern cache key includes mtime. Replacing an identical 500 MiB
        # catalog would force a second full parse and regex compilation.
        if not output.is_file() or not filecmp.cmp(candidate, output, shallow=False):
            candidate.replace(output)
        _publish_manifest(
            Path(directory) / "sources", _catalog_manifest_path(output), (*sources, _artifact_identity(output)),
        )
        _publish_manifest(Path(directory) / "tools", _catalog_tool_manifest_path(output), tools)


def _ensure_catalog(root: Path, output: Path, *, force_refresh: bool) -> None:
    """Serialize cold requests and recheck the winner's publication under lock."""
    catalog_root = root / "signature_catalogs"
    # A valid prebuilt catalog remains usable in a read-only checkout.
    if not force_refresh and output.is_file() and _catalog_current(
        output, _catalog_source_lines(catalog_root), _catalog_tool_lines(root),
    ):
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        sources = _catalog_source_lines(catalog_root)
        tools = _catalog_tool_lines(root)
        if not force_refresh and _catalog_current(output, sources, tools):
            return
        _build_catalog(root, output, sources, tools)


@lru_cache(maxsize=2)
def default_signature_catalog_path(repo_root: Path | None = None) -> Path | None:
    """Return one library-only catalog per process and verify every fresh disk lookup.

    Sample OBJ and unknown PAT origins are not evidence for library exclusion.
    Explicit caller-selected catalogs remain independent of this default policy.
    """
    if signature_matching_disabled():
        return None
    root = repo_root or Path(__file__).resolve().parents[2]
    catalog_root = root / "signature_catalogs"
    if not catalog_root.is_dir():
        return None
    output = catalog_root / ".signature_catalog_cache" / "repo_signature_catalog.pat"
    force_refresh = os.environ.get("INERTIA_REBUILD_SIGNATURE_CATALOG", "").strip() not in {
        "", "0", "false", "False",
    }
    try:
        _ensure_catalog(root, output, force_refresh=force_refresh)
    except OSError as exc:
        logging.getLogger(__name__).warning("Optional signature catalog %s unavailable: %s", output, exc)
        return None
    return output
