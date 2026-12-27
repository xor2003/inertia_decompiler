"""Check that the Cython cohort imports with its verified VEX implementation.

Layer: Tooling/build.
Responsibility: bind a clean import to the built extensions, copied Python
sources and VEX bundle, and reuse only an exact successful verification.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path

from inertia.native_bundle import verified_bundle_directory
from tools.dev import native_extensions

REPO_ROOT: Path = Path(__file__).resolve().parents[2]


def _isolated_package_sources() -> dict[str, Path]:
    """Keep compiler and tool imports in the same source snapshot."""
    return {name: REPO_ROOT / name for name in ("inertia", "tools")}


def _import_smoke_identity(modules: tuple[str, ...], artifact_root: Path) -> str:
    """Bind the import result to the exact staged and original contents."""
    return native_extensions.build_import_smoke_identity(
        modules=modules,
        package_sources=_isolated_package_sources(),
        artifact_root=artifact_root,
        control_inputs=(REPO_ROOT / "pyproject.toml", Path(__file__).resolve(), Path(native_extensions.__file__)),
        schema="cython-import-v1",
    )


def _stage_extension(module: str, artifact: Path, cache_root: Path, output: Path) -> None:
    """Require a confined, source-matched extension and verify the staged bytes."""
    parts = module.split(".")
    if parts[0] != "inertia" or not all(part.isidentifier() for part in parts):
        raise ValueError(f"Invalid Cython module name: {module}")
    cache = cache_root.joinpath(*parts)
    if not cache.resolve().is_relative_to(cache_root.resolve()):
        raise ValueError(f"Cython module cache escapes build root: {cache}")
    source = output.joinpath(*parts).with_suffix(".py")
    manifest = cache / "active.json"
    directory = verified_bundle_directory(manifest, cache, source, parts[-1])
    if directory is None:
        raise ValueError(f"Missing or stale Cython build for {module}")
    record = json.loads(manifest.read_text(encoding="utf-8"))
    if (cache / record["extension"]).resolve() != artifact.resolve() or directory != artifact.resolve().parent:
        raise ValueError(f"Unexpected Cython artifact for {module}: {artifact}")
    target = source.parent / artifact.resolve().name
    shutil.copyfile(artifact, target)
    if hashlib.sha256(target.read_bytes()).hexdigest() != record["extension_sha256"]:
        raise ValueError(f"Cython extension changed during staging: {artifact}")


def _check_imports(modules: tuple[str, ...], output: Path, attestation: Path) -> int:
    """Never attest a failed import or a cohort that changed during import."""
    identity = _import_smoke_identity(modules, output)
    if native_extensions.import_smoke_attestation_matches(attestation, identity):
        print(f"Cython: reused verified import smoke for {len(modules)} modules")
        return 0
    result = native_extensions.run_compiled_import_smoke(
        modules=modules, lib_path=output, source_path=REPO_ROOT, python_executable=Path(sys.executable),
    )
    if result:
        return result
    if identity != _import_smoke_identity(modules, output):
        raise RuntimeError("Native import inputs changed during verification")
    native_extensions.write_import_smoke_attestation(attestation, identity)
    return 0


def verify_cohort(artifacts: Mapping[str, Path], cache_root: Path) -> int:
    """Import only the requested native modules and the source-bound VEX bundle."""
    if not artifacts:
        raise ValueError("Empty Cython import cohort")
    with tempfile.TemporaryDirectory(prefix="cython-import-") as directory:
        output = Path(directory)
        native_extensions.sync_isolated_package_sources(
            output_root=output, package_sources=_isolated_package_sources(),
        )
        for module, artifact in artifacts.items():
            _stage_extension(module, artifact, cache_root, output)
        if native_extensions.stage_isolated_vex_extension(repo_root=REPO_ROOT, artifact_root=output) is None:
            raise RuntimeError("Missing or stale VEX build. Run tools/dev/build_cython_vex.py first.")
        return _check_imports(tuple(artifacts), output, cache_root / "import-smoke.sha256")
