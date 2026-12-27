#!/usr/bin/env python3
"""Layer: Tooling/build.

Responsibility: compile the authoritative Python 16-bit VEX lifter in pure mode.
No generated files are installed beside sources; interpretation stays available.
The same machinery serves other optional pure-mode modules through the
``source``/``module``/``cache`` parameters; defaults keep the lifter contract.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import shlex
import subprocess
import sys
import sysconfig
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

ROOT: Path = Path(__file__).resolve().parents[2]
SOURCE: Path = ROOT / "inertia/frontend/x86_16/lift_86_16.py"
MODULE: str = "inertia.frontend.x86_16.lift_86_16"
CACHE: Path = ROOT / ".cache/cython-vex"
DIRECTIVES: dict[str, int | bool] = {"language_level": 3, "annotation_typing": False, "binding": True, "infer_types": False}
COMPILE_ARGS: tuple[str, ...] = ("-O2", "-g0")
PIPE_FLAG: str = "-pipe"


def _digest(path: Path) -> str:
    """Hash the exact authoritative source or built extension."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _compiler_command() -> str:
    """Return the selected compiler command honoring ``CC`` overrides."""
    return os.environ.get("CC", sysconfig.get_config_var("CC") or "cc")


@lru_cache(maxsize=8)
def _pipe_supported(command: str) -> bool:
    """Probe ``-pipe`` once per compiler command in this build process.

    A compiler that rejects the flag, fails to run, or times out degrades to
    the base args; portability is verified, never assumed.
    """
    try:
        result = subprocess.run(
            [*shlex.split(command), PIPE_FLAG, "-x", "c", "-c", "-o", os.devnull, "-"],
            input=b"", capture_output=True, timeout=30, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _compile_args(command: str) -> tuple[list[str], bool]:
    """Return effective compile args and whether ``-pipe`` was verified."""
    supported = _pipe_supported(command)
    args = list(COMPILE_ARGS)
    if supported:
        args.append(PIPE_FLAG)
    return args, supported


def _build_flag_identity() -> dict[str, str]:
    """Bind nondefault compiler and linker flags without retaining their raw values."""
    flags = {
        name: os.environ[name]
        for name in ("CFLAGS", "CPPFLAGS", "LDFLAGS", "LDSHARED", "CCSHARED")
        if name in os.environ
    }
    if not flags:
        return {}
    digest = hashlib.sha256(json.dumps(flags, sort_keys=True).encode()).hexdigest()
    return {"build_flags_sha256": digest}


def _recorded_inside_cohort_8616(cohort: Path, recorded: Path | None) -> bool:
    """True only when the receipt-recorded artifact resolves inside the cohort.

    An absolute, ``..``-escaping, or other-cohort path is never an accepted
    artifact and must never be unlinked by cleanup.
    """
    if recorded is None:
        return False
    try:
        return recorded.resolve().is_relative_to(cohort.resolve())
    except OSError:
        return False


def _drop_unverified_outputs_8616(cohort: Path, recorded: Path | None) -> None:
    """Remove cohort outputs the verifier could not bind to a valid receipt.

    Incremental build tools treat a fresher artifact as up-to-date and would
    silently keep corrupted bytes; removing unverified outputs forces an
    honest relink. Deletion is limited to files inside this cohort only —
    a receipt-supplied path outside it is never touched.
    """
    if recorded is not None and _recorded_inside_cohort_8616(cohort, recorded) and recorded.is_file():
        recorded.unlink()
    for candidate in cohort.glob("lib/**/*.so"):
        candidate.unlink()


def _verified_cache_hit_8616(
    *, receipt_path: Path, source: Path, cache: Path, cohort: Path, identity: dict[str, Any],
) -> tuple[dict[str, Any] | None, Path | None]:
    """Return the complete verified manifest and the confined path for cleanup.

    Every authoritative identity field — module, schema, source digest, ABI,
    cython, compiler, flags, pipe support and directives — must match before
    the artifact is trusted, and the recorded extension must resolve inside
    this module's own cohort. A legacy cohort without a receipt, an unreadable
    receipt, or any mismatch yields ``(None, recorded)`` so the caller rebuilds
    explicitly; provenance is never fabricated from the current environment.
    """
    try:
        receipt = json.loads(receipt_path.read_text())
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, None
    if not isinstance(receipt, dict):
        return None, None
    recorded: Path | None = None
    extension = receipt.get("extension")
    if isinstance(extension, str) and extension and not Path(extension).is_absolute():
        candidate = cache / extension
        if _recorded_inside_cohort_8616(cohort, candidate):
            recorded = candidate
    if recorded is None or not _matches_build_identity(receipt, identity):
        return None, recorded
    if not recorded.is_file():
        return None, recorded
    digest = _digest(recorded)
    if digest != receipt.get("extension_sha256") or _digest(source) != identity["source_sha256"]:
        return None, recorded
    return {**identity, "extension": extension, "extension_sha256": digest}, recorded


def _matches_build_identity(receipt: dict[str, Any], identity: dict[str, Any]) -> bool:
    """Require the declared receipt version and all build inputs with their JSON types."""
    schema = receipt.get("receipt_schema")
    if type(schema) is not int or schema != 1:
        return False
    return all(
        field in receipt and type(receipt[field]) is type(expected) and receipt[field] == expected
        for field, expected in identity.items()
    )


def _publish_active_manifest_8616(cache: Path, identity: dict) -> None:
    """Atomically publish the shared active manifest for existing consumers."""
    temporary = cache / f"active.{os.getpid()}.json"
    temporary.write_text(json.dumps(identity, indent=2) + "\n")
    temporary.replace(cache / "active.json")


def build(
    *, force: bool = False, annotate_only: bool = False,
    source: Path = SOURCE, module: str = MODULE, cache: Path = CACHE,
) -> Path:
    """Build a source/ABI-specific extension and atomically publish its manifest.

    Python annotations describe owned contracts, not C storage. Disabling
    annotation typing and inference preserves arbitrary-width integers,
    subclass acceptance, None handling, and dynamic Gymrat method binding.
    """
    from Cython import __version__ as cython_version

    if annotate_only:
        from Cython.Build import cythonize
        from setuptools import Extension

        annotated = cythonize(
            [Extension(module, [str(source)])],
            build_dir=str(cache / "annotation"), compiler_directives=DIRECTIVES,
            annotate=True, force=force,
        )
        return Path(annotated[0].sources[0]).with_suffix(".html")
    compile_args, pipe_ok = _compile_args(_compiler_command())
    identity = {
        "schema": 1,
        "module": module,
        "source_sha256": _digest(source),
        "cache_tag": sys.implementation.cache_tag,
        "soabi": sysconfig.get_config_var("SOABI"),
        "cython": cython_version,
        "compiler": _compiler_command(),
        "extra_compile_args": compile_args,
        "pipe_supported": pipe_ok,
        "directives": DIRECTIVES,
        **_build_flag_identity(),
    }
    key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:20]
    cohort = cache / key
    if not force:
        hit, recorded = _verified_cache_hit_8616(
            receipt_path=cohort / "receipt.json", source=source, cache=cache,
            cohort=cohort, identity=identity,
        )
        if hit is not None and recorded is not None:
            # A verified hit still publishes the active manifest for this
            # module — consumers resolving it must find the requested module,
            # not whichever one built most recently.
            _publish_active_manifest_8616(cache, hit)
            return recorded
        _drop_unverified_outputs_8616(cohort, recorded)
    # Keep setuptools and the Cython compiler off the verified-hit path.
    from Cython.Build import cythonize
    from setuptools import Distribution, Extension

    cohort.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(cohort)
    # Python tracebacks and annotation HTML retain source diagnostics. Emitting
    # DWARF for this large generated C file adds build work and artifact size.
    extension = Extension(module, [str(source)], extra_compile_args=compile_args)
    # Cython also refuses to overwrite a partial file missing its generated header.
    for generated in (cohort / "cgen").rglob(source.with_suffix(".c").name):
        if _recorded_inside_cohort_8616(cohort, generated):
            generated.unlink()
    # Cython memoizes mkdir for each generated file's parent. A previous
    # installation may have pruned cgen in this same Python process.
    generated_root = cohort / "cgen"
    source_directory = source.resolve().parent
    (generated_root / source_directory.relative_to(source_directory.anchor)).mkdir(parents=True, exist_ok=True)
    # Only a verified receipt can authorize reuse after an interrupted build.
    modules = cythonize([extension], build_dir=str(generated_root), compiler_directives=DIRECTIVES, force=True)
    distribution = Distribution({"ext_modules": modules})
    command: Any = distribution.get_command_obj("build_ext")  # setuptools' dynamic command API
    command.build_lib = str(cohort / "lib")
    command.build_temp = str(cohort / "temp")
    command.force = True
    command.ensure_finalized()
    command.run()
    artifact = Path(command.get_outputs()[0])
    if _digest(source) != identity["source_sha256"]:
        raise RuntimeError("Module source changed during compilation; rebuild before activation")
    identity["extension"] = str(artifact.relative_to(cache))
    identity["extension_sha256"] = _digest(artifact)
    receipt = {"receipt_schema": 1, "built_epoch_s": time.time(), **identity}
    receipt_temporary = cohort / f"receipt.{os.getpid()}.json"
    receipt_temporary.write_text(json.dumps(receipt, indent=2) + "\n")
    receipt_temporary.replace(cohort / "receipt.json")
    _publish_active_manifest_8616(cache, identity)
    return artifact


def main() -> None:
    """Build optional acceleration without importing the frontend package."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="Regenerate C and rebuild even if compiler outputs exist")
    parser.add_argument("--annotate-only", action="store_true", help="Generate Python-interaction HTML without building or activating an extension")
    args = parser.parse_args()
    for dependency in ("Cython", "setuptools"):
        if importlib.util.find_spec(dependency) is None:
            raise SystemExit(f"Missing {dependency}; install Cython>=3.2 and setuptools into {sys.executable}")
    CACHE.mkdir(parents=True, exist_ok=True)
    lock_name = "annotation.lock" if args.annotate_only else "build.lock"
    with (CACHE / lock_name).open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        print(build(force=args.force, annotate_only=args.annotate_only))


if __name__ == "__main__":
    main()
