#!/usr/bin/env python3
"""Layer: Tooling/build.

Responsibility: compile the measured hotspot cohort
in pure Python mode through the shared ``build_cython_vex`` machinery. Generated
C, objects, extensions and manifests stay under ignored
``.cache/cython-hotspots/<module-path>/``; every Python source remains
interpretable and unchanged. ``inertia/hotspot_import.py`` activates a verified
extension per module through the shared schema-1 manifest contract.
"""

from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT: Path = Path(__file__).resolve().parents[2]
CACHE_ROOT: Path = ROOT / ".cache/cython-hotspots"
COHORT_SCHEMA: int = 1
TARGET_MODULES: list[str] = [
    "inertia.lowering.callsite_prototype_declarations",
    "inertia.lowering.callsite_prototype_seeding",
    "inertia.lowering.stack_prototype_materialization",
    "inertia.lowering.terminal_return_expressions",
    "inertia.lowering.terminal_call_return_types",
    "inertia.lowering.terminal_register_return_types",
    "inertia.lowering.terminal_register_return_values",
    "inertia.lowering.unused_void_return_types",
    "inertia.structuring.call_return_conditions",
    "inertia.lowering.call_argument_shape",
    "inertia.lowering.call_argument_state",
    "inertia.lowering.call_return_selectors",
    "inertia.lowering.call_return_stack_stores",
    "inertia.validation.validation_calls",
    "inertia.validation.validation_dataflow",
    "inertia.lowering.return_type_evidence",
    "inertia.validation.validation_predicates",
    "inertia.validation.validation_control_flow",
    "inertia.validation.validation_required_memory_effects",
    "inertia.lowering.callee_pointer_contracts",
    "inertia.lowering.callee_pointer_evidence",
    "inertia.lowering.callee_argument_count_evidence",
    "inertia.lowering.callee_argument_width_evidence",
    "inertia.lowering.callee_global_object_type_surface",
    "inertia.lowering.callee_argument_interface",
    "inertia.semantics.function_evidence_inventory",
    "inertia.lowering.near_pointer_argument",
    "inertia.lowering.near_pointer_type",
    "inertia.cli.decompile_file_summary",
    "inertia.cli.work_items",
    "inertia.cli.function_worker_policy",
    "inertia.cli.acceptance_scorecard",
    "inertia.cli.decompilation_quality",
    "inertia.cli.discovery_cache_contract",
    "inertia.cli.generated_c_artifacts",
    "inertia.cli.generated_c_function_extraction",
    "inertia.cli.generated_translation_unit_assembly",
    "inertia.cli.recompile_check",
    "inertia.cli.sidecar_policy",
]


def _module_source(module: str, root: Path) -> Path:
    """Resolve a dotted module name to its authoritative Python source."""
    return root.joinpath(*module.split(".")).with_suffix(".py")


def _module_cache(module: str, cache_root: Path) -> Path:
    """Return the per-module confinement directory mirroring the package path."""
    directory = cache_root.joinpath(*module.split("."))
    if not directory.resolve().is_relative_to(cache_root.resolve()):
        raise ValueError(f"Cython module cache escapes build root: {directory}")
    return directory


def _build_one(module: str, cache_root: str, force: bool) -> str:
    """Compile one module in a worker process and return its extension path."""
    root = Path(__file__).resolve().parents[2]
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from tools.dev.build_cython_vex import build

    return str(
        build(
            source=_module_source(module, root),
            module=module,
            cache=_module_cache(module, Path(cache_root)),
            force=force,
        )
    )


def _write_cohort_manifest(cache_root: Path, modules: list[str]) -> Path:
    """Publish the exact built module list for the import boundary."""
    payload = {
        "schema": COHORT_SCHEMA,
        "modules": sorted(modules),
    }
    temporary = cache_root / f"cohort.{os.getpid()}.json"
    temporary.write_text(json.dumps(payload, indent=2) + "\n")
    target = cache_root / "cohort.json"
    temporary.replace(target)
    return target


def _run_cohort_build(
    modules: list[str], cache_root: Path, jobs: int, force: bool, *, smoke: bool,
) -> int:
    """Compile every cohort module and report per-module failures."""
    failures: dict[str, str] = {}
    artifacts: dict[str, Path] = {}
    with ProcessPoolExecutor(max_workers=max(1, jobs)) as pool:
        futures = {
            pool.submit(_build_one, module, str(cache_root), force): module
            for module in modules
        }
        for future, module in futures.items():
            error = future.exception()
            if error is not None:
                failures[module] = f"{type(error).__name__}: {error}"
                continue
            artifacts[module] = Path(future.result())
            print(f"{module} -> {artifacts[module]}")
    if failures:
        for module, reason in sorted(failures.items()):
            print(f"FAILED {module}: {reason}", file=sys.stderr)
        return 1
    if smoke:
        from tools.dev.cython_import_smoke import verify_cohort

        status = verify_cohort(artifacts, cache_root)
        if status:
            return status
    print(_write_cohort_manifest(cache_root, modules))
    return 0


def main(argv: list[str] | None = None) -> int:
    """Build the hotspot cohort with bounded parallelism."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--force", action="store_true",
        help="Regenerate C and rebuild even if compiler outputs exist",
    )
    parser.add_argument(
        "--jobs", type=int, default=max(1, (os.cpu_count() or 1) - 1),
        help="Maximum parallel module builds; defaults to the host CPU count minus one.",
    )
    parser.add_argument(
        "--cache-root", type=Path, default=CACHE_ROOT,
        help="Override the confinement root (default .cache/cython-hotspots).",
    )
    parser.add_argument(
        "--module", action="append", default=[],
        help="Build only the named module(s) instead of the full cohort.",
    )
    parser.add_argument("--smoke", action="store_true", help="Verify isolated native imports before publication.")
    args = parser.parse_args(argv)

    for dependency in ("Cython", "setuptools"):
        if importlib.util.find_spec(dependency) is None:
            raise SystemExit(
                f"Missing {dependency}; install Cython>=3.2 and setuptools into {sys.executable}"
            )
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))

    modules = list(dict.fromkeys(args.module)) or list(TARGET_MODULES)
    unknown = [module for module in modules if module not in TARGET_MODULES]
    if unknown:
        raise SystemExit(f"Module(s) outside the hotspot cohort: {', '.join(sorted(unknown))}")
    missing = [module for module in modules if not _module_source(module, ROOT).is_file()]
    if missing:
        raise SystemExit(f"Missing authoritative sources: {', '.join(sorted(missing))}")

    cache_root = args.cache_root.resolve()
    cache_root.mkdir(parents=True, exist_ok=True)
    with (cache_root / "build.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        return _run_cohort_build(modules, cache_root, args.jobs, args.force, smoke=args.smoke)


if __name__ == "__main__":
    raise SystemExit(main())
