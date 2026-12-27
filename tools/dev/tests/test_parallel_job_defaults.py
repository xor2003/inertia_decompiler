"""Regression tests for bounded N-1 development-tool parallelism."""

from __future__ import annotations

import os
import subprocess
from importlib.machinery import EXTENSION_SUFFIXES
from pathlib import Path

import pytest
from pytest import MonkeyPatch

from tools.dev import build_cython_hotspots, cython_import_smoke, native_extensions

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_hotspots_default_to_cpu_count_minus_one(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    """Keep one CPU free and forward the requested smoke to the Cython build."""
    observed = []

    def capture(modules: list[str], cache: Path, jobs: int, force: bool, *, smoke: bool) -> int:
        observed.append((modules, cache, jobs, force, smoke))
        return 0

    monkeypatch.setattr(os, "cpu_count", lambda: 8)
    monkeypatch.setattr(build_cython_hotspots, "_run_cohort_build", capture)
    assert build_cython_hotspots.main(["--smoke", "--cache-root", str(tmp_path)]) == 0
    modules = build_cython_hotspots.TARGET_MODULES
    assert observed == [(modules, tmp_path, 7, False, True)]
    assert len(set(modules)) == len(modules)
    assert all(module.startswith("inertia.") for module in modules)
    assert build_cython_hotspots._module_source("inertia.validation.validation_calls", tmp_path) == (
        tmp_path / "inertia/validation/validation_calls.py"
    )


def test_hotspots_refuse_modules_outside_the_cohort(tmp_path: Path) -> None:
    """An invalid selection must stop before compilation and cache writes."""
    with pytest.raises(SystemExit, match="outside the hotspot cohort"):
        build_cython_hotspots.main(["--module", "../external", "--cache-root", str(tmp_path)])
    assert not list(tmp_path.iterdir())


def test_hotspots_refuse_nested_cache_escape(tmp_path: Path) -> None:
    """The cache may live on a different filesystem, but each build must stay inside it."""
    cache = tmp_path / "cache"
    cache.mkdir()
    other = tmp_path / "external"
    other.mkdir()
    (cache / "inertia").symlink_to(other, target_is_directory=True)
    with pytest.raises(ValueError, match="escapes build root"):
        build_cython_hotspots._module_cache("inertia.validation.validation_calls", cache)
    assert not list(other.iterdir())


def test_cython_import_smoke_identity_tracks_exact_inputs(tmp_path: Path) -> None:
    """Invalidate smoke evidence for same-size source, artifact, or cohort changes."""
    source_root = tmp_path / "source"
    artifact_root = tmp_path / "artifacts"
    source_root.mkdir()
    artifact_root.mkdir()
    source = source_root / "module.py"
    copied_source = artifact_root / "example" / "module.py"
    artifact = artifact_root / f"module{EXTENSION_SUFFIXES[0]}"
    control = tmp_path / "control.py"
    source.write_text("x=1\n", encoding="utf-8")
    copied_source.parent.mkdir()
    copied_source.write_text("x=1\n", encoding="utf-8")
    artifact.write_bytes(b"native-a")
    control.write_text("schema=1\n", encoding="utf-8")

    def identity(*, modules: tuple[str, ...] = ("example.module",)) -> str:
        return native_extensions.build_import_smoke_identity(
            modules=modules,
            package_sources={"example": source_root},
            artifact_root=artifact_root,
            control_inputs=(control,),
            schema="test-schema",
        )

    original = identity()
    source.write_text("x=2\n", encoding="utf-8")
    source_changed = identity()
    artifact.write_bytes(b"native-b")

    assert source_changed != original
    artifact_changed = identity()
    assert artifact_changed != source_changed
    copied_source.write_text("x=2\n", encoding="utf-8")
    assert identity() != artifact_changed
    assert identity(modules=("example.other",)) != identity()


def test_cython_import_smoke_attestation_is_exact_and_fail_closed(tmp_path: Path) -> None:
    """Accept only an atomically published exact ASCII identity."""
    path = tmp_path / "import-smoke.sha256"
    native_extensions.write_import_smoke_attestation(path, "expected")
    assert native_extensions.import_smoke_attestation_matches(path, "expected")

    path.write_bytes(b"\xff")
    assert not native_extensions.import_smoke_attestation_matches(path, "expected")
    assert not native_extensions.import_smoke_attestation_matches(tmp_path / "missing", "expected")


def test_cython_package_sync_removes_stale_source_but_preserves_native(tmp_path: Path) -> None:
    """Mirror copied package files without deleting native extension artifacts."""
    source_root = tmp_path / "source"
    output_root = tmp_path / "lib"
    source_root.mkdir()
    (source_root / "current.py").write_text("value = 1\n", encoding="utf-8")
    output_package = output_root / "example"
    output_package.mkdir(parents=True)
    stale = output_package / "stale.py"
    native = output_package / f"current{EXTENSION_SUFFIXES[0]}"
    stale.write_text("stale = True\n", encoding="utf-8")
    native.write_bytes(b"native")

    native_extensions.sync_isolated_package_sources(
        output_root=output_root,
        package_sources={"example": source_root},
    )

    assert (output_package / "current.py").read_text(encoding="utf-8") == "value = 1\n"
    assert not stale.exists()
    assert native.read_bytes() == b"native"


def test_native_smoke_reuses_only_success_on_unchanged_input(
    tmp_path: Path, monkeypatch: MonkeyPatch,
) -> None:
    """A failed smoke or an input change during the import must not earn an attestation."""
    attestation = tmp_path / "accepted"
    source = tmp_path / "source"
    source.write_text("original")
    outcomes = iter([3, 0, 0])
    calls: list[int] = []

    def smoke(**kwargs: object) -> int:
        status = next(outcomes)
        calls.append(status)
        if len(calls) == 2:
            source.write_text("modified")
        return status

    monkeypatch.setattr(cython_import_smoke, "_import_smoke_identity", lambda *_: source.read_text())
    monkeypatch.setattr(native_extensions, "run_compiled_import_smoke", smoke)
    modules = ("inertia.example",)
    assert cython_import_smoke._check_imports(modules, tmp_path, attestation) == 3
    assert not attestation.exists()
    with pytest.raises(RuntimeError, match="changed during verification"):
        cython_import_smoke._check_imports(modules, tmp_path, attestation)
    assert not attestation.exists()
    assert cython_import_smoke._check_imports(modules, tmp_path, attestation) == 0
    assert cython_import_smoke._check_imports(modules, tmp_path, attestation) == 0
    assert calls == [3, 0, 0]


def test_make_parallel_defaults_share_cpu_budget() -> None:
    """Keep tools on N-1 CPUs and pytest on its bounded default pool."""
    make_fragment = """print-parallel:
	@printf '%s\\n' '$(PARALLEL_JOBS)' '$(PYTEST_ARGS)' '$(PYTEST_ALL_WORKERS)' '$(PYTEST_ALL_HEAVY_WORKERS)' '$(PYTEST_ALL_HEAVY_SHARDS)' '$(LINT_JOBS)' '$(CYTHON_JOBS)' '$(PIPELINE_WORKERS)'
"""
    env = {**os.environ, "PYTEST_ADDOPTS": ""}
    for inherited_make_variable in (
        "MAKEFLAGS",
        "MFLAGS",
        "MAKELEVEL",
        "LINT_JOBS",
        "CYTHON_JOBS",
        "PARALLEL_JOBS",
        "PIPELINE_WORKERS",
        "PYTEST_ALL_HEAVY_SHARDS",
        "PYTEST_ALL_HEAVY_WORKERS",
        "PYTEST_ALL_WORKERS",
        "PYTEST_WORKERS",
        "PYTEST_ARGS",
    ):
        env.pop(inherited_make_variable, None)
    result = subprocess.run(
        [
            "make",
            "-s",
            "--no-print-directory",
            "--eval",
            make_fragment,
            "CPU_COUNT=8",
            "print-parallel",
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )

    assert result.stdout.splitlines() == [
        "7",
        "--tb=short --no-header -p tools.dev.pytest_directory_cache -n 3 --dist loadgroup --durations=5",
        "3",
        "2",
        "16",
        "7",
        "7",
        "7",
    ]
