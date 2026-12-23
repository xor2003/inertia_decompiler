"""Session fixtures for the real ADD/ADC semantic replay workers."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from functools import cache
from pathlib import Path

import pytest


def _run_adc16(directory: Path, target: str, *, capture: bool) -> subprocess.CompletedProcess[str]:
    """Run a fresh interpreter with the same inputs and solver counter on both sides of capture."""
    root = Path(__file__).resolve().parents[3]
    site = root / "tools/dev/semantic_replay/capture_site"
    env = {
        "PATH": "/usr/bin:/bin", "PYTHONPATH": str(root), "PYTHON_JIT": "1", "PYTHONHASHSEED": "0",
        "INERTIA_ENABLE_FORK_CLEAN_POOL": "0", "INERTIA_DEBUG_TIMING": "1", "INERTIA_IGNORE_LOCAL_SIDECAR_HINTS_8616": "1",
    }
    if target == "msc-dos":
        env["PYTHONPATH"] = os.pathsep.join((str(site), str(root)))
        env["INERTIA_SEMANTIC_REPLAY_COUNT_SOLVER_CHECKS"] = str(directory / ("on.checks" if capture else "off.checks"))
    command = (
        ["tools.dev.semantic_replay", "capture", "--output", str(directory / "captured"), "--effects", "--"]
        if capture else ["inertia.cli.serial_clean_worker_cli"]
    )
    return subprocess.run(
        [sys.executable, "-m", *command, str(directory / "adc16.bin"), "--addr", "0x1000", "--blob", "--base-addr", "0x1000",
         "--entry-point", "0x1000", "--timeout", "60", "--c-target", target, "--api-style", "modern",
         "--signature-catalog", str(directory / "empty.pat")],
        env=env, capture_output=True, text=True, check=False, timeout=280,
    )


@pytest.fixture(scope="session")
def adc16_directory(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Keep the five-byte fixture and its intentionally empty signature catalog private to this run."""
    directory = tmp_path_factory.mktemp("adc16")
    (directory / "adc16.bin").write_bytes(bytes.fromhex("01d811cac3"))
    (directory / "empty.pat").write_bytes(b"")
    return directory


_Job = Callable[[str, bool], Future[subprocess.CompletedProcess[str]]]


@pytest.fixture(scope="session")
def adc16_runs(request: pytest.FixtureRequest, adc16_directory: Path) -> Iterator[_Job]:
    """Overlap selected workers with profile tests. Each xdist process starts only its own requests."""
    distributed = "PYTEST_XDIST_WORKER" in os.environ
    with ThreadPoolExecutor(max_workers=1 if distributed else 3) as pool:
        @cache
        def submit(target: str, capture: bool) -> Future[subprocess.CompletedProcess[str]]:
            """Share a single worker per ABI and capture mode within this pytest process."""
            return pool.submit(_run_adc16, adc16_directory, target, capture=capture)

        if not distributed:
            fixtures = {name for item in request.session.items if isinstance(item, pytest.Function) for name in item.fixturenames}
            if "real_host_unit_8616" in fixtures:
                submit("portable-flat", False)
            if "real_dos_unit_8616" in fixtures or "adc16_capture" in fixtures:
                submit("msc-dos", False)
            if "adc16_capture" in fixtures:
                submit("msc-dos", True)
        yield submit


def _unit(result: subprocess.CompletedProcess[str]) -> str:
    """Require the worker's unmodified C output before compiling it."""
    assert result.returncode == 0 and result.stdout.startswith("#include"), result.stderr[-2000:]
    return result.stdout


@pytest.fixture(scope="session")
def real_host_unit_8616(adc16_runs: _Job) -> str:
    """Return the portable unit independently of DOS compilation."""
    return _unit(adc16_runs("portable-flat", False).result())


@pytest.fixture(scope="session")
def real_dos_unit_8616(adc16_runs: _Job) -> str:
    """Compile the same uninstrumented output compared against the captured worker."""
    return _unit(adc16_runs("msc-dos", False).result())


@pytest.fixture(scope="session")
def adc16_capture(adc16_runs: _Job) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str]]:
    """Return the control and the independently captured DOS worker output."""
    return adc16_runs("msc-dos", False).result(), adc16_runs("msc-dos", True).result()
