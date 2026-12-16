"""Check the Cython guard against real imports and native compilation."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from tools.dev.cython_sync import ROOT


def test_refresh_before_import(tmp_path):
    """Repair preserved-time edits and block a stale binary after compiler failure."""
    package = tmp_path / "inertia"
    package.mkdir()
    (package / "__init__.py").touch()
    source = package / "sample.py"
    source.write_text("def value(): return 1\n")
    support = tmp_path / "tools/dev"
    support.mkdir(parents=True)
    for name in ("cython_sync.py", "build_cython_module.py", "build_cython_vex.py"):
        shutil.copyfile(ROOT / "tools/dev" / name, support / name)
    for directory in (support, support.parent):
        (directory / "__init__.py").touch()
    env = {**os.environ, "PYTHONPATH": str(tmp_path), "INERTIA_CYTHON_MODULE_CACHE": str(tmp_path / "cache")}

    def run(*args):
        return subprocess.run([sys.executable, *args], cwd=tmp_path, env=env, capture_output=True, text=True)

    built = run("-m", "tools.dev.build_cython_module", "inertia.sample", "inertia")
    assert built.returncode == 0, built.stderr
    check = "from tools.dev.cython_sync import enable; enable(); import inertia.sample as m; print(m.value(), m.__file__)"
    first = run("-c", check)
    assert first.returncode == 0, first.stderr
    assert first.stdout.startswith("1 ") and ".so" in first.stdout
    extension = Path(first.stdout.strip().split(" ", 1)[1])
    installed = extension.stat()
    repeat = run("-m", "tools.dev.build_cython_module", "inertia.sample", "inertia")
    assert repeat.returncode == 0, repeat.stderr
    assert sum(line.startswith("REUSED ") for line in repeat.stdout.splitlines()) == 2
    assert os.path.samestat(installed, extension.stat())
    os.removexattr(extension, "user.inertia.source_sha256")
    legacy = run("-c", check)
    assert legacy.stdout == first.stdout and "INSTALLED" not in legacy.stderr
    with extension.open("ab") as binary:
        binary.write(b"modified legacy extension")
    repaired = run("-c", check)
    assert repaired.stdout == first.stdout and "INSTALLED" in repaired.stderr
    stat = source.stat()
    source.write_text("def value(): return 2\n")
    os.utime(source, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    changed = run("-c", check)
    assert changed.returncode == 0, changed.stderr
    assert changed.stdout.startswith("2 ") and ".so" in changed.stdout
    again = run("-c", check)
    assert again.stdout == changed.stdout and "INSTALLED" not in again.stderr
    source.write_text("def value(:\n")
    failed = run("-c", check)
    assert failed.returncode and not failed.stdout
