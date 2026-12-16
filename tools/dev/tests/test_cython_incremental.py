"""Fast checks for content-bound incremental native builds without invoking a compiler."""

from __future__ import annotations

import fcntl
import os
import shutil
import subprocess

import pytest

from tools.dev import build_cython_module as installer
from tools.dev import build_cython_vex as builder
from tools.dev.cython_sync import STAMP, source_digest


def test_reuse_requires_both_digests_and_a_valid_stamp(tmp_path):
    """Preserve unchanged inodes, repair tampering and honor a forced installation."""
    source = tmp_path / "module.py"
    artifact = tmp_path / "built.so"
    destination = tmp_path / "module.so"
    source.write_bytes(b"source")
    artifact.write_bytes(b"native")

    def activate(force=False):
        return installer._activate(
            source, destination, artifact, source_digest(source), source_digest(artifact), force=force,
        )

    assert activate().replaced
    initial = destination.stat()
    assert not activate().replaced
    assert os.path.samestat(initial, destination.stat())
    destination.write_bytes(b"broken")
    os.utime(destination, ns=(initial.st_atime_ns, initial.st_mtime_ns))
    assert activate().replaced
    assert destination.read_bytes() == artifact.read_bytes()
    os.setxattr(destination, STAMP, b"stale")
    assert activate().replaced
    assert not activate().replaced
    assert activate(force=True).replaced


@pytest.mark.parametrize("change", ["source", "binary"])
def test_drift_while_staging_preserves_installed_extension(tmp_path, monkeypatch, change):
    """A receipt cannot authorize different source or binary bytes at publication."""
    source = tmp_path / "module.py"
    artifact = tmp_path / "built.so"
    destination = tmp_path / "module.so"
    source.write_bytes(b"source")
    artifact.write_bytes(b"native")
    destination.write_bytes(b"previous")
    copy = shutil.copy2

    def copy_and_change(src, staged):
        copy(src, staged)
        target = source if change == "source" else staged
        target.write_bytes(b"changed")

    monkeypatch.setattr(shutil, "copy2", copy_and_change)
    with pytest.raises(RuntimeError, match="changed before activation"):
        installer._activate(
            source, destination, artifact, source_digest(source), source_digest(artifact), force=False,
        )
    assert destination.read_bytes() == b"previous"
    assert not list(tmp_path.glob("*.staged"))


def test_relocated_cache_keeps_checkout_lock(tmp_path, monkeypatch):
    """Two cache directories can still target the same installed library."""
    monkeypatch.setattr(installer, "ROOT", tmp_path)
    cache = tmp_path / "relocated"
    monkeypatch.setattr(installer, "CACHE", cache)
    with installer._module_build_locks():
        for directory in (cache, tmp_path / ".cache/cython-tree"):
            with (directory / "build.lock").open("a") as competing, pytest.raises(BlockingIOError):
                fcntl.flock(competing.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_probe_once_per_compiler_command(monkeypatch, tmp_path):
    """A multi-module build should not start a compiler per hit."""
    probes = []

    def run_probe(command, **kwargs):
        probes.append(command[0])
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", run_probe)
    first, second = str(tmp_path / "cc"), str(tmp_path / "cc2")
    for command in (first, first, second):
        assert builder._compile_args(command)[1]
    assert probes == [first, second]


@pytest.mark.parametrize("flag", ["CFLAGS", "CPPFLAGS", "LDFLAGS", "LDSHARED", "CCSHARED"])
def test_external_flags_participate_in_build_identity(monkeypatch, flag):
    """A new compiler or linker configuration requires independent outputs."""
    monkeypatch.delenv(flag, raising=False)
    previous = builder._build_flag_identity()
    monkeypatch.setenv(flag, "-DVARIANT=1")
    changed = builder._build_flag_identity()
    assert changed != previous
    assert changed == builder._build_flag_identity()
    monkeypatch.setenv(flag, "-DVARIANT=2")
    assert changed != builder._build_flag_identity()
