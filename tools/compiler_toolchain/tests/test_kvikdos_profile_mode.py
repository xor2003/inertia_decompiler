"""Static DPMI profile controls: commands, evidence and frozen identities."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import tools.compiler_toolchain.build_msc6_examples as harness
import tools.compiler_toolchain.compiler_profile as profile_owner
from tools.compiler_toolchain.compiler_profile import load_compiler_profiles, msc6_ax_toolchain, resolve_case_toolchain
from tools.compiler_toolchain.msc6_memory_model import MSCMemoryModel
from tools.compiler_toolchain.tests.test_compiler_coverage_profile import (
    _borland_record,
    _msc51_record,
    _probe_entry,
    _registry,
)


def test_kvikdos_program_run_keeps_the_legacy_argv_without_a_profile(tmp_path, monkeypatch):
    commands = []
    monkeypatch.setattr(
        harness, "_run",
        lambda command, **kwargs: commands.append((command, kwargs))
        or SimpleNamespace(returncode=5, stdout="guest", stderr=""),
    )
    result = harness._run_example(tmp_path / "CASE.EXE", tmp_path, kvikdos=tmp_path / "kvikdos")
    assert result == (False, 5, "guest", "")
    command, kwargs = commands[0]
    assert command == [
        str(tmp_path / "kvikdos"), f"--mount=c:{tmp_path}/", "--drive=c",
        "--cwd-dos=c:\\", "--prog=c:\\CASE.EXE", "c:\\CASE.EXE",
    ]
    assert kwargs == {"timeout": 30}

@pytest.mark.parametrize("mode", ["auto", "off"])
def test_kvikdos_dpmi_profile_controls_compile_link_and_run(tmp_path, monkeypatch, mode):
    """Selected host DPMI policy applies to every kvikdos invocation."""
    registry = _registry(tmp_path, [_msc51_record(tmp_path / "msc51", kvikdos_dpmi_mode=mode)])
    toolchain = resolve_case_toolchain("msc51-small", evidence_path=registry)
    assert toolchain.kvikdos_dpmi_mode.value == mode
    runner = toolchain.kvikdos_executable
    assert runner is not None
    for program in (toolchain.compiler_program, toolchain.linker_program):
        command = profile_owner._kvikdos_toolchain_command(
            runner, tmp_path, toolchain,
            path_dos=(), environment=(), program=program,
        )
        assert ("--dpmi=off" in command) == (mode == "off")
        if mode == "off":
            assert command.index("--dpmi=off") < command.index(program)
    commands = []
    monkeypatch.setattr(
        harness, "_run", lambda command, **kwargs: commands.append(command)
        or SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    assert harness._run_example(
        tmp_path / "CASE.EXE", tmp_path, kvikdos=runner, toolchain=toolchain,
    )[0]
    command = commands[0]
    assert ("--dpmi=off" in command) == (mode == "off")
    if mode == "off":
        assert command.index("--dpmi=off") < command.index("c:\\CASE.EXE")

def test_kvikdos_dpmi_mode_changes_frozen_profile_fingerprint():
    """A mode change invalidates proof contexts even with identical compiler pins."""
    automatic = msc6_ax_toolchain(root=Path("/fixture/msc6"), memory_model=MSCMemoryModel.SMALL)
    disabled = replace(automatic, kvikdos_dpmi_mode=profile_owner.KvikdosDPMIMode.OFF)
    assert automatic.to_dict()["kvikdos_dpmi_mode"] == "auto"
    assert disabled.to_dict()["kvikdos_dpmi_mode"] == "off"
    assert profile_owner.FrozenCompilerContext.create(automatic, None).profile_sha256 != (
        profile_owner.FrozenCompilerContext.create(disabled, None).profile_sha256
    )

@pytest.mark.parametrize("mode", ["on", "OFF", "", None, 1])
def test_kvikdos_dpmi_registry_rejects_invalid_modes(tmp_path, mode):
    """Unsupported or malformed DPMI settings cannot silently select auto."""
    registry = _registry(tmp_path, [_msc51_record(tmp_path / "msc51", kvikdos_dpmi_mode=mode)])
    with pytest.raises(ValueError):
        load_compiler_profiles(registry)

def test_kvikdos_dpmi_registry_rejects_unmeasured_mode(tmp_path):
    """An off selection needs a probe that actually used the same setting."""
    record = _msc51_record(tmp_path / "msc51", kvikdos_dpmi_mode="off")
    registry = _registry(tmp_path, [record], [_probe_entry(record, kvikdos_dpmi_mode="auto")])
    with pytest.raises(ValueError, match="does not match probe"):
        load_compiler_profiles(registry)

def test_kvikdos_dpmi_off_does_not_modify_dosbox_commands(tmp_path, monkeypatch):
    """DPMI settings belong to kvikdos, not DOSBox guest command lines."""
    record = _borland_record(tmp_path / "bc31", run_backend="dosbox")
    registry = _registry(tmp_path, [record])
    automatic = resolve_case_toolchain("bc31-small", evidence_path=registry)
    disabled = replace(automatic, kvikdos_dpmi_mode=profile_owner.KvikdosDPMIMode.OFF)
    arguments = {"source_name": "CASE.C", "obj_name": "CASE.OBJ"}
    assert disabled.compile_dos_command(**arguments) == automatic.compile_dos_command(**arguments)
    captured = []
    monkeypatch.setattr(
        harness, "_run_dosbox_example",
        lambda *args, **kwargs: captured.append(kwargs) or (True, 0, "guest", ""),
    )
    monkeypatch.setattr(harness, "_run", Mock(side_effect=AssertionError("unexpected kvikdos")))
    assert harness._run_example(
        tmp_path / "CASE.EXE", tmp_path, kvikdos=tmp_path / "unused", toolchain=disabled,
    ) == (True, 0, "guest", "")
    assert captured[0]["toolchain"] is disabled

def test_kvikdos_dpmi_requires_a_typed_owned_mode():
    """Direct owned construction cannot sneak a raw string past enum guards."""
    automatic = msc6_ax_toolchain(root=Path("/fixture/msc6"), memory_model=MSCMemoryModel.SMALL)
    with pytest.raises(ValueError, match="typed KvikdosDPMIMode"):
        replace(automatic, kvikdos_dpmi_mode="off")


def test_pinned_launch_records_the_guest_and_refuses_runner_drift(tmp_path):
    import hashlib
    import json

    runner = tmp_path / "kvikdos"
    runner.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nexit 5\n')
    runner.chmod(0o700)
    exe = tmp_path / "CASE.EXE"
    exe.write_bytes(b"guest")
    source = tmp_path / "CASE.C"
    source.write_text("int main(void) { return 5; }")
    profile = replace(
        msc6_ax_toolchain(root=tmp_path, memory_model=MSCMemoryModel.SMALL),
        kvikdos_executable=runner, kvikdos_sha256=hashlib.sha256(runner.read_bytes()).hexdigest(),
    )
    launches = []
    result = harness._run_example(exe, tmp_path, kvikdos=runner, toolchain=profile, launches=launches)
    report = harness.record_original_execution(
        source, memory_model=profile.memory_model, build_ok=True, expected_exit_code=5,
        returncode=result[1], stdout=result[2], stderr=result[3], compile_output=("", ""),
        link_output=("", ""), build_artifacts={"exe": exe}, launch=launches[0],
    )
    document = json.loads(report.read_text())
    evidence = document["kvikdos_launch"]
    assert result[1] == 5
    assert evidence["argv"] == [str(runner), *result[2].splitlines()]
    assert evidence["runner_sha256"] == profile.kvikdos_sha256
    assert evidence["image_sha256"] == document["build_artifacts"]["exe"]["sha256"]
    runner.write_bytes(b"different")
    with pytest.raises(ValueError, match="different verified kvikdos"):
        harness._run_example(exe, tmp_path, kvikdos=runner, toolchain=profile)
    exe.write_bytes(b"substituted")
    with pytest.raises(ValueError, match="differs from the mounted guest"):
        harness.record_original_execution(
            source, memory_model=profile.memory_model, build_ok=True, expected_exit_code=5,
            returncode=5, stdout="", stderr="", compile_output=("", ""), link_output=("", ""),
            build_artifacts={"exe": exe}, launch=launches[0],
        )


@pytest.mark.parametrize("source", ["pipe", "null", "closed", "close_on_exec"])
def test_launch_binds_actual_stdin_type(tmp_path, source, monkeypatch):
    """Compare the checkpoint with fstat in the invoked runner, including pipe input."""
    import hashlib
    import json
    import os
    import stat
    import sys
    from dataclasses import asdict

    runner = tmp_path / "kvikdos"
    runner.write_text(
        f"#!{sys.executable}\n"
        "import errno, json, os, stat\n"
        "def stream(i):\n"
        "    try: return stat.S_IFMT(os.fstat(i).st_mode)\n"
        "    except OSError as error:\n"
        "        if error.errno != errno.EBADF: raise\n"
        "        return None\n"
        "print(json.dumps([stream(i) for i in range(3)]))\n"
    )
    runner.chmod(0o700)
    exe = tmp_path / "CASE.EXE"
    exe.write_bytes(b"guest")
    profile = replace(
        msc6_ax_toolchain(root=tmp_path, memory_model=MSCMemoryModel.SMALL),
        kvikdos_executable=runner, kvikdos_sha256=hashlib.sha256(runner.read_bytes()).hexdigest(),
    )
    if source == "pipe":
        # Rebind fd 0 after measurement. The child must still receive the measured pipe.
        run = harness._run

        def rebind_and_run(command, **kwargs):
            with open(os.devnull, "rb") as replacement:
                os.dup2(replacement.fileno(), 0)
            return run(command, **kwargs)

        monkeypatch.setattr(harness, "_run", rebind_and_run)
    launches = []
    original_inheritable = os.get_inheritable(0)
    saved = os.dup(0)
    try:
        if source == "closed":
            os.close(0)
        else:
            if source == "pipe":
                fd, writer = os.pipe()
                os.close(writer)
            else:
                fd = os.open(os.devnull, os.O_RDONLY)
            try:
                os.dup2(fd, 0, inheritable=source != "close_on_exec")
            finally:
                os.close(fd)
        result = harness._run_example(exe, tmp_path, kvikdos=runner, toolchain=profile, launches=launches)
    finally:
        os.dup2(saved, 0, inheritable=original_inheritable)
        os.close(saved)
    assert result[1] == 0
    observed = json.loads(result[2])
    expected_stdin = {"pipe": stat.S_IFIFO, "null": stat.S_IFCHR}.get(source)
    assert observed == [expected_stdin, stat.S_IFIFO, stat.S_IFIFO]
    assert list(asdict(launches[0])["standard_stream_types"]) == observed
