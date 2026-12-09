"""Original-program observations survive failure of the decompilation phase."""

import hashlib
import json
import sys

import pytest

import tools.compiler_toolchain.build_msc6_examples as harness
from tools.compiler_toolchain.msc6_memory_model import MSCMemoryModel
from tools.compiler_toolchain.msc6_original_evidence import record_original_execution


@pytest.mark.parametrize("model", list(MSCMemoryModel))
def test_original_evidence_precedes_decompiler_failure(tmp_path, monkeypatch, model):
    source_dir = tmp_path / "sources"
    source_dir.mkdir()
    source = source_dir / "case.c"
    source.write_text("int main(void) { return 0; }\n")
    output = tmp_path / "output"
    monkeypatch.setattr(sys, "argv", [
        "build_msc6_examples.py", "--examples-dir", str(source_dir),
        "--out-dir", str(output), "--memory-model", model.value,
        "--harvest-success-code", "0",
    ])

    def compile_case(*args, **kwargs):
        (output / "CASE.EXE").write_bytes(b"test fixture")
        return True, "compile output", "compile diagnostic", "link output", ""

    def fail_decompilation(*args, **kwargs):
        evidence = json.loads((output / "CASE.original.json").read_text())
        assert evidence["run_ok"] is True
        assert evidence["run_exit_code"] == 0
        assert evidence["run_stdout"] == "checksum = 1234\r\n"
        assert evidence["run_stderr"] == "emulator diagnostic"
        assert evidence["memory_model"] == model.value
        assert evidence["source"]["sha256"] == hashlib.sha256(source.read_bytes()).hexdigest()
        assert evidence["compile_stderr"] == "compile diagnostic"
        assert evidence["decompilation_evidence"] == "not_collected"
        raise TimeoutError("deliberate decompiler failure")

    monkeypatch.setattr(harness, "_compile_and_link", compile_case)
    monkeypatch.setattr(harness, "_run_example", lambda *args, **kwargs: (
        True, 0, "checksum = 1234\r\n", "emulator diagnostic",
    ))
    monkeypatch.setattr(harness, "_decompile_and_validate", fail_decompilation)
    with pytest.raises(TimeoutError, match="deliberate decompiler failure"):
        harness.main()
    assert not (output / "report.json").exists()


@pytest.mark.parametrize(("build_ok", "returncode"), [(False, None), (False, 0), (True, None), (True, 1)])
def test_incomplete_or_failed_original_is_not_success(tmp_path, build_ok, returncode):
    source = tmp_path / "CASE.C"
    source.write_text("int main(void) { return 0; }")
    report = record_original_execution(
        source, memory_model=MSCMemoryModel.SMALL, build_ok=build_ok,
        expected_exit_code=0, returncode=returncode, stdout="", stderr="failure",
        compile_output=("", ""), link_output=("", ""),
    )
    evidence = json.loads(report.read_text())
    assert evidence["run_ok"] is False
    assert evidence["decompilation_evidence"] == "not_collected"


def test_build_artifacts_are_hashed_at_record_time(tmp_path):
    """The manifest binds the exact bytes of the artifacts this build produced."""
    source = tmp_path / "CASE.C"
    source.write_text("int main(void) { return 0; }")
    exe = tmp_path / "CASE.EXE"
    exe.write_bytes(b"MZ" + bytes(30))
    cod = tmp_path / "CASE.COD"
    cod.write_text("listing\n")
    missing = tmp_path / "CASE.OBJ"
    report = record_original_execution(
        source, memory_model=MSCMemoryModel.SMALL, build_ok=True,
        expected_exit_code=0, returncode=0, stdout="", stderr="",
        compile_output=("", ""), link_output=("", ""),
        build_artifacts={"exe": exe, "cod": cod, "obj": missing},
    )
    evidence = json.loads(report.read_text())
    artifacts = evidence["build_artifacts"]
    assert artifacts["exe"]["sha256"] == hashlib.sha256(exe.read_bytes()).hexdigest()
    assert artifacts["cod"]["sha256"] == hashlib.sha256(cod.read_bytes()).hexdigest()
    assert "obj" not in artifacts


@pytest.mark.parametrize("stdin_type", [None, "pipe", "character"])
def test_pinned_launch_publishes_only_known_initial_device_answers(tmp_path, stdin_type):
    import stat

    from tools.compiler_toolchain.msc6_original_evidence import KvikdosLaunch

    source = tmp_path / "example.c"
    source.write_text("int main(void) { return 0; }")
    exe = tmp_path / "example.exe"
    exe.write_bytes(b"MZ")
    modes = {None: None, "pipe": stat.S_IFIFO, "character": stat.S_IFCHR}
    streams = (modes[stdin_type], stat.S_IFIFO, stat.S_IFCHR)
    pinned = "a720efdd4f12496413da611f748e57a13c12155dd8b3059983536ac096674942"
    for runner in (pinned, "0" * 64):
        launch = KvikdosLaunch(runner, hashlib.sha256(exe.read_bytes()).hexdigest(), ("kvikdos",), streams)
        report = record_original_execution(
            source, memory_model=MSCMemoryModel.SMALL, build_ok=True, expected_exit_code=0,
            returncode=0, stdout="", stderr="", compile_output=("", ""), link_output=("", ""),
            build_artifacts={"exe": exe}, launch=launch,
        )
        record = json.loads(report.read_text())["kvikdos_launch"]
        if runner != pinned:
            assert "initial_dos_device_info" not in record
            continue
        expected = {1: 0x8002, 2: 0x80A0, 3: 0x80A0, 4: 0x8002}
        if stdin_type is not None:
            expected[0] = 0x80A0 if stdin_type == "character" else 0x8002
        assert record["initial_dos_device_info"] == {
            "handles": [{"handle": h, "information": expected[h]} for h in sorted(expected)]
        }
