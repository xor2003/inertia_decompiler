"""Original-program observations survive failure of the decompilation phase."""

import hashlib
import json
import sys
from pathlib import Path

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


@pytest.mark.parametrize("variant", ["ordinary", "dpmi_off", "runner", "mount", "argv", "packed", "short", "wrap", "relocation"])
def test_launch_registers_require_exact_mz_and_runner(tmp_path: Path, variant: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Project initial registers only for the pinned direct MZ loader path."""
    import struct

    from tools.compiler_toolchain.msc6_original_evidence import KvikdosLaunch, record_original_execution

    source = tmp_path / "T.C"
    source.write_text("int main(void) {return 0;}")
    exe = tmp_path / "T.EXE"
    image = bytearray(128)
    cs = 0xFFFF if variant == "wrap" else 1
    ip = 16 if variant == "packed" else 3
    relocations = int(variant == "relocation")
    struct.pack_into("<14H", image, 0, 0x5A4D, 128, 1, relocations, 2, 8, 65535, 5, 32, 0, ip, cs, 28, 0)
    if relocations:
        struct.pack_into("<HH", image, 28, 95, 0)
    exe.write_bytes(image[:38] if variant == "short" else image)
    runner = "a720efdd4f12496413da611f748e57a13c12155dd8b3059983536ac096674942"
    mount = tmp_path / "other" if variant == "mount" else tmp_path
    argv = ("kvikdos", f"--mount=c:{mount}/", "--drive=c", "--cwd-dos=c:\\", "--prog=c:\\T.EXE", "c:\\T.EXE")
    if variant == "dpmi_off":
        argv = (*argv[:4], "--dpmi=off", *argv[4:])
    if variant == "argv":
        argv += ("extra",)
    launch = KvikdosLaunch("0" * 64 if variant == "runner" else runner,
                           hashlib.sha256(exe.read_bytes()).hexdigest(), argv, (None, 0, 0))
    report = record_original_execution(
        source, memory_model=MSCMemoryModel.SMALL, build_ok=True, expected_exit_code=0,
        returncode=0, stdout="", stderr="", compile_output=("", ""), link_output=("", ""),
        build_artifacts={"exe": exe}, launch=launch,
    )
    record = json.loads(report.read_text())["kvikdos_launch"]
    if variant not in {"ordinary", "dpmi_off"}:
        assert "initial_registers" not in record
        return
    assert record["initial_registers"] == {
        "eax": 0, "ebx": 0, "ecx": 255, "edx": 256, "esi": 3, "edi": 32, "ebp": 0x91C,
        "esp": 32, "eflags": 0x202, "cs": 0x111, "ip": 3, "ds": 256, "es": 256,
        "ss": 0x115, "fs": 0x94, "gs": 0x94,
    }
    boot = launch.program_boot(exe)
    assert boot is not None and boot.boot_sha256 == record["boot_sha256"]
    assert boot.entry.linear() == 0x1113
    assert boot.stack.linear() == 0x1170
    command = harness._decompile_base_cmd(
        Path("decompile.py"), decompile_timeout=60, decompile_function_discovery_backend="auto",
        decompile_seed_engine="auto", decompile_rizin_timeout=8, decompile_ignore_local_sidecar_hints=True,
        decompile_pat_backend=None, decompile_signature_catalog=None, launch_boot=boot,
    )
    assert int(command[command.index("--base-addr") + 1], 0) == 0x110
    assert "--real16-declared-input" not in command
    assert "--entry-point" not in command
    assert "--addr" not in command
    assert "--ignore-local-sidecar-hints" in command
    with pytest.raises(ValueError, match="conflicting"):
        harness._decompile_base_cmd(
            Path("decompile.py"), decompile_timeout=60, decompile_function_discovery_backend="auto",
            decompile_seed_engine="auto", decompile_rizin_timeout=8, decompile_ignore_local_sidecar_hints=True,
            decompile_pat_backend=None, decompile_signature_catalog=None,
            launch_boot=boot, decompile_declared_input=tmp_path / "explicit.json",
        )
    chunks = dict(boot.environment.memory_layout().chunks)
    assert chunks[0x1000][:4] == bytes.fromhex("cd 20 00 a0")
    assert chunks[0x1000][0x80:0x82] == b"\x00\r"
    assert chunks[0xFF0][:5] == bytes.fromhex("5a 00 01 00 9f")
    assert chunks[0][0x84:0x88] == bytes.fromhex("21 00 54 00")
    assert chunks[0][0x19C:0x1A0] == bytes.fromhex("12 00 51 00")
    def failed_sweep(binary: Path, output: Path, **kwargs: object) -> tuple[bool, Path, Path, float, dict[str, object]]:
        """Observe the live sweep boundary before simulating a timeout."""
        assert binary == exe
        assert kwargs["launch_boot"] == boot
        receipt = kwargs["launch_receipt"]
        assert isinstance(receipt, Path) and receipt.is_file()
        assert kwargs["decompile_declared_input"] is None
        return False, output / "dec.txt", output / "dec.err", 1.0, {"timeout": True}

    monkeypatch.setattr(harness, "_decompile", failed_sweep)
    result = harness._decompile_and_validate(
        exe, tmp_path, kvikdos=tmp_path / "kvikdos", msc6_root=tmp_path / "compiler",
        decompile_py=tmp_path / "decompile.py", decompile_timeout=60, decompile_run_timeout=120,
        decompile_mode="functions", decompile_cod_path=None, decompile_max_functions=0,
        expected_exit_code=0, original_launch=launch,
    )
    profile = json.loads(result[-1])
    assert profile["timeout"]
    assert profile["launch_boot_sha256"] == record["boot_sha256"]
    assert profile["load_base"] == boot.image.load_segment << 4
    exe.write_bytes(image + b"changed")
    with pytest.raises(ValueError, match="MZ bytes changed"):
        launch.program_boot(exe)
