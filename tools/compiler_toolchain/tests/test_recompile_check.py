from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import inertia.cli.recompile_check as recompile_check
from inertia.cli.recompile_check import check_c_recompiles_8616
from inertia.cli.recompile_check_contract import RecompileCheckOutcome, RecompileCheckResult


@pytest.fixture(autouse=True)
def _isolate_selected_compiler_context(monkeypatch: pytest.MonkeyPatch) -> None:
    """Do not let a caller's selected profile bypass this module's compiler fixtures."""
    monkeypatch.delenv(recompile_check.TAIL_COMPILER_CONTEXT_ENV, raising=False)


def _install_fake_dos_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[Path, Path]:
    """Configure real resolver inputs, including when same-module calls are compiled."""
    kvikdos = tmp_path / "kvikdos"
    kvikdos.write_text("", encoding="utf-8")
    compiler_root = tmp_path / "msc51"
    (compiler_root / "bin").mkdir(parents=True)
    monkeypatch.setenv("INERTIA_KVIKDOS_PATH", str(kvikdos))
    monkeypatch.setenv("INERTIA_MSC51_ROOT", str(compiler_root))
    return kvikdos, compiler_root


def _completed_process(
    returncode: int,
    *,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    """Return a typed fake compiler result."""

    return subprocess.CompletedProcess(
        args=("gcc",),
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _install_fake_portable_compiler(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    result: subprocess.CompletedProcess[str],
) -> None:
    """Install one deterministic portable compiler result."""

    monkeypatch.setattr(recompile_check.shutil, "which", lambda _name: "/usr/bin/gcc")
    monkeypatch.setattr(recompile_check.tempfile, "mkdtemp", lambda **_kwargs: str(tmp_path))
    monkeypatch.setattr(recompile_check.subprocess, "run", lambda *_args, **_kwargs: result)


def test_portable_recompile_rejects_nonzero_exit_without_diagnostic_keyword(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _install_fake_portable_compiler(
        monkeypatch,
        tmp_path,
        _completed_process(1, stderr="compiler stopped without a classified diagnostic\n"),
    )

    result = check_c_recompiles_8616("int demo(void) { return 0; }\n")

    assert result.passed is False
    assert result.exit_code == 1
    assert result.source_path is not None


def test_portable_recompile_rejects_nonzero_exit_with_gcc_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _install_fake_portable_compiler(
        monkeypatch,
        tmp_path,
        _completed_process(1, stderr="generated.c:1:1: error: invalid generated C\n"),
    )

    result = check_c_recompiles_8616("int demo(void) { return 0; }\n")

    assert result.passed is False
    assert result.exit_code == 1


def test_portable_recompile_accepts_zero_exit_with_warning(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _install_fake_portable_compiler(
        monkeypatch,
        tmp_path,
        _completed_process(0, stderr="generated.c:1:1: warning: unused variable\n"),
    )

    result = check_c_recompiles_8616("int demo(void) { return 0; }\n")

    assert result.passed is True
    assert result.exit_code == 0
    assert result.source_path is None


def test_portable_recompile_timeout_is_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(recompile_check.shutil, "which", lambda _name: "/usr/bin/gcc")
    monkeypatch.setattr(recompile_check.tempfile, "mkdtemp", lambda **_kwargs: str(tmp_path))

    def _raise_timeout(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(("gcc",), timeout=20, output="partial output\n")

    monkeypatch.setattr(recompile_check.subprocess, "run", _raise_timeout)

    result = check_c_recompiles_8616("int demo(void) { return 0; }\n")

    assert result.passed is False
    assert result.exit_code == 124
    assert "recompile timeout" in result.stderr
    assert result.timed_out is True


@pytest.mark.parametrize(
    "source",
    (
        "void demo(void) { int values[1]; values = 3; }\n",
        "void demo(void) { struct missing value; value = 1; }\n",
        "int demo(void) { return undeclared_value; }\n",
    ),
)
def test_portable_recompile_rejects_real_invalid_c(source: str) -> None:
    result = check_c_recompiles_8616(source)

    assert result.compiler is not None
    assert result.passed is False
    assert result.exit_code != 0


@pytest.mark.parametrize(
    ("source", "expected_pass"),
    [
        pytest.param("unsigned short demo(void) {}", False, id="missing-return"),
        pytest.param("int demo(int x) { if (x) return 1; }", False, id="partial-return"),
        pytest.param("int demo(void) { return; }", False, id="bare-return"),
        pytest.param("int demo(void) { int value; return value; }", False, id="uninitialized-return"),
        pytest.param("int demo(void) { return 1; }", True, id="value-return"),
        pytest.param("void demo(void) {}", True, id="void-fallthrough"),
        pytest.param("int demo(void) { for (;;) {} }", True, id="no-fallthrough"),
        pytest.param(
            "extern int target(void); int demo(void) { return target(); }",
            True,
            id="external-return-no-link-required",
        ),
    ],
)
def test_portable_recompile_checks_return_paths(source: str, expected_pass: bool) -> None:
    """A syntax-only pass is not evidence that value-returning C compiles."""
    result = check_c_recompiles_8616(source)

    assert result.compiler is not None
    assert result.passed is expected_pass, result.stderr
    if not expected_pass:
        assert "return" in result.stderr
        assert result.source_path is not None


_MACHINE_UNINITIALIZED_READ_SOURCE = (
    "struct bits { unsigned short word; };\n"
    "int demo(void) { struct bits local; return (int)((local.word & 0xfff8U) | 5U); }\n"
)


def test_portable_recompile_keeps_an_uninitialized_read_an_error_without_machine_evidence() -> None:
    """A lost defining store stays a gate failure: no validation evidence reaches this call."""
    result = check_c_recompiles_8616(_MACHINE_UNINITIALIZED_READ_SOURCE)

    assert result.compiler is not None
    assert result.passed is False
    assert "uninitialized" in result.stderr
    assert not any("uninitialized" in flag for flag in result.command)


def test_portable_recompile_tolerates_uninitialized_reads_the_machine_program_makes() -> None:
    """Validation proved the machine reads the same frame bytes undefined: the read is faithful."""
    result = check_c_recompiles_8616(_MACHINE_UNINITIALIZED_READ_SOURCE, machine_uninitialized_reads=1)

    assert result.compiler is not None
    assert result.passed is True, result.stderr
    assert "-Wno-error=uninitialized" in result.command
    assert result.source_path is None


def test_portable_recompile_tolerance_keeps_every_other_diagnostic_fatal() -> None:
    """The tolerance covers undefined reads only; a real defect beside one still fails."""
    result = check_c_recompiles_8616(
        "int demo(void) { int local; return (local & 8) + undeclared_name; }\n",
        machine_uninitialized_reads=1,
    )

    assert result.compiler is not None
    assert result.passed is False
    assert "undeclared" in result.stderr


@pytest.mark.parametrize("machine_uninitialized_reads", [0, -1])
def test_portable_recompile_command_is_strict_without_a_positive_machine_read_count(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    machine_uninitialized_reads: int,
) -> None:
    commands: list[tuple[str, ...]] = []

    def _record(command: tuple[str, ...], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(tuple(command))
        return _completed_process(0)

    def _fresh_directory(**_kwargs: object) -> str:
        # A passing check removes its directory, so every call needs a new one.
        directory = tmp_path / f"recompile-{len(commands)}"
        directory.mkdir()
        return str(directory)

    monkeypatch.setattr(recompile_check.shutil, "which", lambda _name: "/usr/bin/gcc")
    monkeypatch.setattr(recompile_check.tempfile, "mkdtemp", _fresh_directory)
    monkeypatch.setattr(recompile_check.subprocess, "run", _record)

    source = "int demo(void) { return 0; }\n"
    strict = check_c_recompiles_8616(source)
    unpersuaded = check_c_recompiles_8616(source, machine_uninitialized_reads=machine_uninitialized_reads)
    tolerant = check_c_recompiles_8616(source, machine_uninitialized_reads=3)

    assert strict.passed and unpersuaded.passed and tolerant.passed
    # The source path is the last element and differs per call; the options are the contract.
    strict_command, unpersuaded_command, tolerant_command = (command[:-1] for command in commands)
    assert not any("uninitialized" in flag for flag in strict_command)
    assert unpersuaded_command == strict_command
    tolerated = {"-Wno-error=uninitialized", "-Wno-error=maybe-uninitialized"}
    assert set(tolerant_command) - set(strict_command) == tolerated
    assert [flag for flag in tolerant_command if flag not in tolerated] == list(strict_command)


def test_msc_recompile_rejects_nonzero_exit_without_diagnostic_keyword(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _install_fake_dos_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(
        recompile_check.subprocess,
        "run",
        lambda command, **_kwargs: (
            _completed_process(0) if command[-1] == "--kvm-check"
            else _completed_process(1, stderr="compilation stopped\n")
        ),
    )

    result = check_c_recompiles_8616("int demo(void) { return 0; }\n", target="msc-dos")

    assert result.passed is False
    assert result.exit_code == 1
    assert result.outcome is RecompileCheckOutcome.FAILED


@pytest.mark.parametrize("inherited_tmp", ["/tmp", "E:\\READONLY"])
def test_msc_intermediate_files_use_writable_case_drive(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, inherited_tmp: str,
) -> None:
    """An inherited host/compiler-tree TMP cannot select writable DOS storage."""
    _kvikdos, compiler_root = _install_fake_dos_paths(monkeypatch, tmp_path)
    monkeypatch.setenv("TMP", inherited_tmp)
    commands: list[tuple[str, ...]] = []

    def run(command: tuple[str, ...], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        """Model the observed C1043 refusal unless TMP names the writable drive."""
        if command[-1] == "--kvm-check":
            return _completed_process(0)
        commands.append(command)
        if "--env=TMP=C:\\" not in command:
            return _completed_process(4, stdout="fatal error C1043: cannot open compiler intermediate file\n")
        return _completed_process(0)

    monkeypatch.setattr(recompile_check.subprocess, "run", run)
    payload = "int demo(void) { return 0; }\n"
    result = check_c_recompiles_8616(payload, target="msc-dos")

    assert result.passed, result.stdout + result.stderr
    assert len(commands) == 1
    assert "--env=TMP=C:\\" in commands[0]
    assert commands[0][1].startswith("--mount=c:")
    assert commands[0][2] == f"--mount=e:{compiler_root}/"
    assert result.checked_payload == payload


def test_msc_compile_payload_uses_dos_header_aggregate_definitions() -> None:
    payload = recompile_check._compile_input_payload_8616(
        "typedef union REGS {\n"
        "    struct { unsigned short ax, cflag; } x;\n"
        "} REGS;\n"
        "typedef struct SREGS {\n"
        "    unsigned short es, cs, ss, ds;\n"
        "} SREGS;\n"
        "extern REGS rin;\n"
        "extern SREGS sreg;\n",
        target="msc-dos",
    )

    assert "#include <DOS.H>" in payload
    assert "typedef union REGS {" not in payload
    assert "typedef struct SREGS {" not in payload
    assert "typedef union REGS REGS;" in payload
    assert "typedef struct SREGS SREGS;" in payload
    assert "extern REGS rin;" in payload
    assert "extern SREGS sreg;" in payload


@pytest.mark.parametrize("exit_code", [0, 1])
def test_msc_non_utf8_diagnostics_preserve_compiler_verdict(monkeypatch, tmp_path, exit_code):
    """DOS/emulator bytes must not replace the compiler result with a decode crash."""
    _install_fake_dos_paths(monkeypatch, tmp_path)
    real_run = subprocess.run

    def run(command, **kwargs):
        if command[-1] == "--kvm-check":
            return _completed_process(0)
        return real_run(
            [sys.executable, "-c",
             "import os, sys; os.write(1, b'\\xc1 diagnostic\\n'); "
             "os.write(2, b'\\xff diagnostic\\n'); sys.exit(int(sys.argv[1]))", str(exit_code)],
            **kwargs,
        )

    monkeypatch.setattr(recompile_check.subprocess, "run", run)
    result = check_c_recompiles_8616("int demo(void) { return 0; }", target="msc-dos")
    assert result.exit_code == exit_code
    assert result.passed is (exit_code == 0)
    assert result.stdout == "\\xc1 diagnostic\n"
    assert result.stderr == "\\xff diagnostic\n"


@pytest.mark.parametrize("probe_failure,exit_code", [("exit", 252), ("timeout", 124), ("missing", 127), ("denied", 126)])
def test_msc_unavailable_execution_capability_is_not_a_c_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, probe_failure: str, exit_code: int
) -> None:
    """A failed emulator probe must not attempt or blame compilation of the C."""
    kvikdos, _compiler_root = _install_fake_dos_paths(monkeypatch, tmp_path)
    commands: list[tuple[str, ...]] = []

    def run(command: tuple[str, ...], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        if probe_failure == "timeout":
            raise subprocess.TimeoutExpired(command, timeout=20, stderr="probe incomplete")
        if probe_failure == "missing":
            raise FileNotFoundError("emulator disappeared")
        if probe_failure == "denied":
            raise PermissionError("emulator execution denied")
        return _completed_process(252, stderr="device unavailable")

    monkeypatch.setattr(recompile_check.subprocess, "run", run)
    result = check_c_recompiles_8616("int demo(void) { return 0; }", target="msc-dos")

    assert result.outcome is RecompileCheckOutcome.TOOLCHAIN_UNAVAILABLE
    assert not result.passed
    assert commands == [(str(kvikdos), "--kvm-check")]
    assert result.exit_code == exit_code
    assert result.checked_payload_hash
    assert result.source_path is None


def test_unavailable_recompile_gate_is_diagnostic_and_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unavailable target holds acceptance and is retried on the next request."""
    import inertia.cli.cli_core as cli_core

    source = "int demo(void) { return 0; }"
    calls: list[str] = []

    def compile_source(payload: str, *, target: str, machine_uninitialized_reads: int = 0) -> RecompileCheckResult:
        calls.append(target)
        unavailable = target == "msc-dos" and calls.count(target) == 1
        return RecompileCheckResult(
            outcome=RecompileCheckOutcome.TOOLCHAIN_UNAVAILABLE if unavailable else RecompileCheckOutcome.PASSED,
            target=target, exit_code=252 if unavailable else 0, compiler="test-compiler",
            stdout="", stderr="device unavailable" if unavailable else "", command=("test-compiler",),
            checked_payload=payload, checked_payload_hash="test-payload",
        )

    monkeypatch.setattr(cli_core, "_RECOMPILE_RESULT_CACHE_8616", {})
    monkeypatch.setattr(cli_core, "check_c_recompiles_8616", compile_source)
    monkeypatch.setattr(cli_core, "_normalize_gcc_checked_payload_8616", lambda checked, _accepted: checked)

    payloads, error = cli_core._collect_recompilation_payloads_8616(source)
    assert payloads == [("portable-flat", source)]
    assert error is not None and "toolchain unavailable" in error
    assert "syntax check failed" not in error
    payloads, error = cli_core._collect_recompilation_payloads_8616(source)
    assert error is None
    assert payloads == [("portable-flat", source), ("msc-dos", source)]
    assert calls == ["portable-flat", "msc-dos", "msc-dos"]


def test_timed_out_recompile_is_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    """A timeout is spent time, not a verdict on the payload: the next request compiles again."""
    import inertia.cli.cli_core as cli_core

    source = "int demo(void) { return 0; }"
    calls: list[str] = []

    def compile_source(payload: str, *, target: str, machine_uninitialized_reads: int = 0) -> RecompileCheckResult:
        calls.append(target)
        timed_out = target == "portable-flat" and calls.count(target) == 1
        return RecompileCheckResult(
            outcome=RecompileCheckOutcome.FAILED if timed_out else RecompileCheckOutcome.PASSED,
            target=target, exit_code=124 if timed_out else 0, compiler="test-compiler",
            stdout="", stderr="recompile timeout (portable-flat)" if timed_out else "", command=("test-compiler",),
            checked_payload=payload, checked_payload_hash="test-payload", timed_out=timed_out,
        )

    monkeypatch.setattr(cli_core, "_RECOMPILE_RESULT_CACHE_8616", {})
    monkeypatch.setattr(cli_core, "check_c_recompiles_8616", compile_source)
    monkeypatch.setattr(cli_core, "_normalize_gcc_checked_payload_8616", lambda checked, _accepted: checked)

    payloads, error = cli_core._collect_recompilation_payloads_8616(source)
    assert payloads == [] and error is not None and "recompile timeout" in error
    assert "gcc portable-flat timed out" in error and "syntax check failed" not in error
    payloads, error = cli_core._collect_recompilation_payloads_8616(source)
    assert error is None
    assert payloads == [("portable-flat", source), ("msc-dos", source)]
    assert calls == ["portable-flat", "portable-flat", "msc-dos"]


def test_compiler_verdict_is_cached_for_an_unchanged_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    """A compiler's own refusal is a verdict on the payload and is served again."""
    import inertia.cli.cli_core as cli_core

    source = "int demo(void) { return undeclared_value; }"
    calls: list[str] = []

    def compile_source(payload: str, *, target: str, machine_uninitialized_reads: int = 0) -> RecompileCheckResult:
        calls.append(target)
        return RecompileCheckResult(
            outcome=RecompileCheckOutcome.FAILED, target=target, exit_code=1, compiler="test-compiler",
            stdout="", stderr="error: 'undeclared_value' undeclared", command=("test-compiler",),
            checked_payload=payload, checked_payload_hash="test-payload",
        )

    monkeypatch.setattr(cli_core, "_RECOMPILE_RESULT_CACHE_8616", {})
    monkeypatch.setattr(cli_core, "check_c_recompiles_8616", compile_source)
    monkeypatch.setattr(cli_core, "_normalize_gcc_checked_payload_8616", lambda checked, _accepted: checked)

    for _attempt in range(2):
        payloads, error = cli_core._collect_recompilation_payloads_8616(source)
        assert payloads == [] and error is not None and "undeclared_value" in error
    assert calls == ["portable-flat"]


def test_silent_probe_reports_command_and_signal_without_syntax_claim(monkeypatch):
    import inertia.cli.cli_core as cli_core

    source = "unsigned short demo(void) { return 1; }"

    def check(payload, *, target, machine_uninitialized_reads=0):
        unavailable = target == "msc-dos"
        return RecompileCheckResult(
            outcome=RecompileCheckOutcome.TOOLCHAIN_UNAVAILABLE if unavailable else RecompileCheckOutcome.PASSED,
            target=target,
            exit_code=-11 if unavailable else 0,
            compiler="/verified/kvikdos" if unavailable else "gcc",
            stdout="",
            stderr="",
            command=("/verified/kvikdos", "--kvm-check") if unavailable else ("gcc",),
            checked_payload=payload,
            checked_payload_hash="same-checked-payload",
        )

    monkeypatch.setattr(cli_core, "_RECOMPILE_RESULT_CACHE_8616", {})
    monkeypatch.setattr(cli_core, "check_c_recompiles_8616", check)
    monkeypatch.setattr(cli_core, "_normalize_gcc_checked_payload_8616", lambda checked, _accepted: checked)
    payloads, detail = cli_core._collect_recompilation_payloads_8616(source)
    assert payloads == [("portable-flat", source)]
    assert detail is not None
    assert "toolchain unavailable" in detail
    assert "syntax check failed" not in detail
    assert "--kvm-check" in detail
    assert "-11" in detail or "SIGSEGV" in detail


@pytest.mark.parametrize("context", ["", "{}", "not-json"])
def test_invalid_selected_context_cannot_reuse_default_cached_pass(monkeypatch, context):
    """Explicit invalid profile evidence never inherits ordinary default acceptance."""
    import inertia.cli.cli_core as cli_core
    from tools.compiler_toolchain.compiler_profile import TAIL_COMPILER_CONTEXT_ENV

    source = "int demo(void) { return 0; }"
    monkeypatch.delenv(TAIL_COMPILER_CONTEXT_ENV, raising=False)
    monkeypatch.setattr(cli_core, "_RECOMPILE_RESULT_CACHE_8616", {})
    monkeypatch.setattr(cli_core, "_normalize_gcc_checked_payload_8616", lambda checked, _accepted: checked)

    def check(payload, *, target, machine_uninitialized_reads=0):
        if target == "msc-dos" and TAIL_COMPILER_CONTEXT_ENV in recompile_check.os.environ:
            return recompile_check.check_c_recompiles_8616(payload, target=target)
        return RecompileCheckResult(RecompileCheckOutcome.PASSED, target, 0, "fake", "", "", (), payload, "hash")

    monkeypatch.setattr(cli_core, "check_c_recompiles_8616", check)
    assert cli_core._collect_recompilation_payloads_8616(source)[1] is None
    monkeypatch.setenv(TAIL_COMPILER_CONTEXT_ENV, context)
    payloads, error = cli_core._collect_recompilation_payloads_8616(source)
    assert payloads == [("portable-flat", source)]
    assert error is not None and "toolchain unavailable" in error
