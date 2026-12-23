"""Compile and execute unchanged emitted C against a fixed-width driver.

Controls: each of the five constructs compiles and runs unchanged with the
hand-computed result, while an emission-only mutant of it alters what the
driver observes: a short-circuit condition, a signed comparison, a loop exit,
a switch fallthrough and a return expression, and a dropped call. The same
inputs run in reverse order expose state leaked between calls. A changed
emitted unit, driver, runtime or option is another build. Each outcome class
is distinct and keeps its diagnostics. A unit that agrees on the host profile
mismatches under a profile whose runtime differs, and both outcomes stay. The
mandatory DOS profiles build and run a positive case and a detected mismatch,
and the unit the real worker emits for the ADD/ADC fixture is judged against
the typed prediction.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys

import pytest

from tools.dev.semantic_replay.emitted_c import (
    CompilerProfile8616,
    DosProfile8616,
    DriverBinding8616,
    EmittedOutcome8616,
    EmittedRefusal8616,
    EmittedRun8616,
    EmittedVerdict8616,
    HostFlatProfile8616,
    ReturnAbi8616,
    execute_emitted_8616,
    judge_emitted_8616,
    load_dos_profiles_8616,
)

pytestmark = pytest.mark.skipif(shutil.which("gcc") is None, reason="host gcc is unavailable")

_PRELUDE_8616: str = """#include <stdint.h>
#include <stdlib.h>
typedef union { uint32_t full; struct { uint16_t low, high; } word; } inertia_gp_lane;
extern inertia_gp_lane inertia_gp_eax, inertia_gp_ebx, inertia_gp_ecx, inertia_gp_edx, inertia_gp_esi, inertia_gp_edi, inertia_gp_esp, inertia_gp_ebp;
#define inertia_ax (inertia_gp_eax.word.low)
#define inertia_bx (inertia_gp_ebx.word.low)
#define inertia_cx (inertia_gp_ecx.word.low)
#define inertia_dx (inertia_gp_edx.word.low)
long _start(void)
{
"""

#: One construct: its emitted body, an emission-only mutant of it, the inputs and the result each must leave.
CONSTRUCTS_8616: dict[str, tuple[str, str, tuple[dict[str, int], ...], tuple[int, ...]]] = {
    "short-circuit": (
        "    return (uint32_t)(unsigned short)(((int)inertia_bx == 0) || (((int)(int16_t)inertia_ax / (int)(int16_t)inertia_bx) > 2));",
        "    return (uint32_t)(unsigned short)(((int)inertia_bx == 0) | (((int)(int16_t)inertia_ax / (int)(int16_t)inertia_bx) > 2));",
        ({"ax": 5, "bx": 0}, {"ax": 5, "bx": 1}, {"ax": 2, "bx": 4}), (1, 1, 0),
    ),
    "signed-comparison": (
        "    return (uint32_t)(unsigned short)((int16_t)inertia_ax < (int16_t)inertia_bx);",
        "    return (uint32_t)(unsigned short)((uint16_t)inertia_ax < (uint16_t)inertia_bx);",
        ({"ax": 0xFFFF, "bx": 1}, {"ax": 1, "bx": 0xFFFF}, {"ax": 3, "bx": 3}), (1, 0, 0),
    ),
    "loop-exit": (
        "    int16_t i = (int16_t)inertia_cx;\n    uint16_t sum = 0;\n    while (i != 0) { sum = (uint16_t)(sum + (uint16_t)i); i = (int16_t)(i - 1); }\n    return (uint32_t)sum;",
        "    int16_t i = (int16_t)inertia_cx;\n    uint16_t sum = 0;\n    while (i != 2) { sum = (uint16_t)(sum + (uint16_t)i); i = (int16_t)(i - 1); }\n    return (uint32_t)sum;",
        ({"cx": 5}, {"cx": 0}, {"cx": 2}), (15, 0, 3),
    ),
    "switch-fallthrough": (
        "    uint16_t r = 0;\n    switch (inertia_ax) {\n    case 1: r = (uint16_t)(r + 1);\n    case 2: r = (uint16_t)(r + 2); break;\n    default: r = 9;\n    }\n    return (uint32_t)r;",
        "    uint16_t r = 0;\n    switch (inertia_ax) {\n    case 1: r = (uint16_t)(r + 1); break;\n    case 2: r = (uint16_t)(r + 2); break;\n    default: r = 9;\n    }\n    return (uint32_t)r;",
        ({"ax": 1}, {"ax": 2}, {"ax": 7}), (3, 2, 9),
    ),
    "return-expression": (
        "    unsigned low = inertia_ax + inertia_bx;\n    unsigned carry = low > 0xFFFF;\n    return (uint32_t)(uint16_t)low | ((uint32_t)(uint16_t)(inertia_dx + inertia_cx + carry) << 16);",
        "    unsigned low = inertia_ax + inertia_bx;\n    unsigned carry = low > 0xFFFF;\n    return (uint32_t)(uint16_t)low | ((uint32_t)(uint16_t)(inertia_dx - inertia_cx - carry) << 16);",
        ({"ax": 0xFFFF, "bx": 1, "cx": 0, "dx": 0}, {"ax": 2, "bx": 3, "cx": 4, "dx": 5}), (0x00010000, 0x00090005),
    ),
}

_CALL_UNIT_8616: str = """uint16_t ext_add(uint16_t a, uint16_t b);
long _start(void)
{
    uint16_t r = ext_add(inertia_ax, inertia_bx);
    r = ext_add(r, inertia_cx);
    return (uint32_t)r;
}
"""
_CALL_MUTANT_8616: str = _CALL_UNIT_8616.replace("    r = ext_add(r, inertia_cx);\n", "")
_CALL_DEFINITIONS_8616: str = "uint16_t ext_add(uint16_t a, uint16_t b) { return (uint16_t)(a + b); }"


def _unit_8616(body: str) -> str:
    """Return one emitted unit of the driver's runtime shape around ``body``."""
    return _PRELUDE_8616 + body + "\n}\n"


def _binding_8616(inputs: tuple[dict[str, int], ...], definitions: str = "") -> DriverBinding8616:
    """Return the driver binding of the synthetic entry function."""
    return DriverBinding8616("_start", ReturnAbi8616.DX_AX, inputs, definitions)


def _expected_8616(results: tuple[int, ...]) -> tuple[dict[str, int], ...]:
    """Return the reference states of results packed as ``dx:ax``."""
    return tuple({"dx": result >> 16, "ax": result & 0xFFFF} for result in results)


def _verdict_8616(
    emitted: str, binding: DriverBinding8616, results: tuple[int, ...], cache: pathlib.Path, profile: CompilerProfile8616 | None = None, timeout: int = 60,
) -> tuple[EmittedVerdict8616, EmittedRun8616]:
    """Build, run and judge one unit under one profile."""
    run = execute_emitted_8616(emitted, binding, profile if profile is not None else HostFlatProfile8616(), cache, timeout=timeout)
    return judge_emitted_8616(run, binding, _expected_8616(results)), run


@pytest.mark.parametrize("construct", sorted(CONSTRUCTS_8616))
def test_each_construct_runs_unchanged_and_its_emission_mutant_alters_the_result(construct: str, tmp_path: pathlib.Path) -> None:
    body, mutant, inputs, results = CONSTRUCTS_8616[construct]
    verdict, _run = _verdict_8616(_unit_8616(body), _binding_8616(inputs), results, tmp_path / "plain")
    assert verdict.outcome is EmittedOutcome8616.AGREED and verdict.observed == results, verdict
    refused, _run = _verdict_8616(_unit_8616(mutant), _binding_8616(inputs), results, tmp_path / "mutant")
    # The mutant is an emission-only change: the reference and the inputs are the same, so it must not agree.
    assert refused.outcome in {EmittedOutcome8616.MISMATCH, EmittedOutcome8616.RUNTIME_FAILED}, refused
    assert refused.outcome is not EmittedOutcome8616.AGREED
    assert refused.first_input == 0 if refused.outcome is EmittedOutcome8616.MISMATCH else refused.first_input is None  # a fault names no input


def test_a_dropped_call_is_detected_through_the_result(tmp_path: pathlib.Path) -> None:
    binding = _binding_8616(({"ax": 1, "bx": 2, "cx": 3},), _CALL_DEFINITIONS_8616)
    verdict, _run = _verdict_8616(_PRELUDE_8616.rsplit("long _start(void)\n{\n", 1)[0] + _CALL_UNIT_8616, binding, (6,), tmp_path / "call")
    assert verdict.outcome is EmittedOutcome8616.AGREED and verdict.observed == (6,)
    dropped, _run = _verdict_8616(_PRELUDE_8616.rsplit("long _start(void)\n{\n", 1)[0] + _CALL_MUTANT_8616, binding, (6,), tmp_path / "dropped")
    assert dropped.outcome is EmittedOutcome8616.MISMATCH and dropped.observed == (3,)


def test_the_same_inputs_in_reverse_order_expose_state_leaked_between_calls(tmp_path: pathlib.Path) -> None:
    leaked = _unit_8616("    static uint16_t last;\n    uint16_t r = (uint16_t)(inertia_ax + last);\n    last = inertia_ax;\n    return (uint32_t)r;")
    verdict, run = _verdict_8616(leaked, _binding_8616(({"ax": 1}, {"ax": 5}, {"ax": 5})), (1, 6, 10), tmp_path / "leak")
    # Forward is the hand-computed sequence; in reverse the calls see the state the earlier calls left.
    assert run.forward == (1, 6, 10) and run.reverse == (6, 10, 10)  # each reverse call sees the state the forward pass left
    assert verdict.outcome is EmittedOutcome8616.STATE_LEAKED and verdict.first_input == 0


def test_a_changed_unit_driver_runtime_or_option_is_another_build(tmp_path: pathlib.Path) -> None:
    body = CONSTRUCTS_8616["signed-comparison"][0]
    inputs = ({"ax": 0xFFFF, "bx": 1}, {"ax": 1, "bx": 0xFFFF}, {"ax": 3, "bx": 3})
    first, run = _verdict_8616(_unit_8616(body), _binding_8616(inputs), (1, 0, 0), tmp_path / "identity")
    _again, reused = _verdict_8616(_unit_8616(body), _binding_8616(inputs), (1, 0, 0), tmp_path / "identity")
    assert first.outcome is EmittedOutcome8616.AGREED and not run.reused and reused.reused  # built once, then reused
    _v, changed_runtime = _verdict_8616(_unit_8616(body), _binding_8616(inputs), (1, 0, 0), tmp_path / "identity", HostFlatProfile8616(runtime=""))
    _v, changed_inputs = _verdict_8616(_unit_8616(body), _binding_8616(inputs[:2]), (1, 0), tmp_path / "identity")
    _v, changed_unit = _verdict_8616(_unit_8616(body + "\n"), _binding_8616(inputs), (1, 0, 0), tmp_path / "identity")
    keys = {run.identity.key(), reused.identity.key(), changed_runtime.identity.key(), changed_inputs.identity.key(), changed_unit.identity.key()}
    assert len(keys) == 4 and not changed_runtime.reused and not changed_inputs.reused and not changed_unit.reused


def test_compile_rejection_runtime_failure_and_an_unavailable_tool_are_distinct(tmp_path: pathlib.Path) -> None:
    rejected, run = _verdict_8616(_unit_8616("    int broken = ;"), _binding_8616(({},)), (0,), tmp_path / "rejected")
    assert rejected.outcome is EmittedOutcome8616.COMPILE_REJECTED and "error" in run.diagnostics and run.commands
    failed, run = _verdict_8616(_unit_8616("    abort();\n    return 0;"), _binding_8616(({},)), (0,), tmp_path / "failed")
    assert failed.outcome is EmittedOutcome8616.RUNTIME_FAILED and run.forward == () and "exit" in run.diagnostics
    stalled, run = _verdict_8616(_unit_8616("    for (;;) {}\n    return 0;"), _binding_8616(({},)), (0,), tmp_path / "stalled", timeout=2)
    assert stalled.outcome is EmittedOutcome8616.RUNTIME_FAILED and "exit None" in run.diagnostics
    missing, run = _verdict_8616(_unit_8616("    return 0;"), _binding_8616(({},)), (0,), tmp_path / "missing", HostFlatProfile8616("inertia-no-such-cc-8616"))
    assert missing.outcome is EmittedOutcome8616.UNAVAILABLE_TOOL and "not found" in run.diagnostics and run.commands == ()


def test_an_undefined_input_and_an_unobservable_reference_are_refused_before_anything_is_built(tmp_path: pathlib.Path) -> None:
    with pytest.raises(EmittedRefusal8616) as undefined:
        _verdict_8616(_unit_8616("    return 0;"), _binding_8616(({"sp": 1},)), (0,), tmp_path / "undefined")
    assert undefined.value.outcome is EmittedOutcome8616.UNDEFINED_INPUT and "sp" in undefined.value.detail
    with pytest.raises(EmittedRefusal8616) as unsupported:
        DriverBinding8616("_start", ReturnAbi8616.AX, ({},)).observed({"bx": 1, "si": 2})
    assert unsupported.value.outcome is EmittedOutcome8616.UNSUPPORTED_OBSERVATION and "bx, si" in unsupported.value.detail
    assert not (tmp_path / "undefined").exists()


def test_a_host_only_agreement_keeps_the_deliberate_mismatch_of_another_runtime(tmp_path: pathlib.Path) -> None:
    declarations = "int32_t aNldiv(int32_t dividend, int32_t divisor);\n"
    unit = _PRELUDE_8616.rsplit("long _start(void)\n{\n", 1)[0] + declarations + "long _start(void)\n{\n    return (uint32_t)(uint16_t)aNldiv((int32_t)(int16_t)inertia_ax, (int32_t)(int16_t)inertia_bx);\n}\n"
    binding = _binding_8616(({"ax": 7, "bx": 2},))
    host, host_run = _verdict_8616(unit, binding, (3,), tmp_path / "host")
    # The second profile owns a runtime whose division answers zero: a target the host cannot stand in for.
    wrong_runtime = HostFlatProfile8616(runtime="int32_t aNldiv(int32_t dividend, int32_t divisor) { return 0; }\n")
    target, target_run = _verdict_8616(unit, binding, (3,), tmp_path / "target", wrong_runtime)
    assert host.outcome is EmittedOutcome8616.AGREED and target.outcome is EmittedOutcome8616.MISMATCH and target.observed == (0,)
    assert host_run.identity.key() != target_run.identity.key() and host_run.identity.profile == target_run.identity.profile


def _registry_8616() -> pathlib.Path:
    """Return the repository's toolchain registry."""
    return pathlib.Path(__file__).resolve().parents[3] / "examples" / "compiler_coverage" / "toolchains.json"


def _dos_profiles_8616() -> tuple[DosProfile8616, ...]:
    """Return the mandatory DOS profiles that are installed on this host."""
    return tuple(profile for profile in load_dos_profiles_8616(_registry_8616()) if profile.available() is None)


#: The register lanes the real worker emits after the runtime header; the compile owner's header supplies the fixed-width types.
_DOS_PRELUDE_8616: str = """typedef union { unsigned long full; struct { unsigned short low, high; } word; } inertia_gp_lane;
extern inertia_gp_lane inertia_gp_eax, inertia_gp_ebx, inertia_gp_ecx, inertia_gp_edx, inertia_gp_esi, inertia_gp_edi, inertia_gp_esp, inertia_gp_ebp;
#define inertia_ax (inertia_gp_eax.word.low)
#define inertia_bx (inertia_gp_ebx.word.low)
"""
_DOS_UNIT_8616: str = _DOS_PRELUDE_8616 + "long _start(void)\n{\n    return (uint32_t)(unsigned short)((short)inertia_ax < (short)inertia_bx);\n}\n"
_DOS_MUTANT_8616: str = _DOS_UNIT_8616.replace("(short)inertia_ax < (short)inertia_bx", "(unsigned short)inertia_ax < (unsigned short)inertia_bx")


@pytest.mark.requires_kvm
@pytest.mark.parametrize("profile_name", ["msc51-small", "msc51-large", "bc31-small", "bc31-large"])
def test_each_mandatory_dos_profile_runs_a_positive_case_and_detects_a_mismatch(profile_name: str, tmp_path: pathlib.Path) -> None:
    profiles = {profile.name: profile for profile in _dos_profiles_8616()}
    if profile_name not in profiles:
        pytest.skip(f"{profile_name} is not installed on this host; the profile stays open")
    profile = profiles[profile_name]
    binding = DriverBinding8616("_start", ReturnAbi8616.DX_AX, ({"ax": 0xFFFF, "bx": 1}, {"ax": 1, "bx": 0xFFFF}, {"ax": 3, "bx": 3}))
    positive, positive_run = _verdict_8616(_DOS_UNIT_8616, binding, (1, 0, 0), tmp_path / "positive", profile)
    if positive.outcome is EmittedOutcome8616.COMPILE_REJECTED and "exepack" in positive_run.diagnostics:
        # The existing toolchain owner refuses the packed program this profile's linker produces: the profile stays open.
        pytest.skip(f"{profile_name} is blocked: {positive_run.diagnostics.strip()[-200:]}")
    assert positive.outcome is EmittedOutcome8616.AGREED and positive_run.commands, positive
    again, cached = _verdict_8616(_DOS_UNIT_8616, binding, (1, 0, 0), tmp_path / "positive", profile)
    assert cached.reused and again.outcome is EmittedOutcome8616.AGREED
    mismatch, _mismatch_run = _verdict_8616(_DOS_MUTANT_8616, binding, (1, 0, 0), tmp_path / "mutant", profile)
    assert mismatch.outcome is EmittedOutcome8616.MISMATCH and mismatch.observed == (0, 1, 0) and mismatch.first_input == 0, mismatch


_WORKER_ARGUMENTS_8616: tuple[str, ...] = (
    "--addr", "0x1000", "--blob", "--base-addr", "0x1000", "--entry-point", "0x1000", "--timeout", "60", "--api-style", "modern",
)


def _emitted_by_worker_8616(blob: pathlib.Path, catalog: pathlib.Path, target: str) -> str:
    """Return the unit the real function worker emits for ``blob`` under one C target."""
    environment = {
        "PATH": "/usr/bin:/bin", "PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[3]), "PYTHON_JIT": "1", "PYTHONHASHSEED": "0",
        "INERTIA_ENABLE_FORK_CLEAN_POOL": "0", "INERTIA_DEBUG_TIMING": "1", "INERTIA_IGNORE_LOCAL_SIDECAR_HINTS_8616": "1",
    }
    done = subprocess.run(
        [sys.executable, "-m", "inertia.cli.serial_clean_worker_cli", str(blob), *_WORKER_ARGUMENTS_8616, "--c-target", target, "--signature-catalog", str(catalog)],
        capture_output=True, text=True, check=False, env=environment, timeout=280,
    )
    assert done.returncode == 0 and done.stdout.startswith("#include"), done.stderr[-2000:]
    return done.stdout


def _real_unit_8616(directory: pathlib.Path, target: str) -> str:
    """Emit only the requested ABI so a DOS tool failure cannot suppress host evidence."""
    blob = directory / "adc16.bin"
    blob.write_bytes(bytes.fromhex("01d811cac3"))
    catalog = directory / "catalog.json"
    catalog.write_text("", encoding="utf-8")
    return _emitted_by_worker_8616(blob, catalog, target)


@pytest.fixture(scope="module")
def real_dos_unit_8616(tmp_path_factory: pytest.TempPathFactory) -> str:
    """Share one validated DOS translation unit across the four native profiles."""
    return _real_unit_8616(tmp_path_factory.mktemp("emitted"), "msc-dos")


def test_check_c_publishes_the_verdict_of_an_emitted_unit_beside_the_attempt_it_judges(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    from tools.dev.semantic_replay import __main__ as operator
    from tools.dev.semantic_replay.bundle import AttemptKind8616, load_attempt_8616
    from tools.dev.semantic_replay.check import EXIT_DIFFERENCE, EXIT_INVALID, EXIT_SATISFIED

    run = tmp_path / "run"
    assert operator.main(["check", "--case", "adc16", "--output", str(run)]) == EXIT_SATISFIED
    correct = CONSTRUCTS_8616["return-expression"][0]
    wrong = CONSTRUCTS_8616["return-expression"][1]
    units = {"correct": tmp_path / "correct.c", "wrong": tmp_path / "wrong.c"}
    for name, body in (("correct", correct), ("wrong", wrong)):
        units[name].write_text(_unit_8616(body), encoding="utf-8")
    capsys.readouterr()
    agreed = ["check-c", "--bundle", str(run / "adc16" / "a0001"), "--emitted", str(units["correct"])]
    assert operator.main(agreed) == EXIT_SATISFIED and "check-c: portable-flat agreed" in capsys.readouterr().out
    # A wrong unit is a difference of the emission, not an incomplete check: it is published and reported as such.
    assert operator.main(["check-c", "--bundle", str(run / "adc16" / "a0001"), "--emitted", str(units["wrong"])]) == EXIT_DIFFERENCE
    assert "check-c: portable-flat mismatch input 0" in capsys.readouterr().out
    for attempt, outcome in (("a0002", "agreed"), ("a0003", "mismatch")):
        loaded = load_attempt_8616(run, "adc16", attempt)
        assert loaded.manifest.kind is AttemptKind8616.CHECK_C and loaded.manifest.parent_attempt == "a0001" and loaded.manifest.profiles == ("portable-flat",)
        assert dict(loaded.result.details)["c_outcome"] == outcome and dict(loaded.result.details)["oracle"] == "emitted-c"
    # The return carries dx and ax; the other registers of the prediction are named as compared by nothing.
    assert dict(load_attempt_8616(run, "adc16", "a0002").result.details)["c_unobserved"] == "bx cx flags"
    # An unknown profile is an invalid selection: nothing is built or published.
    assert operator.main(["check-c", "--bundle", str(run / "adc16" / "a0001"), "--emitted", str(units["correct"]), "--profile", "no-such-profile"]) == EXIT_INVALID
    assert sorted(item.name for item in (run / "adc16").iterdir()) == ["a0001", "a0002", "a0003"]


_REAL_DEFINITIONS_8616: str = "char g_10;\nunsigned short xffff;\n"


def _real_binding_8616() -> tuple[DriverBinding8616, tuple[int, ...], dict[str, int]]:
    """Return the binding, the reference and the typed prediction of the ADD/ADC fixture under its published witness."""
    from tools.dev.semantic_replay.check import run_case

    report = run_case("adc16-carry", stage="widening")
    witness = report.witness
    binding = DriverBinding8616("_start", ReturnAbi8616.DX_AX, ({name: witness[name] for name in ("ax", "bx", "cx", "dx")},), _REAL_DEFINITIONS_8616)
    # The fixture adds ax to bx and then adds cx and the carry to dx: the hand-worked result of the published witness.
    ax, bx, cx, dx = (witness[name] for name in ("ax", "bx", "cx", "dx"))
    carry = int(ax + bx > 0xFFFF)
    return binding, (((dx + cx + carry) & 0xFFFF) << 16 | ((ax + bx) & 0xFFFF),), {"ax": (ax + bx) & 0xFFFF, "dx": (dx + cx + carry) & 0xFFFF}


@pytest.mark.requires_kvm
def test_the_unit_the_worker_emits_for_the_add_adc_fixture_agrees_with_the_typed_prediction(tmp_path: pathlib.Path) -> None:
    binding, reference, prediction = _real_binding_8616()
    assert (prediction["dx"] << 16) | prediction["ax"] == reference[0]  # the P0 prediction and the hand reference coincide
    verdict, _run = _verdict_8616(_real_unit_8616(tmp_path, "portable-flat"), binding, reference, tmp_path / "real")
    assert verdict.outcome is EmittedOutcome8616.AGREED, verdict.detail


@pytest.mark.requires_kvm
@pytest.mark.parametrize("profile_name", ["msc51-small", "msc51-large", "bc31-small", "bc31-large"])
def test_the_unit_the_worker_emits_for_msc_dos_agrees_with_the_typed_prediction(profile_name: str, tmp_path: pathlib.Path, real_dos_unit_8616: str) -> None:
    profiles = {profile.name: profile for profile in _dos_profiles_8616()}
    if profile_name not in profiles:
        pytest.skip(f"{profile_name} is not installed on this host; the profile stays open")
    binding, reference, _prediction = _real_binding_8616()
    verdict, run = _verdict_8616(real_dos_unit_8616, binding, reference, tmp_path / "real", profiles[profile_name])
    if verdict.outcome is EmittedOutcome8616.COMPILE_REJECTED and "exepack" in run.diagnostics:
        pytest.skip(f"{profile_name} is blocked: {run.diagnostics.strip()[-200:]}")
    assert verdict.outcome is EmittedOutcome8616.AGREED, verdict.detail


def test_unavailable_kvm_stops_before_compilation(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing backend cannot provide evidence of a compiler rejection."""
    from unittest.mock import Mock

    from tools.compiler_toolchain import compiler_coverage_provenance as provenance
    from tools.compiler_toolchain.compiler_profile import CompilerToolchain

    spec = Mock(spec=CompilerToolchain, profile_id="test-dos", toolchain_root=str(tmp_path))
    runner = tmp_path / "kvikdos"
    runner.touch()
    profile = DosProfile8616(spec, runner)
    missing = provenance.KVMAccessEvidence(provenance.KVMAccessStatus.MISSING, 2)
    monkeypatch.setattr(provenance, "kvm_access_evidence", lambda: missing)
    assert profile.available() is not None
    result = execute_emitted_8616(_DOS_UNIT_8616, _binding_8616(({},)), profile, tmp_path / "missing")
    assert result.outcome is EmittedOutcome8616.UNAVAILABLE_TOOL and result.commands == ()
    assert "KVM" in result.diagnostics


def test_cached_executable_must_match_the_successful_build(tmp_path: pathlib.Path) -> None:
    """A stale executable in a valid build directory must never supply the observation."""
    binding = _binding_8616(({},))
    unit = _unit_8616("    return 7;")
    other = _unit_8616("    return 8;")
    first, original = _verdict_8616(unit, binding, (7,), tmp_path)
    second, replacement = _verdict_8616(other, binding, (8,), tmp_path)
    assert first.outcome is second.outcome is EmittedOutcome8616.AGREED
    program = tmp_path / original.identity.key() / "program"
    shutil.copyfile(tmp_path / replacement.identity.key() / "program", program)
    checked, run = _verdict_8616(unit, binding, (7,), tmp_path)
    assert not run.reused and checked.outcome is EmittedOutcome8616.AGREED
