"""Compile and execute unchanged emitted C against a fixed-width driver.

Layer: Tooling/development harness.
Responsibility: bind one emitted translation unit, the driver appended after
it, the compiler profile and its options into one build identity; build once
per identity; run the compiled-in inputs through the built program forward and
then in reverse, so state leaked between calls shows; and classify what the
run showed against a reference. The emitted text is never repaired or
filtered and no warning flag is weakened to pass a sample: a DOS profile hands
the unit to the existing compile owner, whose input preparation it records.
Every outcome is typed and keeps the diagnostics of the tool that produced it.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Protocol

from .exit_codes import EXIT_DIFFERENCE, EXIT_INCOMPLETE, EXIT_SATISFIED

if TYPE_CHECKING:
    from tools.compiler_toolchain.compiler_profile import CompilerToolchain

    from .bundle import AttemptBundle8616, ResultRecord8616

__all__ = [
    "FREE_REGISTERS_8616",
    "BuildIdentity8616",
    "BuildStep8616",
    "CompilerProfile8616",
    "DosProfile8616",
    "DriverBinding8616",
    "EmittedOutcome8616",
    "EmittedRefusal8616",
    "EmittedRun8616",
    "EmittedVerdict8616",
    "HostFlatProfile8616",
    "ProgramRun8616",
    "ReturnAbi8616",
    "attempt_binding_8616",
    "driver_source_8616",
    "emitted_c_exit_8616",
    "emitted_c_json_8616",
    "emitted_c_result_8616",
    "execute_emitted_8616",
    "judge_emitted_8616",
    "load_dos_profiles_8616",
]

#: Entry registers the driver can set: the free registers of the real-mode entry contract.
FREE_REGISTERS_8616: tuple[str, ...] = ("ax", "bx", "cx", "dx")
_MASK_8616: int = 0xFFFF
#: The flags the existing portable-flat compile owner binds into every check, with its named tolerations.
_HOST_FLAGS_8616: tuple[str, ...] = (
    "-std=c99", "-Wall", "-Werror", "-Wno-error=unused-but-set-variable", "-Wno-error=parentheses", "-Wno-error=unused-variable",
    "-Wno-error=nonnull", "-Wno-error=builtin-declaration-mismatch", "-fno-builtin", "-nostartfiles", "-Wl,-e,driver_start",
)
#: One driver report line: the direction, the input index and the observed result as eight hex digits.
_REPORT_8616 = re.compile(r"^([fr]) (\d+) ([0-9a-f]{8})$")


class EmittedOutcome8616(StrEnum):
    """Typed outcome of one emitted-C run: what the program showed, or why nothing could be shown."""

    UNDEFINED_INPUT = "undefined_input"
    UNSUPPORTED_OBSERVATION = "unsupported_observation"
    UNAVAILABLE_TOOL = "unavailable_tool"
    COMPILE_REJECTED = "compile_rejected"
    RUNTIME_FAILED = "runtime_failed"
    MISMATCH = "mismatch"
    STATE_LEAKED = "state_leaked"
    AGREED = "agreed"


class ReturnAbi8616(StrEnum):
    """What the emitted function hands back, as the driver can observe it."""

    NONE = "none"
    AX = "ax"
    DX_AX = "dx:ax"


class EmittedRefusal8616(ValueError):
    """One request the check refuses before it builds anything, with its typed cause."""

    def __init__(self, outcome: EmittedOutcome8616, detail: str) -> None:
        """Keep the typed outcome and the defect text of one refusal."""
        super().__init__(f"{outcome.value}: {detail}")
        self.outcome = outcome
        self.detail = detail


@dataclass(frozen=True, )
class DriverBinding8616:
    """How the driver calls the emitted function and what it may observe.

    ``inputs`` are the entry states the driver compiles in, one per run; a
    register an input leaves out is set to zero. The driver observes the
    return value under ``returns`` and whether the program completed: the
    emitted code reads the register lanes and returns, it does not write them
    back. ``definitions`` are the globals the unit declares and the driver
    owns, such as data the function reads.
    """

    entry: str
    returns: ReturnAbi8616
    inputs: tuple[Mapping[str, int], ...]
    definitions: str = ""

    def carried(self) -> tuple[str, ...]:
        """Return the registers the return value carries, high half first."""
        return {ReturnAbi8616.NONE: (), ReturnAbi8616.AX: ("ax",), ReturnAbi8616.DX_AX: ("dx", "ax")}[self.returns]

    def unobserved(self, expected: Mapping[str, int]) -> tuple[str, ...]:
        """Return the registers of one expected state that the return does not carry and the driver cannot show."""
        return tuple(sorted(set(expected) - set(self.carried())))

    def observed(self, expected: Mapping[str, int]) -> int:
        """Return the result the ABI must show for one expected state, or refuse a reference it cannot observe at all."""
        carried = self.carried()
        if not carried or not set(carried) & set(expected):
            raise EmittedRefusal8616(
                EmittedOutcome8616.UNSUPPORTED_OBSERVATION,
                f"the return {self.returns.value} carries {', '.join(carried) or 'nothing'}; the reference names {', '.join(sorted(expected)) or 'nothing'}",
            )
        # ``carried`` lists the high half first, as the ABI is spelled; the low half occupies the low sixteen bits.
        return sum((int(expected.get(name, 0)) & _MASK_8616) << (16 * shift) for shift, name in enumerate(reversed(carried)))


def _digest_8616(text: str) -> str:
    """Return the digest of one text."""
    return hashlib.sha256(text.encode()).hexdigest()


def attempt_binding_8616(
    witness: Mapping[str, int], prediction: Mapping[str, int], *, entry: str = "_start", returns: ReturnAbi8616 = ReturnAbi8616.DX_AX, definitions: str = "",
) -> tuple[DriverBinding8616, tuple[Mapping[str, int], ...]]:
    """Return the driver binding and the reference of one published witness with its symbolic prediction.

    The entry registers of the witness are the one input the driver compiles
    in; the predicted source state is what the emitted unit must show.
    """
    binding = DriverBinding8616(entry, returns, ({name: witness[name] for name in FREE_REGISTERS_8616 if name in witness},), definitions)
    binding.observed(prediction)
    return binding, (prediction,)


def emitted_c_exit_8616(outcome: EmittedOutcome8616) -> int:
    """Map one emitted-C outcome to the operator exit code: a difference is reported as one, an unfinished check as incomplete."""
    if outcome in {EmittedOutcome8616.MISMATCH, EmittedOutcome8616.STATE_LEAKED}:
        return EXIT_DIFFERENCE
    return EXIT_SATISFIED if outcome is EmittedOutcome8616.AGREED else EXIT_INCOMPLETE


def emitted_c_result_8616(parent: AttemptBundle8616, verdict: EmittedVerdict8616, run: EmittedRun8616, profile: CompilerProfile8616) -> ResultRecord8616:
    """Return the result record of one emitted-C observation derived from the attempt whose prediction it judges."""
    code = emitted_c_exit_8616(verdict.outcome)
    agreed = verdict.outcome is EmittedOutcome8616.AGREED
    return dataclasses.replace(
        parent.result, mode="check_c", acceptance_exit=code, controls_satisfied=agreed, process_exit=code,
        timing=(("check_c_ms", run.milliseconds),), cache_decisions=(f"build:reused={run.reused}",),
        details=(
            *parent.result.details, ("observed_attempt", parent.manifest.attempt), ("oracle", "emitted-c"), ("profile", profile.name),
            ("build", run.identity.key()), ("c_outcome", verdict.outcome.value), ("c_expected", " ".join(f"{value:#x}" for value in verdict.expected)),
            ("c_observed", " ".join(f"{value:#x}" for value in verdict.observed)), ("c_detail", verdict.detail), ("c_diagnostics", run.diagnostics),
            ("c_unobserved", " ".join(verdict.unobserved)),
        ),
    )


def driver_source_8616(binding: DriverBinding8616, profile: CompilerProfile8616) -> str:
    """Return the driver appended after the emitted unit: runtime, globals, the compiled-in inputs and the entry."""
    states = binding.inputs or ({},)
    for state in states:
        unknown = sorted(set(state) - set(FREE_REGISTERS_8616))
        if unknown:
            raise EmittedRefusal8616(EmittedOutcome8616.UNDEFINED_INPUT, f"the driver cannot set {', '.join(unknown)}: it is fixed or not an entry register")
    rows = ",\n    ".join("{" + ", ".join(f"0x{int(state.get(name, 0)) & _MASK_8616:x}" for name in FREE_REGISTERS_8616) + "}" for state in states)
    observe = {
        ReturnAbi8616.NONE: f"{binding.entry}();\n    return 0;",
        ReturnAbi8616.AX: f"return (unsigned long)(uint16_t){binding.entry}();",
        ReturnAbi8616.DX_AX: f"return (unsigned long)(uint32_t){binding.entry}();",
    }[binding.returns]
    return f"""

/* ---- fixed-width driver appended after the unchanged emitted unit ---- */
#include <stdio.h>
inertia_gp_lane inertia_gp_eax, inertia_gp_ebx, inertia_gp_ecx, inertia_gp_edx, inertia_gp_esi, inertia_gp_edi, inertia_gp_esp, inertia_gp_ebp;
uint16_t inertia_cs = 0x1000, inertia_ds = 0x1000, inertia_es = 0x1000, inertia_ss = 0x1000;
{profile.runtime}
{binding.definitions}

static const struct {{ uint16_t ax, bx, cx, dx; }} inputs[{len(states)}] = {{
    {rows}
}};

static void enter(unsigned int index)
{{
    inertia_gp_eax.full = inputs[index].ax;
    inertia_gp_ebx.full = inputs[index].bx;
    inertia_gp_ecx.full = inputs[index].cx;
    inertia_gp_edx.full = inputs[index].dx;
    inertia_gp_esi.full = 0;
    inertia_gp_edi.full = 0;
    inertia_gp_ebp.full = 0;
    inertia_gp_esp.full = 0xfffe;
}}

static unsigned long observe(void)
{{
    {observe}
}}

{profile.driver_signature}
{{
    unsigned int index;
    for (index = 0; index < {len(states)}; index++) {{
        enter(index);
        printf("f %u %08lx\\n", index, observe());
    }}
    for (index = {len(states)}; index-- > 0;) {{
        enter(index);
        printf("r %u %08lx\\n", index, observe());
    }}
    {profile.driver_exit}
}}
"""


@dataclass(frozen=True, )
class BuildIdentity8616:
    """What one build is bound to: digests of the profile with its options, of the emitted unit and of the driver."""

    profile: str
    emitted: str
    driver: str

    @classmethod
    def of(cls, profile: str, emitted: str, driver: str) -> BuildIdentity8616:
        """Return the identity of three texts; an absent text keeps the digest of the empty string."""
        return cls(_digest_8616(profile), _digest_8616(emitted), _digest_8616(driver))

    def key(self) -> str:
        """Return the digest of the whole identity: any changed part is another build."""
        return hashlib.sha256(json.dumps(dataclasses.astuple(self)).encode()).hexdigest()


@dataclass(frozen=True, )
class BuildStep8616:
    """One build of a unit: the command, its diagnostics and the program it produced, if any."""

    command: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    program: pathlib.Path | None
    unavailable: str | None = None


@dataclass(frozen=True, )
class ProgramRun8616:
    """One execution of a built program."""

    command: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    milliseconds: float


class CompilerProfile8616(Protocol):
    """One compiler profile: how it builds the unit with the driver and runs the result."""

    name: str
    program_name: str
    runtime: str
    driver_signature: str
    driver_exit: str

    def available(self) -> str | None:
        """Return why nothing can be built, or ``None`` when the tools are present."""
        ...

    def identity(self) -> str:
        """Return the identity of the tools and options every result is bound to."""
        ...

    def build(self, unit: pathlib.Path, directory: pathlib.Path, timeout: int) -> BuildStep8616:
        """Compile and link the unit into ``directory``."""
        ...

    def run(self, directory: pathlib.Path, timeout: int) -> ProgramRun8616:
        """Run the built program of ``directory`` once."""
        ...


def _text_8616(stream: str | bytes | None) -> str:
    """Return one captured stream as text; the streams a timeout leaves behind are decoded."""
    return "" if stream is None else stream.decode(errors="replace") if isinstance(stream, bytes) else stream


def _run_8616(command: Sequence[str], directory: pathlib.Path, timeout: int) -> ProgramRun8616:
    """Run one program with bounded time; a timeout or a signal is kept as such, never as a verdict."""
    started = time.perf_counter()
    try:
        done = subprocess.run(command, cwd=directory, capture_output=True, text=True, check=False, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        return ProgramRun8616(tuple(command), None, _text_8616(error.stdout), _text_8616(error.stderr), True, (time.perf_counter() - started) * 1000.0)
    return ProgramRun8616(tuple(command), done.returncode, done.stdout, done.stderr, False, (time.perf_counter() - started) * 1000.0)


class HostFlatProfile8616:
    """The portable-flat host profile: one gcc invocation compiles and links, with the driver as the start file.

    The flags are those of the existing compile owner. The entry function of
    a blob is named ``_start``, which is the C runtime's own entry, so the
    driver is linked as the start file instead and the emitted unit is not touched.
    """

    name: str = "portable-flat"
    program_name: str = "program"
    runtime: str = (
        "uint8_t inertia_memory[0x110000];\n"
        "int32_t aNldiv(int32_t dividend, int32_t divisor) { return divisor == 0 ? 0 : dividend / divisor; }\n"
    )
    driver_signature: str = "int driver_start(void)"
    #: A start file has no caller to return to: the driver leaves through ``exit``.
    driver_exit: str = "exit(0);\n    return 0;"

    def __init__(self, compiler: str = "gcc", *, runtime: str | None = None) -> None:
        """Bind one host compiler; ``runtime`` replaces the runtime the driver defines, for a deliberate control."""
        self.compiler = compiler
        if runtime is not None:
            self.runtime = runtime

    def available(self) -> str | None:
        """Return why nothing can be built, or ``None`` when the compiler is present."""
        return None if shutil.which(self.compiler) else f"{self.compiler} not found"

    def identity(self) -> str:
        """Return the compiler, its version and every flag: a changed flag is another build."""
        version = subprocess.run([self.compiler, "--version"], capture_output=True, text=True, check=False)
        return f"{self.name}:{self.compiler}:{version.stdout.splitlines()[0] if version.stdout else '?'}:{' '.join(_HOST_FLAGS_8616)}"

    def build(self, unit: pathlib.Path, directory: pathlib.Path, timeout: int) -> BuildStep8616:
        """Compile and link the unit in one invocation; a rejection keeps the compiler's diagnostics."""
        command = (self.compiler, *_HOST_FLAGS_8616, "-o", "program", unit.name)
        run = _run_8616(command, directory, timeout)
        program = directory / self.program_name
        built = run.exit_code == 0 and program.is_file()
        return BuildStep8616(command, run.exit_code, run.stdout, run.stderr, program if built else None)

    def run(self, directory: pathlib.Path, timeout: int) -> ProgramRun8616:
        """Run the built program once with no arguments."""
        return _run_8616((str(directory / "program"),), directory, timeout)


class DosProfile8616:
    """One registered DOS compiler profile: compile, link and run through the existing toolchain owner.

    The unit is handed to the existing portable compile owner, whose input
    preparation for the target (comment forms and header aggregates) is
    recorded with the build; nothing in it alters an expression.
    """

    program_name: str = "GEN.EXE"
    driver_signature: str = "int main(void)"
    driver_exit: str = "return 0;"

    def __init__(self, toolchain: CompilerToolchain, kvikdos: pathlib.Path) -> None:
        """Bind one verified toolchain specification and the emulator its stages run under."""
        self.toolchain = toolchain
        self.kvikdos = kvikdos
        self.name = toolchain.profile_id
        self.runtime = "long aNldiv(long dividend, long divisor) { return divisor == 0 ? 0 : dividend / divisor; }\n"
        self.preparation = "inertia.cli.recompile_check: msc-dos compile input payload"

    def available(self) -> str | None:
        """Return why nothing can be built, or ``None`` when the emulator and the toolchain root are present."""
        from tools.compiler_toolchain.compiler_coverage_provenance import KVMAccessStatus, kvm_access_evidence

        if not self.kvikdos.is_file():
            return f"kvikdos not found at {self.kvikdos}"
        if not pathlib.Path(self.toolchain.toolchain_root).is_dir():
            return f"toolchain root not found: {self.toolchain.toolchain_root}"
        access = kvm_access_evidence()
        if access.status is not KVMAccessStatus.READ_WRITE:
            return f"KVM unavailable for {self.name} ({access.status.value}, errno={access.error_number})"
        return None

    def identity(self) -> str:
        """Return the profile, its declared flags and the digests of its compiler and linker."""
        # The registry also pins libraries, linker arguments, dependencies and the emulator.
        return json.dumps(dataclasses.asdict(self.toolchain), sort_keys=True, default=str)

    def build(self, unit: pathlib.Path, directory: pathlib.Path, timeout: int) -> BuildStep8616:
        """Compile the prepared unit and link it with the profile's own startup and library."""
        from inertia.cli.recompile_check import _compile_input_payload_8616
        from tools.compiler_toolchain.compiler_profile import (
            _run_tool_stage,
            compile_profile_translation_unit,
        )

        generated = directory / "GEN.C"
        generated.write_text(_compile_input_payload_8616(unit.read_text(encoding="utf-8"), target="msc-dos"), encoding="utf-8")
        compiled = compile_profile_translation_unit(self.toolchain, directory, timeout=timeout)
        if not compiled.passed:
            return BuildStep8616(compiled.command, compiled.exit_code, compiled.stdout, compiled.stderr, None)
        spec = self.toolchain
        linked = _run_tool_stage(
            spec, directory, kvikdos=self.kvikdos, tag="LINK", program=spec.linker_program,
            argv=spec.link_argv(obj_name="GEN.OBJ", exe_name="GEN.EXE", map_name="GEN.MAP"),
            command_line=spec.link_dos_command(obj_name="GEN.OBJ", exe_name="GEN.EXE", map_name="GEN.MAP"),
            path_dos=spec.linker_path_dos, environment=spec.linker_environment, required=("GEN.EXE",), timeout=timeout,
        )
        program = directory / self.program_name
        return BuildStep8616(
            linked.command, linked.exit_code, compiled.stdout + linked.stdout, compiled.stderr + linked.stderr,
            program if linked.passed and program.is_file() else None,
        )

    def run(self, directory: pathlib.Path, timeout: int) -> ProgramRun8616:
        """Run the linked program once under the emulator with the case directory as its drive."""
        from tools.compiler_toolchain.compiler_profile import KvikdosDPMIMode

        spec = self.toolchain
        command = (
            str(self.kvikdos), f"--mount=c:{directory}/", f"--mount=e:{spec.toolchain_root}/", "--drive=c", "--cwd-dos=c:\\",
            *(["--dpmi=off"] if spec.kvikdos_dpmi_mode is KvikdosDPMIMode.OFF else []), "--prog=c:\\GEN.EXE", "c:\\GEN.EXE",
        )
        return _run_8616(command, directory, timeout)


def load_dos_profiles_8616(registry: pathlib.Path) -> tuple[DosProfile8616, ...]:
    """Return the registered DOS profiles with their emulator, or an empty tuple when the registry is unreadable."""
    from tools.compiler_toolchain.compiler_profile import load_compiler_profiles

    try:
        toolchains = load_compiler_profiles(registry)
    except ValueError:
        return ()
    return tuple(DosProfile8616(toolchain, toolchain.kvikdos_executable) for toolchain in toolchains if toolchain.kvikdos_executable is not None)


@dataclass(frozen=True, )
class EmittedRun8616:
    """What one built program showed: one result per input in each direction, or why nothing ran."""

    outcome: EmittedOutcome8616
    identity: BuildIdentity8616
    forward: tuple[int, ...]
    reverse: tuple[int, ...]
    reused: bool
    diagnostics: str
    commands: tuple[tuple[str, ...], ...]
    milliseconds: float


def execute_emitted_8616(
    emitted: str, binding: DriverBinding8616, profile: CompilerProfile8616, cache: pathlib.Path, *, timeout: int = 60,
) -> EmittedRun8616:
    """Build the unchanged emitted unit with its driver once per identity and run the compiled-in inputs both ways."""
    started = time.perf_counter()
    unavailable = profile.available()
    if unavailable is not None:
        # No driver is built without tools; the profile name still says which one was asked for.
        return EmittedRun8616(EmittedOutcome8616.UNAVAILABLE_TOOL, BuildIdentity8616.of(profile.name, emitted, ""), (), (), False, unavailable, (), 0.0)
    driver = driver_source_8616(binding, profile)
    identity = BuildIdentity8616.of(profile.identity(), emitted, driver)
    none = EmittedRun8616(EmittedOutcome8616.UNAVAILABLE_TOOL, identity, (), (), False, "", (), 0.0)
    directory = cache / identity.key()
    program = directory / profile.program_name
    receipt = directory / "program.sha256"
    reused = (
        program.is_file() and receipt.is_file()
        and receipt.read_bytes() == hashlib.sha256(program.read_bytes()).hexdigest().encode("ascii")
    )
    if reused:
        step = BuildStep8616((), 0, "", "", program)
    else:
        # An interrupted or failed build may leave an executable. Only a successful build earns a receipt.
        receipt.unlink(missing_ok=True)
        program.unlink(missing_ok=True)
        step = profile.build(_unit_8616(directory, emitted, driver), directory, timeout)
        if step.program is not None:
            receipt.write_bytes(hashlib.sha256(step.program.read_bytes()).hexdigest().encode("ascii"))
    if step.program is None:
        outcome = EmittedOutcome8616.COMPILE_REJECTED
        return dataclasses.replace(none, outcome=outcome, diagnostics=f"exit {step.exit_code}\n{step.stdout}{step.stderr}".strip(), commands=(step.command,))
    run = profile.run(directory, timeout)
    reports = _reports_8616(run.stdout)
    complete = len(reports["f"]) == len(reports["r"]) == len(binding.inputs or ({},)) and run.exit_code == 0 and not run.timed_out
    if not complete:
        return dataclasses.replace(
            none, outcome=EmittedOutcome8616.RUNTIME_FAILED, reused=reused, diagnostics=f"exit {run.exit_code}\n{run.stdout}{run.stderr}".strip(),
            commands=(step.command, run.command),
        )
    return EmittedRun8616(
        EmittedOutcome8616.AGREED, identity, reports["f"], reports["r"], reused, "", (step.command, run.command), (time.perf_counter() - started) * 1000.0,
    )


def _unit_8616(directory: pathlib.Path, emitted: str, driver: str) -> pathlib.Path:
    """Write the emitted unit followed by its driver into the build directory of its identity."""
    directory.mkdir(parents=True, exist_ok=True)
    unit = directory / "unit.c"
    unit.write_text(emitted.rstrip("\n") + driver, encoding="utf-8")
    return unit


def _reports_8616(stdout: str) -> dict[str, tuple[int, ...]]:
    """Return the driver's results per input in each direction, in report order."""
    found: dict[str, dict[int, int]] = {"f": {}, "r": {}}
    for line in stdout.splitlines():
        report = _REPORT_8616.match(line.strip())
        if report is not None:
            found[report[1]][int(report[2])] = int(report[3], 16)
    count = max(found["f"].keys() | found["r"].keys(), default=-1) + 1
    return {direction: tuple(values.get(index, -1) for index in range(count)) for direction, values in found.items()}


@dataclass(frozen=True, )
class EmittedVerdict8616:
    """The classified outcome of one emitted-C run against its reference."""

    outcome: EmittedOutcome8616
    expected: tuple[int, ...]
    observed: tuple[int, ...]
    first_input: int | None
    detail: str
    #: Registers of the reference the return does not carry: compared by nothing in this check.
    unobserved: tuple[str, ...] = ()


def judge_emitted_8616(run: EmittedRun8616, binding: DriverBinding8616, expected: Sequence[Mapping[str, int]]) -> EmittedVerdict8616:
    """Classify one run: a reference the ABI cannot show is refused, then a mismatch, a leak, or agreement."""
    unobserved = tuple(sorted({name for state in expected for name in binding.unobserved(state)}))
    if run.outcome is not EmittedOutcome8616.AGREED:
        return EmittedVerdict8616(run.outcome, (), (), None, run.diagnostics, unobserved)
    wanted = tuple(binding.observed(state) for state in expected)
    if len(wanted) != len(run.forward):
        return EmittedVerdict8616(EmittedOutcome8616.UNDEFINED_INPUT, wanted, (), None, f"{len(wanted)} reference states for {len(run.forward)} inputs", unobserved)
    differing = [index for index, (own, other) in enumerate(zip(run.forward, wanted, strict=True)) if own != other]
    if differing:
        first = differing[0]
        return EmittedVerdict8616(
            EmittedOutcome8616.MISMATCH, wanted, run.forward, first, f"input {first}: observed {run.forward[first]:#x}, reference {wanted[first]:#x}", unobserved,
        )
    leaked = [index for index, (own, other) in enumerate(zip(run.forward, run.reverse, strict=True)) if own != other]
    if leaked:
        return EmittedVerdict8616(
            EmittedOutcome8616.STATE_LEAKED, wanted, run.forward, leaked[0], f"input {leaked[0]}: {run.forward[leaked[0]]:#x} forward, {run.reverse[leaked[0]]:#x} in reverse",
            unobserved,
        )
    return EmittedVerdict8616(EmittedOutcome8616.AGREED, wanted, run.forward, None, "", unobserved)


def emitted_c_json_8616(verdict: EmittedVerdict8616, run: EmittedRun8616, profile: CompilerProfile8616) -> dict[str, object]:
    """Return the wire form of one emitted-C check: profile, identity, inputs, verdict and diagnostics."""
    return {
        "schema": "semantic-replay.emitted-c/1", "profile": profile.name, "identity": run.identity.key(), "reused": run.reused,
        "outcome": verdict.outcome.value, "expected": [f"{value:#x}" for value in verdict.expected], "observed": [f"{value:#x}" for value in verdict.observed],
        "first_input": verdict.first_input, "detail": verdict.detail, "milliseconds": round(run.milliseconds, 3), "commands": [list(command) for command in run.commands],
    }
