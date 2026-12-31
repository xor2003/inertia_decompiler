"""Layer: compiler tooling.
Responsibility: turn live real-mode entry captures of one DOS MZ executable
(loader entry, ``main`` entry, callee entries) into an authenticated
``inertia.real16_declared_input.v1`` document for the declared decompile lane.
A capture is taken with a generated GDB script against a debug DOSBox build;
every number in the document is read from the captured state and authenticated
by the declared-input owners before it is written. Nothing is synthesized:
a missing phase, a changed image byte or a broken near-return chain refuses.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from inertia.frontend.x86_16.declared_function_entry import DeclaredFunctionEntrySpec8616

DEFAULT_DOSBOX = Path("/home/xor/dosbox-staging/build/debug-linux/dosbox")
DEFAULT_GDB = Path("/usr/bin/gdb")
_CAPTURE_SCHEMA = "inertia.real16_entry_capture.v1"
_INPUT_SCHEMA = "inertia.real16_declared_input.v1"
_GUEST_MEMORY_BYTES = 0x100000
#: GDB stops at the top of the decode loop, before the instruction executes.
_DECODE_LOOP_LOCATION = "core_normal.cpp:137"
_LOADER_LOCATION = "dos_execute.cpp:549"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_offset(text: str) -> int:
    """Parse one module offset written in decimal or ``0x`` hexadecimal."""
    try:
        value = int(text, 0)
    except ValueError as error:
        raise ValueError(f"module offset must be an integer: {text!r}") from error
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"module offset must be a 16-bit value: {text!r}")
    return value


@dataclass(frozen=True)
class EntryExtent:
    """One declared function entry: its capture phase and module byte extent."""

    phase: str
    offset: int
    end: int

    @classmethod
    def parse(cls, text: str) -> EntryExtent:
        """Parse ``phase:offset:end``; the extent must be non-empty and ordered."""
        parts = text.split(":")
        if len(parts) != 3 or not parts[0]:
            raise ValueError(f"entry extent must be phase:offset:end, got {text!r}")
        extent = cls(parts[0], _parse_offset(parts[1]), _parse_offset(parts[2]))
        if extent.offset >= extent.end:
            raise ValueError(f"entry extent must be non-empty: {text!r}")
        return extent


@dataclass(frozen=True)
class DataSpan:
    """One observed data window an entry reads from its code segment.

    A switch dispatch reads CS-relative table words the source image shows as
    non-instruction bytes; the declared seed starts with unknown memory, so
    such a window is declared explicitly from the authenticated capture.
    """

    phase: str
    offset: int
    size: int

    @classmethod
    def parse(cls, text: str) -> DataSpan:
        """Parse ``phase:offset:size``; the window must be a non-empty 16-bit range."""
        parts = text.split(":")
        if len(parts) != 3 or not parts[0]:
            raise ValueError(f"data span must be phase:offset:size, got {text!r}")
        offset, size = _parse_offset(parts[1]), _parse_offset(parts[2])
        if size == 0 or offset + size > 0x10000:
            raise ValueError(f"data span must be a non-empty 16-bit range: {text!r}")
        return cls(parts[0], offset, size)


@dataclass(frozen=True)
class CapturePlan:
    """Everything the capture and the build need for one executable."""

    exe: Path
    capture_dir: Path
    target_stem: str
    main: EntryExtent
    callees: tuple[EntryExtent, ...]
    data_spans: tuple[DataSpan, ...] = ()
    dosbox: Path = DEFAULT_DOSBOX
    gdb: Path = DEFAULT_GDB
    callee_visits: int = 1
    observe_switch_tables: bool = False
    observe_ds_reads: bool = False

    def __post_init__(self) -> None:
        """Keep ordinals unambiguous across calls to distinct callees."""
        if self.callee_visits < 1 or (self.callee_visits > 1 and len(self.callees) != 1):
            raise ValueError("positive visit count required, repeated visits require exactly one callee")

    @property
    def config_path(self) -> Path:
        """Return the DOSBox configuration used for the capture run."""
        return self.capture_dir / "capture.conf"

    @property
    def script_path(self) -> Path:
        """Return the generated GDB script."""
        return self.capture_dir / "capture.gdb"

    @property
    def identities_path(self) -> Path:
        """Return the recorded identities of every capture input."""
        return self.capture_dir / "identities.json"

    @property
    def output_path(self) -> Path:
        """Return the declared-input document written by :func:`build_declared_input`."""
        return self.capture_dir / f"declared-{self.target_stem.lower()}.json"


def _visit_phase(phase: str, visit: int) -> str:
    """Preserve historical paths for the first stop."""
    return phase if visit == 1 else f"{phase}-{visit}"


def verify_capture_sequence(plan: CapturePlan) -> None:
    """Reject missing, reordered or mixed-run records before building a repeated capture."""
    if plan.callee_visits == 1:
        return
    callee, = plan.callees
    phases = [_visit_phase(callee.phase, i) for i in range(1, plan.callee_visits + 1)]
    run: str | None = None
    for name in ("initial", plan.main.phase, *phases):
        record = json.loads((plan.capture_dir / name / "capture.json").read_text())
        if name == "initial":
            run = record.get("run")
        if not isinstance(run, str) or not run or record.get("run") != run or record.get("phase") != name:
            raise ValueError(f"invalid capture sequence at {name}")


def capture_identities(plan: CapturePlan) -> dict[str, str]:
    """Hash every explicit capture input and name the guest target."""
    if not plan.config_path.is_file():
        raise ValueError(f"capture configuration is missing: {plan.config_path}")
    identities = {
        name: _sha256(path.read_bytes())
        for name, path in (
            ("source", plan.exe),
            ("native_exe", plan.dosbox),
            ("gdb", plan.gdb),
            ("config", plan.config_path),
        )
    }
    identities["target_stem"] = plan.target_stem
    return identities


def write_capture_config(plan: CapturePlan, mount_dir: Path) -> Path:
    """Write a headless fixed-cycle DOSBox configuration that runs the target once."""
    plan.capture_dir.mkdir(parents=True, exist_ok=True)
    plan.config_path.write_text(
        "[sdl]\nfullscreen=false\n[dosbox]\nmemsize=16\n[cpu]\ncore=normal\n"
        "cputype=386\ncycles=fixed 10000\n[mixer]\nnosound=true\n[autoexec]\n"
        f"mount c {mount_dir}\nc:\n{plan.target_stem}.EXE\nexit\n"
    )
    return plan.config_path


def capture_script(plan: CapturePlan, identities: dict[str, str]) -> str:
    """Return the GDB script taking one snapshot per phase in a single guest run.

    Phases: ``initial`` at the loader entry, ``main`` at ``main``'s first
    instruction through a restored ``int 3`` probe, then the requested entries of
    each callee through an address condition. A snapshot is taken before the
    entry instruction executes; the probe byte is restored first.
    """
    settings = json.dumps(
        {
            "target": plan.target_stem,
            "output": str(plan.capture_dir.resolve()),
            "identities": identities,
            "main_offset": plan.main.offset,
            "visits": plan.callee_visits,
            "callee_offsets": [callee.offset for callee in plan.callees],
        }
    )
    return f'''set pagination off
set confirm off
python
import gdb, hashlib, json, pathlib, uuid
run_id = uuid.uuid4().hex
original_holder = [b""]
settings = json.loads({settings!r})
remaining = [len(settings["callee_offsets"])]
def note(name, text):
    with open(settings["output"] + "/" + name, "a") as fh:
        fh.write(text + "\\n")
def number(expression):
    return int(gdb.parse_and_eval(expression))
class Entry(gdb.Breakpoint):
    def __init__(self, coordinates, phase):
        super().__init__("{_DECODE_LOOP_LOCATION}", internal=False)
        self.phase = phase
        self.visit = 1
        self.base_phase = phase
        self.coordinates = coordinates
        self.condition = None
        if phase.startswith("callee_"):
            expected = (coordinates["cs"] << 4) + coordinates["ip"]
            self.condition = "core.cseip == %d && Segs.val[1] == %d" % (expected, coordinates["cs"])
    def snapshot(self):
        output = pathlib.Path(settings["output"]) / self.phase
        output.mkdir(exist_ok=True)
        lazy_before = number("lflags.type")
        memory = bytes(gdb.selected_inferior().read_memory(number("MemBase"), 0x100000))
        registers = {{name: number("cpu_regs.regs[%d].dword[0]" % index)
                     for index, name in enumerate(("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"))}}
        registers["eflags"] = number("cpu_regs.flags")
        segments = {{name: number("Segs.val[%d]" % index)
                    for index, name in enumerate(("es", "cs", "ss", "ds", "fs", "gs"))}}
        record = {{"run": run_id, "phase": self.phase, "schema": "{_CAPTURE_SCHEMA}", "identities": settings["identities"],
                  "memory_sha256": hashlib.sha256(memory).hexdigest(), "registers": registers,
                  "segments": segments, "eip": number("cpu_regs.ip.dword[0]"),
                  "lazy_flags_type": number("lflags.type"), "loader": self.coordinates}}
        (output / "memory.bin").write_bytes(memory)
        (output / "capture.json").write_text(json.dumps(record, indent=2) + "\\n")
        (output / "capture-abi.json").write_text(json.dumps({{"lazy_flags_before": lazy_before, "flags_materialized": False, "phase": self.phase}}, indent=2))
        return output
    def stop(self):
        try:
            coordinates = self.coordinates
            expected = (coordinates["cs"] << 4) + coordinates["ip"]
            cseip = number("core.cseip")
            seg1 = number("Segs.val[1]")
            if self.phase == "initial":
                if cseip != expected or seg1 != coordinates["cs"] or number("cpu_regs.ip.dword[0]") != coordinates["ip"]:
                    return False
                self.enabled = False
                out = self.snapshot()
                nxt = dict(coordinates)
                nxt["ip"] = settings["main_offset"]
                address = number("MemBase") + (nxt["cs"] << 4) + nxt["ip"]
                original = bytes(gdb.selected_inferior().read_memory(address, 1))
                gdb.selected_inferior().write_memory(address, b"\\xcc")
                (out / "breakpoint-instrumentation.json").write_text(json.dumps({{"module_offset": settings["main_offset"], "original_byte": original.hex(), "patched_byte": "cc", "restored_before_main_snapshot": True}}, indent=2))
                note("chain-trace.txt", "initial ok; main Entry ip=%x" % nxt["ip"])
                original_holder[0] = original
                Entry(nxt, "main")
                return False
            if self.phase == "main":
                if seg1 != coordinates["cs"] or cseip not in (expected, expected + 1):
                    return False
                inferior = gdb.selected_inferior()
                actual = bytes(inferior.read_memory(number("MemBase") + expected, 1))
                if actual != b"\\xcc":
                    return False
                inferior.write_memory(number("MemBase") + expected, original_holder[0])
                self.snapshot()
                self.enabled = False
                note("chain-trace.txt", "main captured eip=%x" % number("cpu_regs.ip.dword[0]"))
                for offset in settings["callee_offsets"]:
                    Entry(dict(coordinates, ip=offset), "callee_%x" % offset)
                return False
            if cseip != expected or seg1 != coordinates["cs"]:
                return False
            self.snapshot()
            note("chain-trace.txt", "%s captured eip=%x" % (self.phase, number("cpu_regs.ip.dword[0]")))
            if self.visit < settings["visits"]:
                self.visit += 1
                self.phase = "%s-%d" % (self.base_phase, self.visit)
                return False
            self.enabled = False
            remaining[0] -= 1
            if remaining[0] <= 0:
                gdb.execute("quit")
            return False
        except Exception as exc:
            note("chain-trace.txt", "EXC %r" % (exc,))
            return False
class Loader(gdb.Breakpoint):
    def stop(self):
        coordinates = {{name: number(expression) for name, expression in
                       (("load_segment", "loadseg"), ("cs", "(csip >> 16)"), ("ip", "(csip & 65535)"),
                        ("ss", "(sssp >> 16)"), ("sp", "(sssp & 65535)"))}}
        self.enabled = False
        note("chain-trace.txt", "loader %r" % (coordinates,))
        Entry(coordinates, "initial")
        return False
loader_stop = Loader("{_LOADER_LOCATION}", internal=False)
loader_stop.enabled = False
class ExecuteStart(gdb.Breakpoint):
    def stop(self):
        name = gdb.parse_and_eval("name").string()
        if name.replace("/", chr(92)).split(chr(92))[-1].upper() == settings["target"] + ".EXE":
            loader_stop.enabled = True
            self.enabled = False
        return False
ExecuteStart("DOS_Execute", internal=False)
end
run
'''


def write_capture_script(plan: CapturePlan) -> Path:
    """Write the capture identities and the GDB script; return the script path."""
    identities = capture_identities(plan)
    plan.capture_dir.mkdir(parents=True, exist_ok=True)
    plan.identities_path.write_text(json.dumps(identities, indent=2) + "\n")
    plan.script_path.write_text(capture_script(plan, identities))
    return plan.script_path


def _near_call_instruction_length_8616(module: bytes, return_ip: int) -> int | None:
    """Return the length of the near CALL that ends at ``return_ip``, or ``None``.

    A direct ``E8 rel16`` is recognized by its target; an indirect near call
    is the unprefixed ``FF /2`` form whose ModRM implies exactly the bytes
    in front of the return address (register, ``[bp+d8]``, ``[+d16]`` forms).
    The target of an indirect call is not in the bytes: the captured state
    itself is the witness that this entry was reached under that return.
    Anything else, including prefixed or longer forms, refuses.
    """
    for length in (2, 3, 4):
        opcode = return_ip - length
        if opcode < 0 or module[opcode] != 0xFF or module[opcode + 1] >> 3 & 7 != 2:
            continue
        modrm = module[opcode + 1]
        mode, rm = modrm >> 6, modrm & 7
        implied = {0: 4 if rm == 6 else 2, 1: 3, 2: 4, 3: 2}[mode]
        if implied == length:
            return length
    return None


def _require_near_call_return_8616(module: bytes, return_ip: int, extent: EntryExtent) -> None:
    """Require the captured return address to sit right behind a near CALL to the entry."""
    if 3 <= return_ip <= len(module) and module[return_ip - 3] == 0xE8:
        displacement = int.from_bytes(module[return_ip - 2:return_ip], "little", signed=True)
        if (return_ip + displacement) & 0xFFFF != extent.offset:
            raise ValueError(f"capture {extent.phase} return CALL does not target the entry")
        return
    if _near_call_instruction_length_8616(module, return_ip) is None:
        raise ValueError(f"capture {extent.phase} return address does not follow a near CALL")


def _load_capture(capture_dir: Path, phase: str, identities: dict[str, str]) -> tuple[dict[str, object], bytes]:
    """Return one phase's record and guest memory after authenticating both."""
    record = json.loads((capture_dir / phase / "capture.json").read_text())
    memory = (capture_dir / phase / "memory.bin").read_bytes()
    if record["identities"] != identities:
        raise ValueError(f"capture {phase} was taken under different input identities")
    if len(memory) != _GUEST_MEMORY_BYTES or _sha256(memory) != record["memory_sha256"]:
        raise ValueError(f"capture {phase} memory does not match its record")
    return record, memory


def _capture_word(record: dict[str, object], group: str, field: str, bits: int = 16) -> int:
    """Read an unsigned capture field without coercing malformed values."""
    fields = record.get(group)
    value = fields.get(field) if isinstance(fields, dict) else None
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"expected unsigned {bits}-bit capture field {group}.{field}")
    return value


def _entry_registers(record: dict[str, object]) -> dict[str, int]:
    """Project the captured general and segment registers as 16-bit constraints."""
    registers = {name: _capture_word(record, "registers", "e" + name, 32) & 0xFFFF for name in ("ax", "bx", "cx", "dx", "sp", "bp", "si", "di")}
    registers.update({name: _capture_word(record, "segments", name) for name in ("ss", "ds", "es", "fs", "gs")})
    return registers


def _require_restored_probe(plan: CapturePlan, module: bytes, main_memory: bytes, base: int) -> None:
    """Require the main probe byte to be the executable's and restored before the snapshot."""
    instrumentation = json.loads((plan.capture_dir / "initial/breakpoint-instrumentation.json").read_text())
    offset = plan.main.offset
    expected = module[offset:offset + 1]
    if instrumentation["original_byte"] != expected.hex():
        raise ValueError("the main probe byte does not match the executable image")
    if main_memory[base + offset:base + offset + 1] != expected:
        raise ValueError("the main probe byte was not restored before the snapshot")


def _program_environment(plan: CapturePlan, source: bytes, identities: dict[str, str]) -> dict[str, object]:
    """Turn the loader-entry capture into the initialized-program environment."""
    from tools.compiler_toolchain.capture_real16_entry import convert_capture

    initial, initial_memory = _load_capture(plan.capture_dir, "initial", identities)
    program = convert_capture(source, initial, initial_memory, identities)
    vector = initial_memory[0x21 * 4:0x21 * 4 + 4]
    environment = program["environment"]
    if not isinstance(environment, dict):
        raise ValueError("invalid capture environment")
    environment["dos_vectors"] = {
        "dos_entry": {
            "segment": int.from_bytes(vector[2:], "little"),
            "offset": int.from_bytes(vector[:2], "little"),
        }
    }
    return program


def _loaded_module(source: bytes, program: dict[str, object]) -> tuple[bytes, int, str]:
    """Return the relocated module, its linear base and the environment digest."""
    from tools.dosunit.catalog.real16_declared_input import (
        declared_environment_digest_8616,
        mz_invocation_source_8616,
    )
    from tools.dosunit.reporting.real16_program_manifest import parse_program_manifest
    from tools.dosunit.runtime.real16_program_boot import program_from_mz_bytes

    boot = program_from_mz_bytes(source, parse_program_manifest(program).environment)
    module = mz_invocation_source_8616(source, boot.image.load_segment).module
    digest = declared_environment_digest_8616(boot.environment)
    if not isinstance(module, bytes) or not isinstance(digest, str):
        raise ValueError("unavailable relocated module or environment digest")
    return module, boot.image.load_segment << 4, digest


def _entry_spec(
    plan: CapturePlan, source: bytes, module: bytes, base: int, environment_digest: str,
    identities: dict[str, str], extent: EntryExtent, *, arguments: bool, code_segment: int, visit: int = 1,
) -> DeclaredFunctionEntrySpec8616:
    """Authenticate one entry capture and bind it to its exact image bytes.

    The captured state must stop at the entry with the main capture's code
    segment, the entry's image bytes must equal the executable's, and the
    near-return word on the stack must sit behind a near CALL to the entry.
    Callees also declare the six argument bytes above the return word.
    """
    from inertia.frontend.x86_16.declared_function_entry import (
        DeclaredEntryMemory8616,
        DeclaredEntryReturn8616,
        DeclaredEntryReturnKind8616,
        DeclaredFunctionEntrySpec8616,
    )

    record, memory = _load_capture(plan.capture_dir, _visit_phase(extent.phase, visit), identities)
    if _capture_word(record, "segments", "cs") != code_segment or record["eip"] != extent.offset:
        raise ValueError(f"capture {extent.phase} did not stop at its entry")
    start, end = base + extent.offset, base + extent.end
    if memory[start:end] != module[extent.offset:extent.end]:
        raise ValueError(f"capture {extent.phase} image bytes differ from the executable")
    registers = _entry_registers(record)
    stack = (registers["ss"] << 4) + registers["sp"]
    return_word = memory[stack:stack + 2]
    return_ip = int.from_bytes(return_word, "little")
    _require_near_call_return_8616(module, return_ip, extent)
    declared_memory = [DeclaredEntryMemory8616(stack, return_word)]
    if arguments:
        declared_memory.append(DeclaredEntryMemory8616(stack + 2, memory[stack + 2:stack + 8]))
    for span in plan.data_spans:
        # Embedded tables are explicit read premises. The full extent
        # already matched the relocated module above. Keep a window
        # wholly inside or outside so its write policy is unambiguous.
        if span.phase != extent.phase:
            continue
        span_start, span_end = base + span.offset, base + span.offset + span.size
        if start < span_end and span_start < end and not (start <= span_start and span_end <= end):
            raise ValueError(
                f"data span {span.phase}:{span.offset:#x}:{span.size} straddles the native extent")
        for item in declared_memory:
            payload = item.data
            if not isinstance(payload, bytes):
                raise ValueError("invalid declared memory payload")
            if item.address < span_end and span_start < item.address + len(payload):
                raise ValueError(f"data span {span.phase}:{span.offset:#x}:{span.size} overlaps declared memory")
        declared_memory.append(DeclaredEntryMemory8616(span_start, memory[span_start:span_end]))
    return DeclaredFunctionEntrySpec8616(
        version=1,
        source_sha256=_sha256(source),
        relocated_sha256=_sha256(module),
        load_segment=base >> 4,
        entry_segment=code_segment,
        entry_offset=extent.offset,
        range_start=start,
        range_end=end,
        native_sha256=_sha256(memory[start:end]),
        environment_sha256=environment_digest,
        use_environment_memory=False,
        registers=tuple(sorted(registers.items())),
        memory=tuple(declared_memory),
        return_boundary=DeclaredEntryReturn8616(DeclaredEntryReturnKind8616.NEAR, code_segment, return_ip),
    )


def guarded_table_spans(plan: CapturePlan, module: bytes, base: int, selector: int) -> tuple[DataSpan, ...]:
    """Locate CS tables for observation without using executable bytes as entry memory.

    The capture converter currently requires module-relative entry offsets.
    Only a matching CS base can supply those offsets to the native decoder.
    """
    from inertia.cli.project_loading import _build_project_from_bytes
    from inertia.frontend.x86_16.frontend_switch_inventory import collect_switch_inventory_8616

    if selector << 4 != base:
        return ()
    project = _build_project_from_bytes(module, base_addr=base, entry_point=base + plan.main.offset)
    spans: list[DataSpan] = []
    for extent in (plan.main, *plan.callees):
        start, end = base + extent.offset, base + extent.end
        inventory = collect_switch_inventory_8616(
            project, entry=start, region_start=start, region_end=end, selector=selector,
        )
        table = inventory.table_addr
        size = len(inventory.words) * 2
        if inventory.failure is not None or table is None or not start <= table < table + size <= end:
            continue
        for phase in (plan.main.phase, extent.phase):
            span = DataSpan(phase, table - base, size)
            if span not in spans and span not in plan.data_spans:
                spans.append(span)
    return tuple(spans)


def build_declared_input(plan: CapturePlan) -> Path:
    """Write the one planned declaration for single-stop callers."""
    if plan.callee_visits != 1:
        raise ValueError("repeated visits require build_declared_inputs")
    return build_declared_inputs(plan)[0]


def build_declared_inputs(plan: CapturePlan) -> tuple[Path, ...]:
    """Authenticate the captured phases and write the declared-input document.

    The loader entry becomes the initialized-program environment; ``main``
    and every callee become conditional function entries bound to the exact
    executable bytes, their captured registers, the near-return word on the
    stack and (for callees) the argument window. The finished document is
    re-read through the declared-input owner.
    """
    from tools.dosunit.catalog.real16_declared_input import read_declared_real16_input_8616

    verify_capture_sequence(plan)
    source = plan.exe.read_bytes()
    identities = json.loads(plan.identities_path.read_text())
    if identities["source"] != _sha256(source):
        raise ValueError("the executable changed since the capture was planned")
    program = _program_environment(plan, source, identities)
    module, base, environment_digest = _loaded_module(source, program)
    main_record, main_memory = _load_capture(plan.capture_dir, plan.main.phase, identities)
    initial = json.loads((plan.capture_dir / "initial/capture.json").read_text())
    if _capture_word(main_record, "loader", "load_segment") != _capture_word(initial, "loader", "load_segment"):
        raise ValueError("main was captured under a different load segment")
    code_segment = _capture_word(initial, "segments", "cs")
    if _capture_word(main_record, "segments", "cs") != code_segment or main_record["eip"] != plan.main.offset:
        raise ValueError("the main capture did not stop at main's entry")
    _require_restored_probe(plan, module, main_memory, base)
    if plan.observe_switch_tables:
        tables = guarded_table_spans(plan, module, base, code_segment)
        plan = replace(plan, data_spans=(*tables, *plan.data_spans))
    common = (plan, source, module, base, environment_digest, identities)
    main_spec = _entry_spec(*common, plan.main, arguments=False, code_segment=code_segment)
    outputs: list[Path] = []
    for visit in range(1, plan.callee_visits + 1):
        callee_specs = [
            _entry_spec(*common, callee, arguments=True, code_segment=code_segment, visit=visit)
            for callee in plan.callees
        ]
        document: dict[str, object] = {
            "schema": _INPUT_SCHEMA,
            "source_sha256": _sha256(source),
            "program": program,
            "services": [],
            "function_entries": [main_spec.to_dict()] + [callee.to_dict() for callee in callee_specs],
        }
        if plan.observe_ds_reads and visit == 1:
            from tools.compiler_toolchain.declared_data_reads import observe_main_data

            main_spec = observe_main_data(
                plan.exe, source, document, main_spec, callee_specs, main_memory, len(module),
                _capture_word(main_record, "segments", "ds"),
            )
            document["function_entries"] = [main_spec.to_dict()] + [callee.to_dict() for callee in callee_specs]
        output = plan.output_path.with_stem(_visit_phase(plan.output_path.stem, visit))
        output.write_text(json.dumps(document, indent=2) + "\n")
        read_declared_real16_input_8616(output, source)
        outputs.append(output)
    return tuple(outputs)


def _plan_from_args(args: argparse.Namespace) -> CapturePlan:
    callees = tuple(EntryExtent.parse(text) for text in args.callee)
    return CapturePlan(
        exe=args.exe.resolve(strict=True),
        capture_dir=args.capture_dir,
        target_stem=args.target_stem,
        main=EntryExtent.parse(args.main),
        callees=callees,
        data_spans=tuple(DataSpan.parse(text) for text in args.data_span),
        dosbox=args.dosbox,
        gdb=args.gdb,
        callee_visits=args.callee_visits,
        observe_switch_tables=args.command == "build" and args.observe_switch_tables,
        observe_ds_reads=args.command == "build" and args.observe_ds_reads,
    )


def main(argv: list[str] | None = None) -> int:
    """Write the capture script, or build the declared input from a finished capture."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    script = commands.add_parser("script", help="write capture.conf, identities.json and capture.gdb")
    build = commands.add_parser("build", help="authenticate captures and write the declared input")
    for command in (script, build):
        command.add_argument("--exe", type=Path, required=True, help="the DOS MZ executable to capture")
        command.add_argument("--capture-dir", type=Path, required=True)
        command.add_argument("--target-stem", required=True, help="DOS executable stem, e.g. SIMPLE")
        command.add_argument("--main", required=True, help="phase-less extent phase:offset:end of main, e.g. main:0xfa:0x193")
        command.add_argument("--callee", action="append", default=[], help="callee extent phase:offset:end; repeatable")
        command.add_argument("--data-span", action="append", default=[], dest="data_span",
                             help="observed data window phase:offset:size an entry reads from its code "
                                  "segment (e.g. a switch table); repeatable")
        command.add_argument("--callee-visits", type=int, default=1,
                             help="record successive calls to one callee and emit one declaration per visit")
        command.add_argument("--dosbox", type=Path, default=DEFAULT_DOSBOX)
        command.add_argument("--gdb", type=Path, default=DEFAULT_GDB)
    build.add_argument("--observe-ds-reads", action="store_true",
                       help="retain captured main DS bytes selected by two matching native call-path replays")
    build.add_argument("--observe-switch-tables", action="store_true",
                       help="observe guarded inline CS tables in authenticated main and callee captures")
    script.add_argument("--mount-dir", type=Path, required=True, help="guest directory mounted as C:")
    args = parser.parse_args(argv)
    plan = _plan_from_args(args)
    if plan.main.phase != "main":
        parser.error("the main extent phase must be 'main': the capture writes that directory")
    phases = [plan.main.phase] + [callee.phase for callee in plan.callees]
    if len(set(phases)) != len(phases):
        parser.error("capture phases must be unique")
    for callee in plan.callees:
        if not callee.phase.startswith("callee_"):
            parser.error(f"callee phase must start with 'callee_': {callee.phase}")
        if callee.phase != f"callee_{callee.offset:x}":
            parser.error(f"callee phase must be callee_<offset in hex>: {callee.phase}")
    if args.command == "script":
        write_capture_config(plan, args.mount_dir)
        print(write_capture_script(plan))
        return 0
    for output in build_declared_inputs(plan):
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
