"""Layer: compiler tooling.
Responsibility: print :mod:`declared_entry_capture` arguments for one DOS MZ
executable from its compiler listing or linker map. Both are optional sidecar
evidence used only for function bounds and names; they never supply an entry
state. The code segment's position inside the load module is found as the only
shift under which every procedure's leading bytes sit at its listing offset. Call
fixups differ between listing and module, so only the bytes before the first
fixup of a procedure are compared.

Without a listing, the linker map supplies the application module's extent and
its public symbols. A function's code then ends where direct-jump reachability
from its entry ends; any non-padding bytes between that end and the next symbol
are data the code reads by offset (a switch table), declared for the capture
as ``--data-span`` arguments.
"""

from __future__ import annotations

import argparse
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from inertia.frontend.x86_16.arch_86_16 import Arch86_16

_PROCEDURE = re.compile(r"^\s*(\S+)\s+PROC\s+(?:NEAR|FAR)\s*$")
_END_PROCEDURE = re.compile(r"^\s*(\S+)\s+ENDP\s*$")
_INSTRUCTION = re.compile(r"^\s*\*\*\*\s+([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{2}\s+)+)")
#: Leading bytes every procedure must contribute before its first call fixup.
_MINIMUM_PREFIX_BYTES = 4
#: Linker-map module record of the application's code (Borland and MSC layouts).
_MAP_MODULE = re.compile(r"^\s*([0-9A-Fa-f]{4}):([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]{4})\s+C=CODE\s+S=(\S+)\s+G=\S+\s+M=(\S+)")
#: Linker-map public symbol by value, with the compiler's optional ``idle`` marker.
_MAP_PUBLIC = re.compile(r"^\s*([0-9A-Fa-f]{4}):([0-9A-Fa-f]{4})\s+(?:idle\s+)?(\S+)\s*$")
#: Bytes a compiler leaves as alignment between a function and its data.
_PADDING_BYTES = frozenset({0x00, 0x90, 0xCC})


@dataclass(frozen=True)
class Procedure:
    """One procedure of the listing: name and byte extent relative to the code segment."""

    name: str
    start: int
    end: int
    leading_bytes: bytes


def read_procedures(cod: Path) -> tuple[Procedure, ...]:
    """Return the listing's procedures in order, each bounded by its ``ENDP``."""
    starts: list[tuple[str, int, list[int]]] = []
    ends: dict[str, int] = {}
    last: tuple[str, int] | None = None
    for line in cod.read_text(errors="replace").splitlines():
        match = _PROCEDURE.match(line)
        if match is not None:
            starts.append((match.group(1), -1, []))
            continue
        match = _END_PROCEDURE.match(line)
        if match is not None and last is not None and last[0] == match.group(1):
            ends[last[0]] = last[1]
            continue
        match = _INSTRUCTION.match(line)
        if match is None or not starts:
            continue
        offset = int(match.group(1), 16)
        size = len(match.group(2).split())
        name, start, leading = starts[-1]
        if start < 0:
            start = offset
        leading.extend(int(byte, 16) for byte in match.group(2).split())
        starts[-1] = (name, start, leading)
        last = (name, offset + size)
    procedures = []
    for name, start, leading in starts:
        end = ends.get(name, start)
        if start >= 0 and end > start:
            procedures.append(Procedure(name, start, end, bytes(leading)))
    return tuple(procedures)


def load_module(exe: Path) -> bytes:
    """Return the MZ load module: the file bytes after the header."""
    data = exe.read_bytes()
    if data[:2] != b"MZ" or len(data) < 0x40:
        raise ValueError(f"not a DOS MZ executable: {exe}")
    header_paragraphs = struct.unpack_from("<H", data, 0x08)[0]
    return data[header_paragraphs * 16:]


def code_segment_shift(module: bytes, procedures: tuple[Procedure, ...]) -> int:
    """Return the only shift placing every procedure's leading bytes at its listing offset."""
    def consistent(shift: int) -> bool:
        """Check that each procedure contributes its minimum prefix at ``offset + shift``."""
        for procedure in procedures:
            base = procedure.start + shift
            size = 0
            while size < len(procedure.leading_bytes) and base + size < len(module) \
                    and module[base + size] == procedure.leading_bytes[size]:
                size += 1
            if size < _MINIMUM_PREFIX_BYTES:
                return False
        return True

    first = procedures[0]
    needle = first.leading_bytes[:_MINIMUM_PREFIX_BYTES]
    shifts = sorted({
        hit - first.start
        for hit in range(len(module) - len(needle))
        if module[hit:hit + len(needle)] == needle
    })
    shifts = [shift for shift in shifts if consistent(shift)]
    if len(shifts) != 1:
        raise ValueError(
            f"the code segment shift is not unique: {[hex(shift) for shift in shifts]}",
        )
    return shifts[0]


def capture_arguments(procedures: tuple[Procedure, ...], shift: int) -> tuple[str, ...]:
    """Return the ``--main`` and ``--callee`` extent arguments for the capture plan."""
    arguments: list[str] = []
    for procedure in procedures:
        extent = f"{procedure.start + shift:#x}:{procedure.end + shift:#x}"
        if procedure.name == "_main":
            arguments.append(f"--main main:{extent}")
        else:
            arguments.append(f"--callee callee_{procedure.start + shift:x}:{extent}")
    return tuple(arguments)


@dataclass(frozen=True)
class MapFunction:
    """One public symbol of the application module with its code extent in the module."""

    name: str
    start: int
    end: int
    limit: int


def read_map_functions(map_path: Path) -> tuple[MapFunction, ...]:
    """Return the application module's code symbols bounded by the module and each other."""
    lines = map_path.read_text(errors="replace").splitlines()
    modules = [(int(match.group(1), 16), int(match.group(2), 16), int(match.group(3), 16), match.group(5))
               for match in (_MAP_MODULE.match(line) for line in lines) if match is not None]
    # Only a module in the map's first code segment sits at its own offsets.
    modules = [module for module in modules if module[0] == 0]
    publics: dict[str, int] = {}
    by_value = False
    for line in lines:
        if "Publics by Value" in line:
            by_value = True
            continue
        match = _MAP_PUBLIC.match(line) if by_value else None
        if match is not None and int(match.group(1), 16) == 0:
            publics[match.group(3)] = int(match.group(2), 16)
    if "_MAIN" not in publics:
        raise ValueError("the map has no _MAIN public")
    main = publics["_MAIN"]
    owners = [(offset, length, name) for _segment, offset, length, name in modules
              if offset <= main < offset + length]
    if len(owners) != 1:
        raise ValueError("the map does not name one code module holding _MAIN")
    base, length, _name = owners[0]
    limit = base + length
    starts = sorted({offset for offset in publics.values() if base <= offset < limit})
    functions = []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else limit
        symbol = next(name for name, offset in publics.items() if offset == start)
        functions.append(MapFunction(symbol, start, end, limit))
    return tuple(functions)


def _branch_target(instruction: object) -> int | None:
    """Return the direct near target of a call or jump, else ``None``."""
    mnemonic = instruction.mnemonic.lower()
    if not (mnemonic in ("call", "jmp") or mnemonic.startswith(("j", "loop"))):
        return None
    operand = instruction.operands[0] if instruction.operands else None
    return operand.imm if operand is not None and operand.type == 2 else None


#: Terminals after which no linear successor exists; the walk resumes elsewhere.
_TERMINALS = frozenset({"ret", "retf", "iret", "ljmp", "hlt"})


def _queue_successors(
    instruction: object, address: int, start: int, limit: int,
    pending: list[int], calls: set[int],
) -> None:
    """Queue what one instruction reaches: its direct target and its linear successor.

    A near call records its callee and continues; a jump must stay inside the
    function; an indirect dispatch reaches nothing this walk can decode.
    """
    mnemonic = instruction.mnemonic.lower()
    target = _branch_target(instruction)
    if mnemonic == "call":
        if target is not None:
            calls.add(target)
        pending.append(address + instruction.size)
        return
    if target is not None:
        if not start <= target < limit:
            raise ValueError(f"a branch at {address:#x} leaves the function")
        pending.append(target)
    if mnemonic != "jmp" and mnemonic not in _TERMINALS:
        pending.append(address + instruction.size)


def direct_reachability(module: bytes, start: int, limit: int) -> tuple[int, tuple[int, ...]]:
    """Return the code end direct jumps reach from ``start`` and the near calls it makes."""
    decoder = Arch86_16().capstone
    pending = [start]
    seen: set[int] = set()
    calls: set[int] = set()
    code_end = start
    while pending:
        address = pending.pop()
        if address in seen or not start <= address < limit:
            continue
        seen.add(address)
        instruction = next(decoder.disasm(module[address:limit], address, count=1), None)
        if instruction is None:
            raise ValueError(f"cannot decode the function at {start:#x}")
        code_end = max(code_end, address + instruction.size)
        _queue_successors(instruction, address, start, limit, pending, calls)
    return code_end, tuple(sorted(calls))


def map_capture_arguments(module: bytes, functions: tuple[MapFunction, ...]) -> tuple[str, ...]:
    """Return ``--main``, ``--callee`` and ``--data-span`` arguments for a mapped executable.

    Only the functions ``_MAIN`` reaches through near calls are captured: an
    entry the program never executes has no state to observe.
    """
    by_start = {function.start: function for function in functions}
    if "_MAIN" not in {function.name for function in functions}:
        raise ValueError("the map has no _MAIN function")
    entry = next(function for function in functions if function.name == "_MAIN")
    pending = [entry]
    selected: list[MapFunction] = []
    calls_of: dict[int, tuple[int, ...]] = {}
    while pending:
        function = pending.pop()
        if function in selected:
            continue
        selected.append(function)
        code_end, calls = direct_reachability(module, function.start, function.end)
        if code_end > function.end:
            raise ValueError(f"the code of {function.name} runs into the next symbol")
        calls_of[function.start] = calls
        pending.extend(by_start[target] for target in calls if target in by_start)
    arguments: list[str] = []
    spans: list[str] = []
    for function in selected:
        code_end, _calls = direct_reachability(module, function.start, function.end)
        phase = "main" if function is entry else f"callee_{function.start:x}"
        arguments.append(f"--{phase.split('_')[0]} {phase}:{function.start:#x}:{code_end:#x}")
        data = module[code_end:function.end]
        if data.strip(bytes(_PADDING_BYTES)):
            spans.append(f"{phase}:{code_end:#x}:{len(data)}")
    # A caller re-derives each callee's dispatch under its own state, so every
    # table is declared for main as well.
    for span in spans:
        arguments.append(f"--data-span {span}")
        if not span.startswith("main:"):
            arguments.append(f"--data-span main:{span.split(':', 1)[1]}")
    return tuple(arguments)


def main(argv: list[str] | None = None) -> int:
    """Print the capture arguments of one executable; refuse an ambiguous segment shift."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("cod", nargs="?", type=Path, help="compiler listing with PROC boundaries")
    inputs.add_argument("--map", type=Path, help="linker map with the application module's publics")
    args = parser.parse_args(argv)
    try:
        if args.map is not None:
            functions = read_map_functions(args.map)
            print(f"# linker map; {len(functions)} application functions")
            print(" ".join(map_capture_arguments(load_module(args.exe), functions)))
            return 0
        procedures = read_procedures(args.cod)
        if not procedures or not any(procedure.name == "_main" for procedure in procedures):
            raise ValueError("the listing has no _main procedure")
        shift = code_segment_shift(load_module(args.exe), procedures)
    except ValueError as error:
        parser.error(str(error))
    print(f"# code segment shift {shift:#x}; {len(procedures)} procedures")
    print(" ".join(capture_arguments(procedures, shift)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
