"""Layer: compiler tooling.
Responsibility: print :mod:`declared_entry_capture` arguments for one DOS MZ
executable from its compiler listing. The listing is optional sidecar evidence
used only for function bounds and names; it never supplies an entry state.
The code segment's position inside the load module is found as the only shift
under which every procedure's leading bytes sit at its listing offset. Call
fixups differ between listing and module, so only the bytes before the first
fixup of a procedure are compared.
"""

from __future__ import annotations

import argparse
import re
import struct
from dataclasses import dataclass
from pathlib import Path

_PROCEDURE = re.compile(r"^\s*(\S+)\s+PROC\s+(?:NEAR|FAR)\s*$")
_END_PROCEDURE = re.compile(r"^\s*(\S+)\s+ENDP\s*$")
_INSTRUCTION = re.compile(r"^\s*\*\*\*\s+([0-9a-fA-F]+)\s+((?:[0-9a-fA-F]{2}\s+)+)")
#: Leading bytes every procedure must contribute before its first call fixup.
_MINIMUM_PREFIX_BYTES = 4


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


def main(argv: list[str] | None = None) -> int:
    """Print the capture arguments of one executable; refuse an ambiguous segment shift."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("cod", type=Path)
    args = parser.parse_args(argv)
    try:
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
