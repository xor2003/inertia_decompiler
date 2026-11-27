"""Layer: compiler tooling tests.
Responsibility: a linker map alone bounds the captured functions and their data spans.
"""
from pathlib import Path

from tools.compiler_toolchain.declared_entry_extents import (
    map_capture_arguments,
    read_map_functions,
)

SWITCH = bytes.fromhex(
    "558bec8b56048bda83fb037719d1e32effa73903"
    "b80a00eb148bc2051400ebf78bc2d1e0ebf1"
    "8bc205fbffebea5dc31e03230323032a03"
)
MAP = """
Detailed map of segments

 0000:030A 00AA C=CODE   S=_TEXT          G=(none)  M=C:\\SIMPLE.C ACBP=28

 Address         Publics by Value

 0000:030A idle  _SWITCH_FOLD
 0000:0341       _MAIN

Program entry point at 0000:0000
"""


def _module() -> bytes:
    """A caller that calls the switch function once; zero padding fills the rest."""
    module = bytearray(0x3B4)
    module[0x30A:0x30A + len(SWITCH)] = SWITCH
    module[0x341:0x345] = bytes.fromhex("e8c6ffc3")
    return bytes(module)


def test_map_bounds_functions_and_declares_the_switch_table(tmp_path: Path) -> None:
    map_path = tmp_path / "SIMPLE.MAP"
    map_path.write_text(MAP)
    functions = read_map_functions(map_path)
    assert [(function.name, function.start, function.end) for function in functions] == [
        ("_SWITCH_FOLD", 0x30A, 0x341), ("_MAIN", 0x341, 0x3B4),
    ]
    arguments = map_capture_arguments(_module(), functions)
    # The dispatch's table is data after the code, declared for its reader
    # and for the caller that re-derives the edge under its own state.
    assert arguments == (
        "--main main:0x341:0x345",
        "--callee callee_30a:0x30a:0x339",
        "--data-span callee_30a:0x339:8",
        "--data-span main:0x339:8",
    )
