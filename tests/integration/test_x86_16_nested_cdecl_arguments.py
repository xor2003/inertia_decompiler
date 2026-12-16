"""Caller cleanup of an inner call must not hide surviving outer arguments."""

from types import SimpleNamespace

import angr
import capstone
import pytest

import inertia.semantics.callsite_summary as summary
from inertia.frontend.x86_16.arch_86_16 import Arch86_16


@pytest.mark.parametrize("callee_cleanup,expected", [(0, (2, 2, 2)), (None, (2,)), (2, (2,))])
def test_nested_cdecl_cleanup_preserves_only_proven_outer_pushes(
    callee_cleanup: int | None, expected: tuple[int, ...],
) -> None:
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    decoder.detail = True
    # Two outer arguments, one inner argument, inner call+cleanup, result push, outer call.
    caller = bytes.fromhex("6a036a026a01e8170083c40250e8000083c406")
    instructions = tuple(decoder.disasm(caller, 0x1000))
    function = SimpleNamespace(project=None)
    if callee_cleanup is not None:
        callee = b"\xc3" if callee_cleanup == 0 else b"\xc2\x02\x00"
        image = caller.ljust(0x20, b"\x90") + callee
        function.project = angr.load_shellcode(image, arch=Arch86_16(), load_address=0x1000)
    widths = summary._collect_push_args_before_call(function, instructions, 6, 6)
    addresses = summary._collect_push_arg_instruction_addrs_before_call(function, instructions, 6, 6)
    sources = summary._collect_push_arg_sources_before_call(function, instructions, 6, 6)
    assert widths == expected
    assert len(sources) == len(addresses) == len(expected)
    if len(expected) == 3:
        assert addresses == (0x1000, 0x1002, 0x100c)
        assert sources[:2] == (("imm", 3), ("imm", 2))
