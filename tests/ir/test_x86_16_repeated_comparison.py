"""Native REP comparison effects, path memory authority and resource controls."""

from dataclasses import replace
from time import monotonic

import pytest

import tests.ir.test_x86_16_declared_resize_boundary as native
from inertia.frontend.x86_16.frontend_repeated_compare8616 import RepeatedComparison8616
from inertia.ir.real16_initial_memory8616 import InvocationInitialMemory8616
from inertia.ir.real16_path_memory8616 import PathMemory8616
from inertia.ir.real16_repeated_compare8616 import (
    ComparisonFailure8616,
    RepeatedComparisonEffect8616,
    RepeatedComparisonRefusal8616,
    repeated_comparison_effect_8616,
)


@pytest.mark.parametrize(("opcode", "direction", "di", "si", "cx"), [
    ("f3a6", "fc", 0x202, 0x202, 0),
    ("f3a7", "fd", 0x1fc, 0x1fc, 0),
    ("f2ae", "fc", 0x201, 0x200, 1),
    ("f2af", "fd", 0x1fe, 0x200, 1),
])
def test_native_comparison_reaches_call(opcode, direction, di, si, cx) -> None:
    """The return state includes exact registers and DF after the final comparison."""
    setup = bytes.fromhex("b80001 8ed8 8ec0 be0002 bf0002 b90200 31c0")
    caller = setup + bytes.fromhex(direction + opcode + " e80100 c3")
    boot = native._boot(caller)
    project, _, coverage = native._world(boot, len(caller))
    result = native._resize_premise(project, coverage, native.MODULE_BASE + len(caller) - 4, boot, ())
    assert result.complete, result.failure
    registers = dict(result.callsite_call_state)
    assert (registers["di"], registers["si"], registers["cx"]) == (di, si, cx)
    assert result.callsite_direction is (direction == "fd")
    assert not replace(result, callsite_direction=not result.callsite_direction).complete


def test_repe_stops_before_unknown_byte_and_reports_all_cmp_flags() -> None:
    """0x80 minus one overflows signed byte subtraction and clears the sign bit."""
    image = InvocationInitialMemory8616(((0x100, b"\x80"), (0x200, b"\x01")))
    regs = {"ds": 16, "es": 32, "si": 0, "di": 0, "cx": 2}
    result = repeated_comparison_effect_8616(
        RepeatedComparison8616(1, True, True), regs, False, PathMemory8616(), image, 1, monotonic()+5,
    )
    assert result == RepeatedComparisonEffect8616(1, 1, 1, 0x810, 1)


def test_repne_requires_all_executed_reads_and_preserves_zero_count() -> None:
    image = InvocationInitialMemory8616(((0x200, b"\x00"),))
    op = RepeatedComparison8616(1, False, False)
    regs = {"es": 32, "di": 0, "cx": 2, "al": 1}
    memory = PathMemory8616()
    deadline = monotonic()+5
    run = repeated_comparison_effect_8616
    assert run(op, regs, False, memory, image, 1, deadline) == RepeatedComparisonRefusal8616(1, ComparisonFailure8616.WORK_EXCEEDED)
    assert run(op, regs, False, memory, image, 2, deadline) == RepeatedComparisonRefusal8616(2, ComparisonFailure8616.OPERAND_UNKNOWN)
    assert run(op, regs, False, memory, image, 2, 0) == RepeatedComparisonRefusal8616(0, ComparisonFailure8616.DEADLINE_EXCEEDED)
    assert run(op, {"cx": 0}, None, memory, None, 0, deadline) == RepeatedComparisonEffect8616(0, None, None, None, 0)


@pytest.mark.parametrize("width", (1, 2))
def test_cmp_flags_match_guest_cpu(width: int) -> None:
    """Check every modified arithmetic flag against a real-mode CPU engine."""
    from unicorn import UC_ARCH_X86, UC_MODE_16, Uc
    from unicorn.x86_const import UC_X86_REG_CX, UC_X86_REG_DI, UC_X86_REG_EFLAGS, UC_X86_REG_SI

    from inertia.ir.real16_repeated_compare8616 import COMPARISON_FLAGS_8616

    guest = Uc(UC_ARCH_X86, UC_MODE_16)
    guest.mem_map(0, 4096)
    guest.mem_write(0x100, bytes((0xf3, 0xa6 if width == 1 else 0xa7)))
    mask = (1 << (8 * width)) - 1
    sign = (mask + 1) >> 1
    for left, right in ((0, 0), (0, 1), (sign, 1), (sign - 1, mask), (0x10, 1), (mask, 0)):
        lhs, rhs = left.to_bytes(width, "little"), right.to_bytes(width, "little")
        guest.mem_write(0x200, lhs)
        guest.mem_write(0x300, rhs)
        guest.reg_write(UC_X86_REG_SI, 0x200)
        guest.reg_write(UC_X86_REG_DI, 0x300)
        guest.reg_write(UC_X86_REG_CX, 1)
        guest.reg_write(UC_X86_REG_EFLAGS, 0x402)
        guest.emu_start(0x100, 0x102, count=4)
        regs = {"ds": 0, "es": 0, "si": 0x200, "di": 0x300, "cx": 1}
        initial = InvocationInitialMemory8616(((0x200, lhs), (0x300, rhs)))
        result = repeated_comparison_effect_8616(
            RepeatedComparison8616(width, True, True), regs, True,
            PathMemory8616(), initial, 1, monotonic() + 5,
        )
        assert isinstance(result, RepeatedComparisonEffect8616)
        assert result.flags == guest.reg_read(UC_X86_REG_EFLAGS) & COMPARISON_FLAGS_8616
        assert result.source == guest.reg_read(UC_X86_REG_SI)
        assert result.destination == guest.reg_read(UC_X86_REG_DI)


def test_repne_reads_proven_overlay_only() -> None:
    """A known store changes the stop position; a possibly modified byte refuses."""
    op = RepeatedComparison8616(1, False, False)
    initial = InvocationInitialMemory8616(((0x200, b"xy"),), ((0x200, 2),))
    regs = {"es": 32, "di": 1, "cx": 2, "al": ord("z")}
    memory = PathMemory8616()
    memory.apply_write(0x200, 1, b"z")
    deadline = monotonic() + 5
    effect = repeated_comparison_effect_8616(op, regs, True, memory, initial, 2, deadline)
    assert isinstance(effect, RepeatedComparisonEffect8616)
    assert (effect.iterations, effect.destination, effect.flags) == (2, 0xffff, 0x44)
    memory.apply_write(0x200, 1, None)
    assert repeated_comparison_effect_8616(op, regs, True, memory, initial, 2, deadline) == RepeatedComparisonRefusal8616(
        2, ComparisonFailure8616.OPERAND_UNKNOWN,
    )


def test_missing_destination_index_reports_zero_work() -> None:
    """At a merged loop header, missing DI prevents even the first comparison."""
    effect = repeated_comparison_effect_8616(
        RepeatedComparison8616(1, True, True), {"cx": 1, "si": 0}, False,
        PathMemory8616(), InvocationInitialMemory8616(()), 1, monotonic() + 5,
    )
    assert isinstance(effect, RepeatedComparisonRefusal8616)
    assert effect.failure is ComparisonFailure8616.DESTINATION_INDEX_UNKNOWN
    assert effect.iterations == 0


@pytest.mark.parametrize("limit", (0x201, 0x202))
def test_read_only_scan_loop_transports_exit_index_to_native_call(limit: int) -> None:
    """Each SCASB increments DI once, including on the loop's exiting visit."""
    from unicorn import UC_ARCH_X86, UC_MODE_16, Uc
    from unicorn.x86_const import UC_X86_REG_DI, UC_X86_REG_IP

    setup = bytes.fromhex("b80001 8ec0 31c0 bf0002 fc")
    loop = bytes.fromhex("b90100 f3ae 81ff") + limit.to_bytes(2, "little") + bytes.fromhex("72f5")
    caller = setup + loop + bytes.fromhex("e80100 c3")
    boot = native._boot(caller)
    project, _, coverage = native._world(boot, len(caller))
    callsite = native.MODULE_BASE + len(caller) - 4
    result = native._resize_premise(project, coverage, callsite, boot)
    assert result.complete, result.failure
    guest = Uc(UC_ARCH_X86, UC_MODE_16)
    guest.mem_map(0, 0x10000)
    guest.mem_write(native.MODULE_BASE, caller)
    guest.emu_start(native.MODULE_BASE, callsite, count=50)
    assert guest.reg_read(UC_X86_REG_IP) == callsite
    assert dict(result.callsite_call_state)["di"] == guest.reg_read(UC_X86_REG_DI) == limit


def test_read_only_scan_loop_without_exit_cannot_publish_call_state() -> None:
    """DEC DI undoes SCASB, so the unsigned branch back is taken on every visit."""
    caller = bytes.fromhex("b80001 8ec0 31c0 bf0002 fc b90100 f3ae 4f 81ff0102 72f4 e80100 c3")
    boot = native._boot(caller)
    project, _, coverage = native._world(boot, len(caller))
    result = native._resize_premise(project, coverage, native.MODULE_BASE + len(caller) - 4, boot)
    assert not result.complete
    assert result.failure is native.Real16InvocationFailure8616.CALLSITE_UNREACHABLE
    assert not result.callsite_call_state


@pytest.mark.parametrize(("limit", "answer"), ((0x202, 0x11), (0x203, 0x22)))
def test_two_exit_scan_keeps_only_witnessed_exit_state(limit: int, answer: int) -> None:
    """The second SCASB chooses one of two paths assigning different BL values."""
    from unicorn import UC_ARCH_X86, UC_MODE_16, Uc
    from unicorn.x86_const import UC_X86_REG_BL, UC_X86_REG_DI, UC_X86_REG_ES, UC_X86_REG_IP

    setup = bytes.fromhex("bf0002 fc")
    loop = bytes.fromhex("b90100 f3ae 81ff") + limit.to_bytes(2, "little")
    caller = setup + loop + bytes.fromhex("740a 81ff0202 72ef b322 eb02 b311 e80100 c3")
    boot = native._boot(caller)
    project, _, coverage = native._world(boot, len(caller))
    callsite = native.MODULE_BASE + len(caller) - 4
    result = native._resize_premise(project, coverage, callsite, boot)
    assert result.complete, result.failure
    guest = Uc(UC_ARCH_X86, UC_MODE_16)
    guest.mem_map(0, 0x10000)
    guest.mem_write(native.MODULE_BASE, caller)
    guest.reg_write(UC_X86_REG_ES, native.PSP_SEGMENT)
    guest.emu_start(native.MODULE_BASE, callsite, count=50)
    lanes = dict(result.callsite_call_state)
    assert guest.reg_read(UC_X86_REG_IP) == callsite
    assert lanes["bl"] == guest.reg_read(UC_X86_REG_BL) == answer
    assert lanes["di"] == guest.reg_read(UC_X86_REG_DI) == 0x202


@pytest.mark.parametrize("bypass", (False, True))
def test_witnessed_exit_keeps_external_bypass_and_disconnected_debt(bypass: bool) -> None:
    """Only blocks that lose all previously reachable paths can be excluded."""
    from types import SimpleNamespace

    from inertia.ir.core import IRBlock
    from inertia.ir.real16_comparison_loop8616 import (
        ComparisonLoop8616,
        ComparisonLoopExit8616,
        ComparisonLoopReplay8616,
    )
    from inertia.ir.real16_invocation_domain import _PathState8616

    entry = _PathState8616({"di": 2}, PathMemory8616())
    other = _PathState8616({"di": 9}, PathMemory8616())
    region = ComparisonLoop8616(frozenset({2}), 1, 2, frozenset({(2, 3), (2, 5)}))
    replay = ComparisonLoopReplay8616(region, entry, ComparisonLoopExit8616({2: other}, entry, (2, 3)))
    edges = {1: (2, 6) if bypass else (2,), 2: (2, 3, 5), 3: (7,), 5: (7,), 6: (5,), 7: (), 9: ()}
    blocks = {a: IRBlock(a, successor_addrs=edges[a]) for a in edges}
    ctx = SimpleNamespace(work_units=0)
    assert replay.excluded_blocks(ctx, blocks, set(edges), 1, ()) == (set() if bypass else {5})
    exits = {2: other, 6: other}
    assert replay.predecessor_exits(3, [2], exits) == {2: entry}
    assert replay.predecessor_exits(5, [2, 6], exits) == {6: other}
    assert ctx.work_units > 0


@pytest.mark.parametrize("opcode", [0xa6, 0xae])
@pytest.mark.parametrize("iterations", [0, 2])
def test_scalar_repeat_projection_preserves_bits_without_a_second_row_walk(opcode, iterations):
    """The scalar visit paid for native binding. Only transfer the proven register changes."""
    from types import SimpleNamespace

    from inertia.ir import real16_edge_feasibility8616 as edge
    from inertia.ir.core import IRBlock, IRInstr
    from inertia.ir.real16_comparison_loop8616 import _branch_successors

    row = IRInstr("MOV", None, (), addr=100)
    block = IRBlock(100, (row,) * 128, successor_addrs=(102,))
    encoded = bytes((0xf3, opcode))
    ctx = SimpleNamespace(machine_bytes={100: encoded}, work_units=0, work_limit=24)
    seed = edge._kb_seed_state_8616({"cx": iterations, "di": 20, "si": 30, "ax": 9}, True)
    entry = edge._KbPathState8616(seed.copy(), PathMemory8616())
    effect = RepeatedComparisonEffect8616(
        0, 18 if iterations else None, 28 if iterations and opcode == 0xa6 else None,
        0x40 if iterations else None, iterations,
    )
    expected = edge._kb_block_exit_8616(
        block, entry, lambda *_: False, stop_after=None, sink=None, budget=[1000], apply_repeat=lambda *_: effect,
    )
    result, successors = _branch_successors(ctx, None, block, entry, effect)
    assert 0 < ctx.work_units <= ctx.work_limit
    assert successors == [102]
    assert result.registers == expected.registers and entry.registers == seed
    assert result.memory == entry.memory and result.memory is not entry.memory
    for bad in ((103,), (102, 104)):
        _, successors = _branch_successors(ctx, None, replace(block, successor_addrs=bad), entry, effect)
        assert successors == []
    ctx.machine_bytes[100] = b"\x90\x90"
    _, successors = _branch_successors(ctx, None, block, entry, effect)
    assert successors == []
    ctx.machine_bytes[100] = encoded
    ctx.work_limit = ctx.work_units + 2
    _, successors = _branch_successors(ctx, None, block, entry, effect)
    assert not successors and ctx.work_units > ctx.work_limit


@pytest.mark.parametrize("control", ["whole", "prefix", "replacement", "changed", "cold", "bytes"])
def test_comparison_charges_only_the_exact_full_block_binding(tmp_path, control):
    """Only the current native pair at an unrestricted cutoff saves the row walk."""
    from copy import deepcopy

    from inertia.ir import real16_invocation_domain as domain
    from inertia.ir.real16_comparison_loop8616 import _read_only_member
    from tests.ir.test_callee_local_feasibility import SHARED, world

    ctx, _ = world(tmp_path, SHARED)
    setup = bytes.fromhex("b80001 8ed8 8ec0 be0002 bf0002 b90200 31c0 fc")
    encoded = bytes.fromhex("f3a6")
    caller = setup + encoded + bytes.fromhex("e80100 c3")
    project, _, coverage = native._world(native._boot(caller), len(caller))
    artifact = coverage.artifact
    block = next(b for b in artifact.blocks if b.addr == native.MODULE_BASE + len(setup))
    twin = deepcopy(block)
    ctx.project = project

    ctx.machine_bytes[block.addr] = encoded
    if control != "cold":
        assert _read_only_member(ctx, block, block.addr)
    cutoff = block.instrs[0].addr if control == "prefix" else None
    assert domain._ctx_bound_native_block_8616(ctx, twin, block, cutoff)
    if control == "replacement":
        twin = deepcopy(twin)
    if control == "changed":
        twin = replace(twin, instrs=twin.instrs[:-1])
    ctx.native_blocks[artifact.function_addr] = {block.addr: twin}
    if control == "bytes":
        assert domain._bound_repeated_comparison_8616(ctx, artifact, block, b"\xf3\x66\xa7") is None
        return
    before = ctx.work_units
    result = domain._bound_repeated_comparison_8616(ctx, artifact, block, encoded)
    if control == "changed":
        assert result is domain.Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN
    else:
        assert isinstance(result, RepeatedComparison8616)
    assert ctx.work_units - before == (1 if control == "whole" else 1 + len(block.instrs))
