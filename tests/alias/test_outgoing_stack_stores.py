"""Bind outgoing argument bytes to the exact native PUSH store origins."""

from dataclasses import replace

import pytest

from inertia.alias.outgoing_stack_stores import OutgoingStackStore8616, StackStoreRole8616, outgoing_stack_stores_8616
from inertia.alias.segment_stack_restore import build_x86_16_stack_register_restore_artifact_8616
from inertia.ir.core import IRInstr, IRValue, MemSpace
from inertia.semantics.call_return_segment import collect_return_segment_frames_8616
from inertia.semantics.call_stack_effects import materialize_call_stack_effects_8616
from tests.alias.test_x86_16_segment_stack_restore import _lift_function
from tests.semantics.test_call_stack_coordinates import _world

pytestmark = pytest.mark.decompiler


@pytest.fixture(scope="module")
def framed_gp_saves():
    """PUSH BP; MOV BP,SP; PUSH DI; PUSH SI; POP SI; POP DI; POP BP; RET."""
    ir = _lift_function(bytes.fromhex("55 89e5 57 56 5e 5f 5d c3"))
    restores = build_x86_16_stack_register_restore_artifact_8616(ir, tracked_registers=frozenset({"di", "si"}))
    return ir, restores


def test_binds_each_proven_register_save_to_native_byte_origins_without_calls(framed_gp_saves):
    ir, restores = framed_gp_saves
    expected = tuple(
        OutgoingStackStore8616(ir.function_addr, block.addr, store.origin.statement_index,
                               site, offset + lane, offset + lane + 2, StackStoreRole8616.REGISTER_SAVE)
        for site, offset in ((0x1003, -4), (0x1004, -6))
        for block in ir.blocks
        for lane, store in enumerate(row for row in block.instrs if row.op == "STORE" and row.addr == site)
    )
    assert len(expected) == 4
    assert outgoing_stack_stores_8616(ir, {}, frame_delta=-2, restores=restores) == expected


@pytest.mark.parametrize("fault", ["foreign_ir", "wrong_offsets", "unknown_sp"])
def test_refuses_register_saves_without_current_matching_stack_positions(framed_gp_saves, fault):
    ir, restores = framed_gp_saves
    if fault == "foreign_ir":
        ir = replace(ir)
    elif fault == "wrong_offsets":
        restores = replace(restores, facts=tuple(
            replace(fact, stack_offsets=tuple(offset - 2 for offset in fact.stack_offsets))
            for fact in restores.facts
        ))
    else:
        block, *rest = ir.blocks
        save_index = next(index for index, row in enumerate(block.instrs) if row.addr == 0x1003)
        unknown_sp = IRInstr("MOV", IRValue(MemSpace.REG, name="sp", size=2),
                             (IRValue(MemSpace.TMP, name="unknown_sp", size=2),), addr=0x1003)
        ir = replace(ir, blocks=(
            replace(block, instrs=(*block.instrs[:save_index], unknown_sp, *block.instrs[save_index:])),
            *rest,
        ))
        restores = replace(restores, source_artifact=ir)
    assert outgoing_stack_stores_8616(ir, {}, frame_delta=-2, restores=restores) == ()


@pytest.fixture(scope="module")
def framed_word_push():
    # PUSH BP, MOV BP,SP, PUSH AX, CALL, release the argument, restore BP, RET.
    code = bytes.fromhex("55 89e5 50 e80900 83c402 89e0 89ec 5d c3 c3")
    callsite = 0x1004
    return _framed_call(code, callsite)


def _framed_call(code, callsite):
    project, function, source, summary = _world(code, callsite)
    frames = collect_return_segment_frames_8616(project, function, {callsite: summary.return_addr})
    ir = materialize_call_stack_effects_8616(
        source, {callsite: summary}, project=project,
        return_segment_frames={frame.callsite_addr: frame for frame in frames},
    ).function
    return ir, summary


def test_proves_both_outgoing_lanes_of_a_framed_word_push(framed_word_push):
    ir, summary = framed_word_push

    assert outgoing_stack_stores_8616(ir, {summary.callsite_addr: summary}) == (
        OutgoingStackStore8616(0x1000, 0x1000, 41, 0x1003, -4, -2),
        OutgoingStackStore8616(0x1000, 0x1000, 44, 0x1003, -3, -1),
    )


@pytest.mark.parametrize("address", ["target_addr", "return_addr"])
def test_refuses_summary_with_a_different_call_address(framed_word_push, address):
    ir, summary = framed_word_push
    stale_summary = replace(summary, **{address: getattr(summary, address) + 1})

    assert outgoing_stack_stores_8616(ir, {summary.callsite_addr: stale_summary}) == ()


@pytest.mark.parametrize("fault", [
    "missing_high", "duplicate_high", "wrong_origin_block", "block_next", "instruction_mark",
])
def test_refuses_incomplete_or_ambiguous_push_origins(framed_word_push, fault):
    ir, summary = framed_word_push
    block = next(block for block in ir.blocks if block.addr == 0x1000)
    instructions = list(block.instrs)
    _, high_index = [
        index for index, op in enumerate(instructions) if op.op == "STORE" and op.addr == 0x1003
    ]
    high = instructions[high_index]
    if fault == "missing_high":
        del instructions[high_index]
    elif fault == "duplicate_high":
        instructions.insert(high_index, high)
    elif fault == "wrong_origin_block":
        assert high.origin is not None
        instructions[high_index] = replace(high, origin=replace(high.origin, block_addr=0x1004))
    else:
        assert high.origin is not None
        instructions[high_index] = replace(high, origin=replace(high.origin, **{f"is_{fault}": True}))
    changed_block = replace(block, instrs=tuple(instructions))
    changed_ir = replace(ir, blocks=tuple(changed_block if current is block else current for current in ir.blocks))

    assert outgoing_stack_stores_8616(changed_ir, {summary.callsite_addr: summary}) == ()


@pytest.mark.parametrize("middle, count", [("9090", 2), ("8ed0", 0)])
def test_stack_selector_change_breaks_entry_storage_identity(middle, count):
    ir, summary = _framed_call(bytes.fromhex(f"55 89e5 {middle} 50 e80700 83c402 89ec 5d c3 c3"), 0x1006)
    assert len(outgoing_stack_stores_8616(ir, {summary.callsite_addr: summary})) == count
