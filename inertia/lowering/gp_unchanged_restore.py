"""Certify unchanged register lanes after elimination of a balanced save pair.

Layer: Types/Lowering.
Responsibility: accept absence only for a bound Alias pair whose register
is unchanged throughout the native body and absent from the entire C tree.
"""

from __future__ import annotations

from typing import Protocol, cast

from angr import Project
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.alias.segment_stack_restore import (
    SegmentStackRestoreArtifact8616,
    SegmentStackRestoreFact8616,
    SegmentStackRestoreVerdict8616,
    authenticated_call_sp_coordinate_delta_8616,
)
from inertia.ir.core import IRBlock, IRFunctionArtifact, MemSpace

from .c_ast_utils import iter_c_direct_children_8616
from .gp_adjusted_restore import _assignments, _source_byte
from .gp_register_state import runtime_gp_expression_view_8616
from .runtime_memory_helpers import (
    MemoryPointerHelper8616,
    PointerStorageViewHelper8616,
    SegmentedMemoryReadHelper8616,
    proven_generated_runtime_accessor_8616,
)
from .stack_variable_coordinates import stack_variable_coordinate_registry_8616
from .structured_intrinsics import tagged_insert_widths_8616


class _Attached(Protocol):
    """Retained binary and Alias evidence on the external generator."""
    project: Project
    _inertia_vex_ir_artifact: IRFunctionArtifact
    _inertia_stack_register_restore_artifact_8616: SegmentStackRestoreArtifact8616


def _only_restore_writes(blocks: tuple[IRBlock, ...], fact: SegmentStackRestoreFact8616) -> bool:
    """Require one exact register definition at the terminal restore."""
    register = fact.restore_register
    writes = []
    for block in blocks:
        for instr in block.instrs:
            if instr.op == "CALL":
                if block is not blocks[0] or authenticated_call_sp_coordinate_delta_8616(instr) is None:
                    return False
                continue
            dst = instr.dst
            if dst is not None and dst.space is MemSpace.REG and dst.name in (register, f"e{register}"):
                writes.append((block.addr, instr.addr, dst.name, dst.size))
    return writes == [(fact.block_addr, fact.restore_instruction_addr, register, 2)]


def _bound_body(ir: IRFunctionArtifact, fact: SegmentStackRestoreFact8616) -> bool:
    """Exclude opaque edges and competing exits or calls inside the pair."""
    blocks = cast(tuple[IRBlock, ...], ir.blocks)
    if not blocks or blocks[0].addr != ir.function_addr or ir.refusals:
        return False
    if any(block.refusals for block in blocks):
        return False
    if [block.addr for block in blocks if not block.successor_addrs] != [fact.block_addr]:
        return False
    if any(ir.function_addr in block.successor_addrs for block in blocks):
        return False
    saves = [block.addr for block in blocks if any(op.addr == fact.saved_instruction_addr for op in block.instrs)]
    if tuple(saves) != blocks[0].successor_addrs or len(saves) != 1:
        return False
    return _only_restore_writes(blocks, fact)


def _read_slot(codegen: object, variable: SimStackVariable) -> int | None:
    """Locate the read slot itself, including a pointer argument stored in it."""
    if variable.base not in {"bp", "sp"} or not isinstance(variable.offset, int) or variable.size <= 0:
        return None
    registry = stack_variable_coordinate_registry_8616(codegen)
    projection = registry.for_variable(variable)
    if projection is None:
        projection = registry.for_equivalent_entry_sp_variable(variable)
    return variable.offset if projection is None else projection.entry_sp_offset


def _uses_lane(codegen: object, node: c.CVariable, fact: SegmentStackRestoreFact8616, protected: set[int]) -> bool:
    """Refuse overlapping registers and overlapping or unbound stack observations."""
    if isinstance(node.variable, SimRegisterVariable):
        try:
            start, width = cast(_Attached, codegen).project.arch.registers[cast(str, fact.restore_register)]
        except (AttributeError, KeyError):
            return True
        first = node.variable.reg
        size = node.variable.size
        return size <= 0 or (first < start + width and start < first + size)
    if isinstance(node.variable, SimStackVariable):
        offset = _read_slot(codegen, node.variable)
        if offset is None:
            return True
        return any(offset <= address < offset + node.variable.size
                   for address in protected)
    view = runtime_gp_expression_view_8616(node)
    return view is not None and view.register_name in {fact.restore_register, f"e{fact.restore_register}"}



def _save_nodes(
    codegen: object, containers: tuple[c.CStatements, ...], fact: SegmentStackRestoreFact8616, protected: set[int],
) -> set[int]:
    """Allow exact byte saves only when their local destinations are never read."""
    if not isinstance(fact.saved_instruction_addr, int) or not isinstance(fact.saved_register, str):
        return set()
    saves = [row for row in _assignments(containers, fact.saved_instruction_addr)
             if isinstance(row[2].lhs, c.CVariable) and isinstance(row[2].lhs.variable, SimStackVariable)]
    if len(saves) != 2 or saves[0][0] is not saves[1][0] or saves[0][1] + 1 != saves[1][1]:
        return set()
    offsets: list[int] = []
    for index, (_, _, stmt) in enumerate(saves):
        if not isinstance(stmt.lhs, c.CVariable) or not isinstance(stmt.lhs.variable, SimStackVariable):
            return set()
        slot = stmt.lhs.variable
        if slot.size != 1 or slot.base != "bp" or not isinstance(slot.offset, int) or slot.offset >= 0:
            return set()
        position = _read_slot(codegen, slot)
        if position is None:
            return set()
        offsets.append(position)
        if not _source_byte(stmt.rhs, fact.saved_register, index):
            return set()
    if offsets[1] != offsets[0] + 1:
        return set()
    protected.update(offsets)
    return {id(stmt) for _, _, stmt in saves}


def _entry_calls(codegen: object) -> set[int]:
    """Only the authenticated predecessor may call before the save."""
    ir = cast(_Attached, codegen)._inertia_vex_ir_artifact
    entry = cast(tuple[IRBlock, ...], ir.blocks)[0]
    return {op.addr for op in entry.instrs if op.op == "CALL" and isinstance(op.addr, int)}




def _memory_projection(node: c.CFunctionCall) -> bool:
    """Recognize generated memory projections, preserving all argument checks."""
    helper = proven_generated_runtime_accessor_8616(node)
    if isinstance(helper, (MemoryPointerHelper8616, PointerStorageViewHelper8616)):
        arity = 1
    elif isinstance(helper, SegmentedMemoryReadHelper8616):
        arity = 2
    else:
        return False
    return node.callee_target == helper.helper_name and node.args is not None and len(node.args) == arity


def _safe_call(node: c.CFunctionCall, calls: set[int]) -> bool:
    """Allow only generated projections and authenticated prefix calls."""
    if node.callee_func is None and node.callee_target == "_INSERT" and node.args and len(node.args) == 3:
        widths = tagged_insert_widths_8616(node)
        return widths is not None and widths.value_bits <= widths.base_bits
    if _memory_projection(node):
        return True
    address = node.tags.get("ins_addr") if node.tags else None
    if not isinstance(address, int) or address not in calls:
        return False
    calls.remove(address)
    return True



def _untouched_tree(
    codegen: object, containers: tuple[c.CStatements, ...], fact: SegmentStackRestoreFact8616,
) -> bool:
    """Require a nonempty tree with returns and no opaque register effect."""
    seen: set[int] = set()
    pending: list[c.CConstruct] = list(containers)
    returned = False
    protected = set(cast(tuple[int, ...], fact.stack_offsets))
    saves = _save_nodes(codegen, containers, fact, protected)
    calls = _entry_calls(codegen)
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if id(node) in saves:
            continue

        if isinstance(node, c.CAssignment) and isinstance(node.lhs, c.CVariable) and isinstance(node.lhs.variable, SimStackVariable):
            pending.append(node.rhs)
            continue
        if isinstance(node, c.CFunctionCall) and not _safe_call(node, calls):
            return False
        if isinstance(node, (c.CDirtyExpression, c.CGoto)):
            return False
        if isinstance(node, c.CVariable) and _uses_lane(codegen, node, fact, protected):
            return False
        returned |= isinstance(node, c.CReturn)
        pending.extend(iter_c_direct_children_8616(node))
    return returned


def unchanged_restore(
    codegen: object, containers: tuple[c.CStatements, ...], fact: SegmentStackRestoreFact8616, address: int,
) -> bool:
    """Check a fresh native and generated identity for a removed index-register pair."""
    if fact.saved_register != fact.restore_register or fact.restore_register not in ("si", "di"):
        return False
    if fact.constant_value is not None or fact.verdict is not SegmentStackRestoreVerdict8616.PROVEN:
        return False
    boundary = cast(_Attached, codegen)
    try:
        ir = boundary._inertia_vex_ir_artifact
        proof = boundary._inertia_stack_register_restore_artifact_8616
    except AttributeError:
        return False
    if not isinstance(ir, IRFunctionArtifact) or ir.function_addr != address or not proof.is_bound_to(ir):
        return False
    if not any(item is fact for item in proof.facts):
        return False
    return _bound_body(ir, fact) and _untouched_tree(codegen, containers, fact)
