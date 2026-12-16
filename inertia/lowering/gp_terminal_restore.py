"""Publish proven register restores at returns independent of the restored register.

Layer: Types/Lowering.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
Responsibility: bind one Alias-proven save to its native register bytes and
materialize the shared epilogue on every structured exit.
"""

from __future__ import annotations

import copy
from typing import cast

from angr.analyses.decompiler.structured_codegen import c
from angr.sim_variable import SimStackVariable

from inertia.alias.segment_stack_restore import SegmentStackRestoreFact8616, SegmentStackRestoreVerdict8616
from inertia.ir.core import (
    AddressStatus,
    IRAddress,
    IRBlock,
    IRFunctionArtifact,
    IRInstr,
    IRValue,
    MemSpace,
    SegmentOrigin,
)
from inertia.lowering.c_ast_utils import iter_c_direct_children_8616
from inertia.lowering.gp_register_state import runtime_gp_state_assignment_8616
from inertia.lowering.gp_unchanged_restore import _Attached, _read_slot, _save_nodes


def _dominant_save(blocks: tuple[IRBlock, ...], fact: SegmentStackRestoreFact8616) -> bool:
    """Require a single save block reached exactly once from the entry."""
    owners = [b.addr for b in blocks if any(i.addr == fact.saved_instruction_addr for i in b.instrs)]
    if len(owners) != 1 or blocks[0].successor_addrs != (owners[0],):
        return False
    return not any(
        blocks[0].addr in block.successor_addrs or owners[0] in block.successor_addrs
        for block in blocks[1:]
    )


def _transparent_tail(op: IRInstr, register: str) -> bool:
    """Only explicit stack epilogue operations can move before a restored word."""
    args = cast(tuple[object, ...], op.args)
    if op.op == "LOAD" and len(args) == 1 and isinstance(args[0], IRAddress):
        address = args[0]
        return (
            address.space is MemSpace.SS and address.base == ("sp",)
            and address.size == 1 and address.offset in (0, 1)
            and address.status is AddressStatus.STABLE and address.segment_origin is SegmentOrigin.PROVEN
            and address.expr == ("segmented_linear", "ss", "sp")
            and all(value.space is MemSpace.REG and value.name == "sp" for value in address.base_values)
        )
    if op.op not in {"MOV", "LOAD", "Iop_Add16", "Iop_Add32", "Iop_Or16", "Iop_Shl16", "Iop_Shl32", "RET"}:
        return False
    return all(
        isinstance(arg, IRValue) and not (arg.space is MemSpace.REG and arg.name in (register, f"e{register}"))
        for arg in cast(tuple[IRValue, ...], op.args)
    )


def _epilogue_return(ir: IRFunctionArtifact, fact: SegmentStackRestoreFact8616) -> int | None:
    """Require one exit with a word restore before the final RET."""
    blocks = cast(tuple[IRBlock, ...], ir.blocks)
    exits = [block for block in blocks if not block.successor_addrs]
    if ir.refusals or any(block.refusals for block in blocks) or len(exits) != 1:
        return None
    exit_block = exits[0]
    if exit_block.addr != fact.block_addr or not exit_block.instrs or not _dominant_save(blocks, fact):
        return None
    terminal = exit_block.instrs[-1]
    if terminal.op != "RET" or not isinstance(terminal.addr, int):
        return None
    restored = False
    for op in exit_block.instrs:
        if restored and not _transparent_tail(op, cast(str, fact.restore_register)):
            return None
        dst = op.dst
        if dst is None or dst.space is not MemSpace.REG or dst.name not in (fact.restore_register, f"e{fact.restore_register}"):
            continue
        if restored or op.addr != fact.restore_instruction_addr or dst.size != 2:
            return None
        restored = True
    return terminal.addr if restored else None


def _prefix_save(root: c.CStatements, saves: set[int]) -> tuple[c.CStatements, int] | None:
    """Only straight-line statement prefixes dominate all subsequent branches."""
    for index, stmt in enumerate(root.statements):
        if id(stmt) in saves:
            return root, index
        if isinstance(stmt, c.CStatements):
            owner = _prefix_save(stmt, saves)
            if owner is not None:
                return owner
            if not all(isinstance(child, (c.CAssignment, c.CExpressionStatement)) for child in stmt.statements):
                return None
        elif not isinstance(stmt, (c.CAssignment, c.CExpressionStatement)):
            return None
    return None


def _overlaps(codegen: object, slot: SimStackVariable, protected: set[int]) -> bool:
    """Unknown coordinates cannot establish separation from a snapshot."""
    offset = _read_slot(codegen, slot)
    return offset is None or slot.size <= 0 or not protected.isdisjoint(range(offset, offset + slot.size))


def _safe_destination(codegen: object, node: c.CAssignment, native: set[int], saves: set[int]) -> bool:
    """A pre-existing stack write cannot share the new snapshot storage."""
    slot = node.lhs.variable
    return id(node) in saves or not isinstance(slot, SimStackVariable) or not _overlaps(codegen, slot, native)


def _independent_result(codegen: object, result: object, protected: set[int]) -> bool:
    """Restoring a register cannot change a literal or a disjoint stack read."""
    if result is None or isinstance(result, c.CConstant):
        return True
    return (
        isinstance(result, c.CVariable) and isinstance(result.variable, SimStackVariable)
        and not _overlaps(codegen, result.variable, protected)
    )


def _isolated_slots(codegen: object, root: c.CStatements, protected: set[int], ret: int, native: set[int], saves: set[int]) -> set[int]:
    """Reject reads or address escapes of either the projected or native slots."""
    pending: list[c.CConstruct] = [root]
    seen: set[int] = set()
    returns: set[int] = set()
    while pending:
        node = pending.pop()
        if id(node) in seen:
            if id(node) in saves or (isinstance(node, c.CStatements) and _prefix_save(node, saves) is not None):
                return set()
            continue
        seen.add(id(node))
        if isinstance(node, (c.CGoto, c.CDirtyExpression)):
            return set()
        if isinstance(node, c.CReturn):
            if not _independent_result(codegen, node.retval, protected) or not node.tags or node.tags.get("ins_addr") != ret:
                return set()
            returns.add(id(node))
        if isinstance(node, c.CAssignment) and isinstance(node.lhs, c.CVariable):
            if not _safe_destination(codegen, node, native, saves):
                return set()
            pending.append(node.rhs)
            continue
        if isinstance(node, c.CVariable) and isinstance(node.variable, SimStackVariable) and _overlaps(codegen, node.variable, protected):
            return set()
        pending.extend(iter_c_direct_children_8616(node))
    return returns


def _bound_return(codegen: object, fact: SegmentStackRestoreFact8616, address: int) -> int | None:
    """Authenticate the save pair against the current function artifact."""
    attached = cast(_Attached, codegen)
    try:
        ir = attached._inertia_vex_ir_artifact
        proof = attached._inertia_stack_register_restore_artifact_8616
    except AttributeError:
        return None
    if not isinstance(ir, IRFunctionArtifact) or ir.function_addr != address or not proof.is_bound_to(ir):
        return None
    if fact.verdict is not SegmentStackRestoreVerdict8616.PROVEN or not any(f is fact for f in proof.facts):
        return None
    if fact.saved_register != fact.restore_register or fact.restore_register not in ("si", "di"):
        return None
    return _epilogue_return(ir, fact)


def publish_terminal_restore(
    codegen: object, root: c.CStatements, containers: tuple[c.CStatements, ...],
    fact: SegmentStackRestoreFact8616, save: c.CAssignment, snapshot: c.CVariable, address: int,
) -> bool:
    """Replace the exact byte pair and install all restores only after complete proof."""
    ret = _bound_return(codegen, fact, address)
    native = set(cast(tuple[int, ...], fact.stack_offsets))
    if len(native) != 2 or max(native) != min(native) + 1:
        return False
    protected = native.copy()
    if not isinstance(snapshot.variable, SimStackVariable) or _read_slot(codegen, snapshot.variable) != min(native):
        return False
    saves = _save_nodes(codegen, containers, fact, protected)
    if ret is None or len(saves) != 2:
        return False
    owner = _prefix_save(root, saves)
    if owner is None:
        return False
    returns = _isolated_slots(codegen, root, protected, ret, native, saves)
    sites = [(block, i) for block in containers for i, stmt in enumerate(block.statements) if id(stmt) in returns]
    if not returns or len(sites) != len(returns) or {id(b.statements[i]) for b, i in sites} != returns:
        return False
    writes = []
    for block, index in sites:
        write = runtime_gp_state_assignment_8616(
            fact.restore_register, copy.copy(snapshot), codegen=codegen, function_addr=address,
        )
        if write is None:
            return False
        write.tags = {"ins_addr": fact.restore_instruction_addr,
                      "inertia_x86_16_gp_stack_restore": save.tags["inertia_x86_16_gp_stack_save"]}
        writes.append((block, index, write))
    for block, index, write in reversed(writes):
        block.statements.insert(index, write)
    block, index = owner
    block.statements[index:index + 2] = [save]
    return True
