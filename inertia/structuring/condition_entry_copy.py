"""Layer: Structuring.

Responsibility: tie an entry-edge dephi copy of a runtime word to the
decoded register transfer that supplies a loop header.
"""

from __future__ import annotations

from typing import Any, cast

from angr.analyses.decompiler.structured_codegen import c
from angr.sim_variable import SimMemoryVariable
from capstone.x86_const import X86_INS_JMP, X86_INS_MOV, X86_OP_IMM, X86_OP_REG

from inertia.lowering.gp_register_state import runtime_gp_live_in_name_8616, runtime_gp_state_expr_8616
from inertia.semantics.register_source_block_inventory import RegisterSourceBlockInventory8616


def _entry_copy(root: object, header: int) -> c.CAssignment | None:
    """Require the last assignment on the unconditional prefix before this pretest."""
    if not isinstance(root, c.CStatements):
        return None
    pending = list(reversed(root.statements))
    last = None
    while pending:
        node = pending.pop()
        if isinstance(node, c.CStatements):
            pending.extend(reversed(node.statements))
        elif isinstance(node, c.CAssignment):
            last = node
        elif isinstance(node, c.CWhileLoop) and node.tags and node.tags.get("ins_addr") == header:
            return last
        else:
            break
    return None


def _masked_source(node: object, mask: int) -> object | None:
    """Extract the source only under the exact low or preserved high mask."""
    if not isinstance(node, c.CBinaryOp) or node.op != "And":
        return None
    if not isinstance(node.rhs, c.CConstant) or node.rhs.value != mask:
        return None
    return node.lhs


def _is_runtime_word_copy(
    assignment: c.CAssignment, destination: SimMemoryVariable, source: SimMemoryVariable,
) -> bool:
    """Check both the retained upper word and the complete incoming low word."""
    if not isinstance(assignment.lhs, c.CVariable) or assignment.lhs.variable != destination:
        return False
    rhs = assignment.rhs
    if not isinstance(rhs, c.CBinaryOp) or rhs.op != "Or":
        return False
    high = _masked_source(rhs.lhs, 0xFFFF0000)
    low = _masked_source(rhs.rhs, 0xFFFF)
    if isinstance(low, c.CBinaryOp):
        low = _masked_source(low, 0xFFFF)
    return (
        isinstance(high, c.CVariable) and high.variable == destination
        and isinstance(low, c.CVariable) and low.variable == source
        and isinstance(low.variable, SimMemoryVariable) and low.variable.region == source.region
    )


def _native_entry_copy(
    inventory: RegisterSourceBlockInventory8616, register: str, header: int, end: int,
) -> tuple[int, str] | None:
    """Require a contiguous word MOV and direct JMP into the recorded successor."""
    blocks = {block.block_addr: block for block in inventory.blocks}
    entry = blocks.get(inventory.function_addr)
    target = blocks.get(header)
    if entry is None or target is None or entry is target or entry.predecessors != ():
        return None
    if not isinstance(target.predecessors, tuple) or entry.block_addr not in target.predecessors:
        return None
    # Capstone supplies the instruction IDs, encoded lengths and detailed operands.
    instructions = cast(tuple[Any, ...], entry.instructions)
    if len(instructions) < 2:
        return None
    move, jump = instructions[-2:]
    if move.insn.id != X86_INS_MOV or jump.insn.id != X86_INS_JMP:
        return None
    if move.address + move.insn.size != jump.address or jump.address + jump.insn.size != end + 1:
        return None
    targets = jump.insn.operands
    if len(targets) != 1 or targets[0].type != X86_OP_IMM or targets[0].imm != header:
        return None
    operands = move.insn.operands
    if len(operands) != 2 or any(op.type != X86_OP_REG or op.size != 2 for op in operands):
        return None
    if move.insn.reg_name(operands[0].reg) != register:
        return None
    return move.address, move.insn.reg_name(operands[1].reg)


def loop_entry_copy_write_8616(
    codegen: object, inventory: RegisterSourceBlockInventory8616, destination: object,
    register: str, size: int, header: object,
) -> int | None:
    """Supply a missing entry write for the subsequent all-path Alias check.

    The dephi tag names the final byte of a transfer. It never establishes a
    write by itself. Check the decoded edge and the retained register copy.
    """
    if not inventory.complete or size != 2 or not isinstance(header, int):
        return None
    if not isinstance(destination, SimMemoryVariable) or destination.region != inventory.function_addr:
        return None
    # The structured-codegen boundary owns the C function and statement tree.
    assignment = _entry_copy(cast(Any, codegen).cfunc.statements, header)
    if assignment is None or not assignment.tags or assignment.tags.get("dephi") is not True:
        return None
    end = assignment.tags.get("ins_addr")
    if not isinstance(end, int) or "vex_block_addr" in assignment.tags:
        return None
    origin = _native_entry_copy(inventory, register, header, end)
    if origin is None:
        return None
    address, source = origin
    parent = runtime_gp_live_in_name_8616(source)
    if not isinstance(parent, str):
        return None
    value = runtime_gp_state_expr_8616(parent, codegen=codegen, function_addr=inventory.function_addr)
    if not isinstance(value, c.CVariable) or not isinstance(value.variable, SimMemoryVariable):
        return None
    return address if _is_runtime_word_copy(assignment, destination, value.variable) else None
