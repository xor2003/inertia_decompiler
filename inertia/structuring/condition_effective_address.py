"""Layer: Structuring.

Responsibility: project an adjacent, proven 16-bit LEA definition into
a register comparison when the temporary assignment has been folded.
"""

from __future__ import annotations

from typing import Any, cast

from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeShort
from capstone import CS_GRP_JUMP, CsInsn
from capstone.x86_const import X86_INS_CMP, X86_INS_JMP, X86_INS_LEA, X86_OP_MEM, X86_OP_REG

from inertia.alias.condition_register_definition import resolve_condition_register_definition_8616
from inertia.ir.condition_ir import ConditionIR
from inertia.lowering.gp_register_state import (
    runtime_gp_live_in_name_8616,
    runtime_gp_state_expr_8616,
    runtime_gp_state_names_8616,
)
from inertia.semantics.register_source_block_inventory import RegisterSourceBlockInventory8616


def _offset_source(lea: CsInsn, register: str) -> tuple[str, int] | None:
    """Accept only a single 16-bit base and displacement, without overrides."""
    if lea.id != X86_INS_LEA or any(lea.prefix) or len(lea.operands) != 2:
        return None
    dst, src = lea.operands
    if dst.type != X86_OP_REG or dst.size != 2 or lea.reg_name(dst.reg) != register:
        return None
    if src.type != X86_OP_MEM or src.mem.index or not src.mem.base:
        return None
    base = lea.reg_name(src.mem.base)
    if base not in {"bx", "bp", "si", "di"} or base == register:
        return None
    return base, src.mem.disp & 0xffff


def _producer(
    inventory: RegisterSourceBlockInventory8616, condition: ConditionIR, register: str, bind: int,
) -> CsInsn | None:
    """Require contiguous LEA, CMP, conditional jump in one exact decoded block."""
    for block in inventory.blocks:
        if block.block_addr != condition.block_addr:
            continue
        # The inventory contains angr's Capstone wrappers.
        rows = cast(tuple[Any, ...], block.instructions)
        if len(rows) < 3:
            return None
        lea, cmp_ins, jump = (row.insn for row in rows[-3:])
        if jump.address != condition.src_insn or jump.id == X86_INS_JMP or not jump.group(CS_GRP_JUMP):
            return None
        if cmp_ins.id != X86_INS_CMP or cmp_ins.address != bind or bind + cmp_ins.size != jump.address:
            return None
        if lea.address + lea.size != bind:
            return None
        for op in cmp_ins.operands:
            if op.type == X86_OP_REG and op.size == 2 and cmp_ins.reg_name(op.reg) == register:
                return lea
    return None


def folded_effective_offset_8616(
    codegen: object, inventory: RegisterSourceBlockInventory8616, condition: ConditionIR,
    register: str, size: int, bind: int,
) -> c.CExpression | None:
    """Read the unchanged base at the guard and wrap the result to a guest word.

    LEA computes an offset without reading memory. The base need only be
    current from this producer to the jump, never across an earlier call.
    """
    if not inventory.complete or size != 2 or bind != condition.producer_insn:
        return None
    lea = _producer(inventory, condition, register, bind)
    if lea is None:
        return None
    source = _offset_source(lea, register)
    if source is None:
        return None
    base, displacement = source
    if runtime_gp_live_in_name_8616(base) not in runtime_gp_state_names_8616(codegen):
        return None
    proof = resolve_condition_register_definition_8616(
        inventory, instruction_addr=bind, register=register, size=size,
        candidate_addrs=frozenset({lea.address}),
    )
    if proof.instruction_addr != lea.address:
        return None
    value = runtime_gp_state_expr_8616(base, codegen=codegen, function_addr=inventory.function_addr)
    if not isinstance(value, c.CExpression):
        return None
    word = SimTypeShort(False).with_arch(value.codegen.project.arch)
    constant = c.CConstant(displacement, word, codegen=codegen)
    offset = c.CBinaryOp("Add", constant, value, codegen=codegen)
    return c.CTypeCast(offset.type, word, offset, codegen=codegen)
