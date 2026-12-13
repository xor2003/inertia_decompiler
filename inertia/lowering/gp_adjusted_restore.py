"""Materialize displaced save/restore pairs after a stack-adjusting call.

Layer: Types/Lowering.
Responsibility: bind an exact Alias pair to misprojected C byte stores and
their register reload using the authenticated preceding CALL adjustment.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Protocol, cast

from angr.analyses.decompiler.structured_codegen import c as c
from angr.sim_type import SimTypeNum, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.alias.segment_stack_restore import (
    SegmentStackRestoreArtifact8616,
    SegmentStackRestoreFact8616,
    SegmentStackRestoreVerdict8616,
    authenticated_call_sp_coordinate_delta_8616,
)
from inertia.ir.core import IRBlock, IRFunctionArtifact

from .gp_register_state import runtime_gp_expression_view_8616, runtime_gp_live_in_name_8616
from .gp_stack_local_reload import _stored_byte
from .gp_stack_restore_identity import (
    _entry_sp_byte_offset_8616,
    _masked_value_8616,
    _runtime_restore_word_8616,
    _shifted_view_8616,
    _unsigned_byte_view_8616,
)
from .stack_word_recomposition import recognize_stack_word_recomposition_8616


class _Attached(Protocol):
    """Typed evidence retained on the external code generator."""
    _inertia_stack_register_restore_artifact_8616: SegmentStackRestoreArtifact8616
    _inertia_vex_ir_artifact: IRFunctionArtifact


@dataclass(frozen=True)
class AdjustedRestore:
    """The exact pair of byte saves and word reload in one statement list."""
    container: c.CStatements
    first: int
    reload: c.CAssignment

    def publish(self, assignment: c.CAssignment, snapshot: c.CVariable) -> None:
        """Replace both byte stores and only the matching low-word input."""
        word = copy.copy(snapshot)
        word.tags = {"ins_addr": self.reload.tags["ins_addr"],
                     "inertia_x86_16_gp_stack_restore": assignment.tags["inertia_x86_16_gp_stack_save"]}
        merge = copy.copy(self.reload.rhs)
        merge.rhs = copy.copy(merge.rhs)
        merge.rhs.lhs = word
        self.reload.rhs = merge
        self.container.statements[self.first:self.first + 2] = [assignment]


def _frame_delta(codegen: object, fact: SegmentStackRestoreFact8616, address: int) -> int | None:
    """Require an unambiguous fallthrough from a single authenticated entry CALL."""
    attached = cast(_Attached, codegen)
    try:
        ir = attached._inertia_vex_ir_artifact
        proof = attached._inertia_stack_register_restore_artifact_8616
    except AttributeError:
        return None
    if not isinstance(ir, IRFunctionArtifact) or ir.function_addr != address or not proof.is_bound_to(ir):
        return None
    if fact.verdict is not SegmentStackRestoreVerdict8616.PROVEN or not any(item is fact for item in proof.facts):
        return None
    parents = [block for block in cast(tuple[IRBlock, ...], ir.blocks) if fact.block_addr in block.successor_addrs]
    if len(parents) != 1 or parents[0].addr != address or parents[0].successor_addrs != (fact.block_addr,):
        return None
    calls = [op for op in parents[0].instrs if op.op == "CALL"]
    if len(calls) != 1:
        return None
    return authenticated_call_sp_coordinate_delta_8616(calls[0])


def _source_byte(node: object, register: str, index: int) -> bool:
    """Require the low or high byte of the exact saved parent register."""
    if index:
        node = _shifted_view_8616(node, "Shr")
    view = runtime_gp_expression_view_8616(_masked_value_8616(node, 0xffff))
    return view is not None and view.register_name == runtime_gp_live_in_name_8616(register)


def _word_view(node: object) -> object:
    """Unwrap only an unsigned word projection of the high byte."""
    if (isinstance(node, c.CTypeCast) and isinstance(node.dst_type, (SimTypeShort, SimTypeNum))
            and node.dst_type.signed is False and node.dst_type.size == 16):
        return node.expr
    return node


def _bound_pair(
    codegen: object, word: object, stores: list[c.CAssignment], offset: int,
) -> bool:
    """Bind both writes and the read to one displaced word or two ordered bytes."""
    pair = recognize_stack_word_recomposition_8616(word)
    if pair is not None:
        for i, operand in enumerate((pair.low, pair.high)):
            if not isinstance(operand, c.CVariable) or not isinstance(stores[i].lhs, c.CVariable):
                return False
            if operand.variable != stores[i].lhs.variable or operand.variable.size != 1:
                return False
            if _entry_sp_byte_offset_8616(codegen, operand) != offset + i:
                return False
        return True
    if not isinstance(word, c.CBinaryOp) or word.op != "Or":
        return False
    local = _unsigned_byte_view_8616(word.lhs)
    upper = _shifted_view_8616(_unsigned_byte_view_8616(_shifted_view_8616(_word_view(word.rhs), "Shl")), "Shr")
    if not isinstance(local, c.CVariable) or not isinstance(upper, c.CVariable):
        return False
    if not isinstance(local.variable, SimStackVariable) or local.variable != upper.variable:
        return False
    if local.variable.size != 2 or _entry_sp_byte_offset_8616(codegen, local) != offset:
        return False
    return all(_stored_byte(store.lhs, local) == i for i, store in enumerate(stores))


def _assignments(
    containers: tuple[c.CStatements, ...], address: int,
) -> list[tuple[c.CStatements, int, c.CAssignment]]:
    """Collect direct owners only. Compound descendants cannot lend identity."""
    return [
        (container, index, stmt)
        for container in containers
        for index, stmt in enumerate(container.statements)
        if isinstance(stmt, c.CAssignment) and isinstance(stmt.tags, dict)
        and stmt.tags.get("ins_addr") == address
    ]


def _straight_line(container: c.CStatements, first: int, index: int, reload: c.CAssignment) -> bool:
    """Require a preserving parent register merge and an uninterrupted sequence."""
    if runtime_gp_expression_view_8616(reload.lhs) is None:
        return False
    return all(isinstance(stmt, c.CAssignment) for stmt in container.statements[first:index])


def adjusted_restore(
    codegen: object, fact: SegmentStackRestoreFact8616, containers: tuple[c.CStatements, ...], address: int,
) -> AdjustedRestore | None:
    """Prove the byte projections of an unchanged, isolated register save and POP."""
    if fact.saved_instruction_addr is None or not isinstance(fact.saved_register, str) or fact.saved_register != fact.restore_register:
        return None
    delta = _frame_delta(codegen, fact, address)
    if delta is None or delta >= 0:
        return None
    saves = _assignments(containers, fact.saved_instruction_addr)
    restores = _assignments(containers, fact.restore_instruction_addr)
    if len(saves) != 2 or len(restores) != 1:
        return None
    container, first, low = saves[0]
    other, second, high = saves[1]
    owner, index, reload = restores[0]
    if other is not container or owner is not container or first + 1 != second or second >= index:
        return None
    if not all(_source_byte(stmt.rhs, fact.saved_register, i) for i, stmt in enumerate((low, high))):
        return None
    if not _straight_line(container, first, index, reload):
        return None
    word = _runtime_restore_word_8616(reload, fact.restore_register)
    offsets = cast(tuple[int, ...], fact.stack_offsets)
    if len(offsets) != 2 or offsets[1] != offsets[0] + 1:
        return None
    if not _bound_pair(codegen, word, [low, high], offsets[0] - delta):
        return None
    return AdjustedRestore(container, first, reload)
