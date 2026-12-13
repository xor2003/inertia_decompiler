"""Verify an embedded reload of an intact register spill.

Layer: Lowering.
Responsibility: connect adjacent byte stores to an exact word use inside
a larger assignment, even when other versions later reuse its stack slot.
"""
from __future__ import annotations

from typing import Protocol, cast

from angr import Project
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimStruct, SimTypeChar, SimTypePointer
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.alias.segment_stack_restore import SegmentStackRestoreFact8616, SegmentStackRestoreVerdict8616

from .c_ast_utils import _iter_c_nodes_deep_8616
from .gp_adjusted_restore import _assignments, _bound_pair, _word_view
from .gp_register_state import runtime_gp_expression_view_8616
from .gp_stack_local_reload import _snapshot_byte, _stored_byte
from .gp_stack_restore_identity import (
    _entry_sp_byte_offset_8616,
    _shifted_view_8616,
    _unconditional_sequence_8616,
    _unsigned_byte_view_8616,
    _word_local_from_byte_views_8616,
)
from .structured_intrinsics import tagged_insert_widths_8616


class _Generator(Protocol):
    """angr register layout at the generator boundary."""

    project: Project


def _pure_assignment(statement: object) -> bool:
    """Conservatively refuse memory writes and calls along the def-use path."""
    if not isinstance(statement, c.CAssignment) or not isinstance(statement.lhs, c.CVariable):
        return False
    if not isinstance(statement.lhs.variable, SimRegisterVariable) and runtime_gp_expression_view_8616(statement.lhs) is None:
        return False
    for node in _iter_c_nodes_deep_8616(statement):
        if isinstance(node, c.CDirtyExpression):
            return False
        if isinstance(node, c.CFunctionCall):
            if node.callee_func is not None or node.callee_target != "_INSERT":
                return False
            widths = tagged_insert_widths_8616(node)
            if widths is None or widths.value_bits > widths.base_bits or not node.args or len(node.args) != 3:
                return False
    return True


def _stores_register(
    codegen: object, definition: c.CAssignment, stores: list[c.CAssignment], register: str,
) -> bool:
    """Both halves must originate in the same immediately defined register version."""
    low = _snapshot_byte(stores[0].rhs, 0)
    high = _snapshot_byte(stores[1].rhs, 1)
    if low is None or high is None or not isinstance(low.variable, SimRegisterVariable):
        return False
    if not isinstance(definition.lhs, c.CVariable) or definition.lhs.variable != low.variable:
        return False
    try:
        layout = cast(_Generator, codegen).project.arch.registers[register]
    except (AttributeError, KeyError):
        return False
    return high.variable == low.variable and layout == (low.variable.reg, low.variable.size)


def _field_key(codegen: object, node: object) -> tuple[c.CVariable, int] | None:
    """Require a concrete word field on a stack object with known layout."""
    if not isinstance(node, c.CVariableField) or node.var_is_ptr:
        return None
    base, field = node.variable, node.field
    if not isinstance(base, c.CVariable) or not isinstance(base.variable, SimStackVariable):
        return None
    layout = field.struct_type
    if field.field not in layout.fields or not isinstance(base.variable_type, SimStruct):
        return None
    arch = cast(_Generator, codegen).project.arch
    bound = layout.with_arch(arch)
    if not isinstance(bound, SimStruct) or base.variable_type.with_arch(arch) != bound:
        return None
    if field.offset != bound.offsets.get(field.field) or bound.fields[field.field].size != 16:
        return None
    if field.offset < 0 or field.offset + 2 > base.variable.size:
        return None
    return base, field.offset


def _field_store(node: object, index: int) -> object:
    """Extract a direct unsigned char store through the address of a field."""
    if not isinstance(node, c.CIndexedVariable) or not isinstance(node.index, c.CConstant) or node.index.value != index:
        return None
    pointer = node.variable
    if not isinstance(pointer, c.CTypeCast) or not isinstance(pointer.dst_type, SimTypePointer):
        return None
    byte = pointer.dst_type.pts_to
    if not isinstance(byte, SimTypeChar) or byte.signed is not False:
        return None
    reference = pointer.expr
    if not isinstance(reference, c.CUnaryOp) or reference.op != "Reference":
        return None
    return reference.operand


def _field_pair(
    codegen: object, node: c.CBinaryOp, stores: list[c.CAssignment], offset: int,
) -> bool:
    """Bind all four projected operands to a single Alias-proved stack range."""
    low = _unsigned_byte_view_8616(node.lhs)
    high = _shifted_view_8616(_unsigned_byte_view_8616(_shifted_view_8616(_word_view(node.rhs), "Shl")), "Shr")
    key = _field_key(codegen, low)
    if key is None:
        return False
    base, delta = key
    start = _entry_sp_byte_offset_8616(codegen, base)
    if start is None or start + delta != offset:
        return False
    for other in (high, _field_store(stores[0].lhs, 0), _field_store(stores[1].lhs, 1)):
        peer = _field_key(codegen, other)
        if peer is None or peer[0].variable != base.variable or peer[1] != delta:
            return False
    return True



def _bound_low_word(
    codegen: object, node: c.CBinaryOp, stores: list[c.CAssignment], fact: SegmentStackRestoreFact8616,
) -> bool:
    """Allow only exact byte views of a local, including the low word after widening."""
    offsets = cast(tuple[int, ...], fact.stack_offsets)
    if len(offsets) != 2 or offsets[1] != offsets[0] + 1:
        return False
    if _bound_pair(codegen, node, stores, offsets[0]) or _field_pair(codegen, node, stores, offsets[0]):
        return True
    local = _word_local_from_byte_views_8616(codegen, node, fact)
    if local is None or local.variable.size != 4:
        return False
    return all(_stored_byte(store.lhs, local) == i for i, store in enumerate(stores))



def _consumes(
    codegen: object, node: c.CBinaryOp, statements: tuple[c.CStatement, ...],
    fact: SegmentStackRestoreFact8616, stores: list[c.CAssignment],
) -> bool:
    """Prove exact spill bytes and uninterrupted use in one straight-line region."""
    if not _bound_low_word(codegen, node, stores, fact):
        return False
    starts = [i for i, stmt in enumerate(statements) if stmt is stores[0]]
    if len(starts) != 1 or starts[0] < 1:
        return False
    first = starts[0]
    if first + 1 >= len(statements) or statements[first + 1] is not stores[1]:
        return False
    definition = statements[first - 1]
    if not isinstance(definition, c.CAssignment) or not _stores_register(codegen, definition, stores, cast(str, fact.saved_register)):
        return False
    for stmt in statements[first + 2:]:
        if not _pure_assignment(stmt):
            return False
        if any(child is node for child in _iter_c_nodes_deep_8616(stmt)):
            return True
    return False


def embedded_reload(
    codegen: object, containers: tuple[c.CStatements, ...], fact: SegmentStackRestoreFact8616,
) -> bool:
    """Accept one complete, instruction-bound recomposition inside an expression."""
    if fact.verdict is not SegmentStackRestoreVerdict8616.PROVEN or fact.constant_value is not None:
        return False
    if not isinstance(fact.saved_instruction_addr, int) or not isinstance(fact.saved_register, str):
        return False
    if fact.saved_register != fact.restore_register:
        return False
    saves = _assignments(containers, fact.saved_instruction_addr)
    if len(saves) != 2 or saves[0][0] is not saves[1][0]:
        return False
    nodes = {id(node): node for owner in containers for node in _iter_c_nodes_deep_8616(owner)}
    if any(isinstance(node, c.CGoto) for node in nodes.values()):
        return False
    uses = [node for node in nodes.values() if isinstance(node, c.CBinaryOp)
            and node.op == "Or" and node.tags and node.tags.get("ins_addr") == fact.restore_instruction_addr]
    if len(uses) != 1:
        return False
    statements = cast(tuple[c.CStatement, ...], _unconditional_sequence_8616(saves[0][0]))
    return _consumes(codegen, uses[0], statements, fact, [row[2] for row in saves])

