"""Project exact outgoing stack byte stores to word call arguments.

Layer: Lowering.
Responsibility: bind native PUSH locations and a proved call position to
the current structured byte carriers before wrapping the call's SP writes.
"""

from __future__ import annotations

from angr.analyses.decompiler.structured_codegen import c as cg
from angr.sim_type import SimTypeFunction, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable, SimTemporaryVariable

from inertia.alias.call_stack_positions import CallStackPosition8616
from inertia.semantics.callsite_summary import CallsiteSummary8616

from .call_stack_input_contracts import call_stack_argument_is_stable_8616, call_stack_value_size_8616


def _stack_storage_is_current_8616(value: cg.CVariable, variable: SimStackVariable) -> bool:
    """Require the rendered variable to denote the same stack storage."""
    unified = value.unified_variable
    return unified is None or (
        isinstance(unified, SimStackVariable)
        and (unified.base, unified.region, unified.offset, unified.size)
        == (variable.base, variable.region, variable.offset, variable.size)
    )


def _recover_argument_lanes_8616(
    statements: list[object], stop: int, sites_at_offsets: dict[int, int], function_addr: int,
) -> dict[int, cg.CVariable] | None:
    """Find the last local byte store at every proved outgoing offset."""
    lanes: dict[int, cg.CVariable] = {}
    for statement in reversed(statements[:stop]):
        if not isinstance(statement, cg.CAssignment) or not isinstance(statement.lhs, cg.CVariable):
            return None
        if not call_stack_argument_is_stable_8616(statement.rhs):
            return None
        variable = statement.lhs.variable
        if isinstance(variable, (SimRegisterVariable, SimTemporaryVariable)):
            continue
        if (not isinstance(variable, SimStackVariable) or variable.base != "bp" or variable.region != function_addr
                or not _stack_storage_is_current_8616(statement.lhs, variable)):
            return None
        for offset, site in sites_at_offsets.items():
            if offset in lanes or not variable.offset <= offset < variable.offset + variable.size:
                continue
            if (variable.size != 1 or variable.offset != offset
                    or call_stack_value_size_8616(statement.lhs.type) != 1
                    or statement.tags.get("ins_addr") != site):
                return None
            lanes[offset] = statement.lhs
        if len(lanes) == len(sites_at_offsets):
            return lanes
    return None


def _owns_call_8616(statement: object, call: cg.CFunctionCall) -> bool:
    """Admit a standalone call or a direct assignment of its result."""
    if isinstance(statement, cg.CExpressionStatement):
        return statement.expr is call
    return statement is call or (isinstance(statement, cg.CAssignment) and statement.rhs is call)


def project_call_stack_word_arguments_8616(
    codegen: object, call: cg.CFunctionCall, nodes: tuple[object, ...],
    position: CallStackPosition8616, summary: CallsiteSummary8616,
) -> tuple[object, ...] | None:
    """Project signedness-typed words from adjacent, still-live stack bytes."""
    prototype = call.callee_func.prototype
    if not isinstance(prototype, SimTypeFunction) or prototype.variadic or not prototype.args:
        return None
    arg_types = tuple(prototype.args)
    if not all(isinstance(arg, SimTypeShort) and arg.size == 16 for arg in arg_types):
        return None
    if (summary.callsite_addr != position.callsite_addr or summary.target_addr != position.target_addr
            or summary.arg_count != len(arg_types) or tuple(summary.arg_widths) != (2,) * len(arg_types)):
        return None
    push_sites = tuple(reversed(summary.push_arg_instruction_addrs))
    if len(push_sites) != len(arg_types) or len(set(push_sites)) != len(push_sites):
        return None
    slots = tuple(position.caller_before_offset + 2 * index for index in range(len(arg_types)))
    sites_at_offsets = {offset + lane: site for offset, site in zip(slots, push_sites, strict=True) for lane in (0, 1)}
    owners = [(node.statements, index) for node in nodes if isinstance(node, cg.CStatements)
              for index, statement in enumerate(node.statements) if _owns_call_8616(statement, call)]
    if len(owners) != 1:
        return None
    statements, stop = owners[0]
    lanes = _recover_argument_lanes_8616(statements, stop, sites_at_offsets, position.function_addr)
    if lanes is None:
        return None
    return tuple(_stack_word_8616(codegen, lanes[slot], lanes[slot + 1], ty)
                 for slot, ty in zip(slots, arg_types, strict=True))


def _stack_word_8616(codegen: object, low: cg.CVariable, high: cg.CVariable, ty: SimTypeShort) -> object:
    """Compose two byte lanes in 8086 little-endian order with unsigned shifts."""
    arch = low.codegen.project.arch
    word = SimTypeShort(signed=False).with_arch(arch)
    low_word = cg.CTypeCast(None, word, low, codegen=codegen)
    high_word = cg.CTypeCast(None, word, high, codegen=codegen)
    low_value = cg.CBinaryOp("And", low_word, cg.CConstant(0xff, word, codegen=codegen), codegen=codegen)
    high_value = cg.CBinaryOp("And", high_word, cg.CConstant(0xff, word, codegen=codegen), codegen=codegen)
    high_part = cg.CBinaryOp("Shl", high_value, cg.CConstant(8, word, codegen=codegen), codegen=codegen)
    composed = cg.CBinaryOp("Or", low_value, high_part, codegen=codegen)
    return cg.CTypeCast(None, ty, composed, codegen=codegen)
