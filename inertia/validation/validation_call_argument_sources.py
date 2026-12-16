# cython: language_level=3, infer_types=True
"""Validate exact stack dependencies of materialized call arguments.

Layer: Tail validation.
Responsibility: compare binary-proven one-push argument source dependencies
with the final structured C argument without mutating or repairing the AST.

Consumes alias, widening, and typed facts through callsite summaries. Do not
recover semantics from COD, source, assembly, or rendered C text.

Package ownership contract (canonical inertia/validation package):
Layer: Validation.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

import builtins
import dataclasses
import logging
import operator
import os
from enum import StrEnum

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CBinaryOp,
    CConstant,
    CFunctionCall,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_variable import SimStackVariable

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.stack_function_coordinates import final_c_function_machine_bp_offset_8616
from inertia.semantics.callsite_argument_value_sources import call_argument_stack_value_source_8616
from inertia.semantics.callsite_summary import CallsitePushSourceKind8616, CallsiteSummary8616

from .call_argument_copy_dependencies import call_argument_copy_dependencies_8616
from .validation_stack_projection import validated_stack_projection_fact_8616

_LOG_8616 = logging.getLogger(__name__)


class CallArgumentSourceIssueKind8616(StrEnum):
    """Typed final-call source dependency failures."""

    STACK_DEPENDENCY_MISMATCH = "stack-dependency-mismatch"


@dataclasses.dataclass(frozen=True, order=True, )
class CallArgumentSourceDependencyFact8616:
    """One exact binary-to-C stack dependency comparison."""

    argument_index: cython.longlong
    expected_stack_offsets: tuple[int, ...]
    actual_stack_offsets: tuple[int, ...]

    @property
    def materialized(self) -> cython.bint:
        """Return whether every proven source dependency survives in C."""
        return set(self.expected_stack_offsets).issubset(self.actual_stack_offsets)


@dataclasses.dataclass(frozen=True, order=True, )
class CallArgumentSourceIssue8616:
    """One final call argument that lost a binary-proven stack dependency."""

    kind: CallArgumentSourceIssueKind8616
    callsite_addr: cython.longlong
    target_addr: cython.longlong
    argument_index: cython.longlong
    expected_stack_offsets: tuple[int, ...]
    actual_stack_offsets: tuple[int, ...]

    def token(self) -> str:
        """Return a deterministic failure token for tail-validation reports."""
        expected = _stack_offsets_token_8616(self.expected_stack_offsets)
        actual = _stack_offsets_token_8616(self.actual_stack_offsets)
        return (
            f"call-argument-source:{self.kind}:callsite={self.callsite_addr:#x}:"
            f"target={self.target_addr:#x}:arg={self.argument_index}:"
            f"expected-bp={expected}:actual-bp={actual}"
        )


def _stack_offsets_token_8616(offsets: tuple[int, ...]) -> str:
    """Render sorted BP-relative offsets for a stable issue token."""
    return ",".join(f"{offset:+#x}" for offset in iter(offsets)) if offsets else "none"


def _stack_offsets_from_push_source_8616(source: object) -> tuple[cython.longlong, ...]:
    """Collect exact BP-relative leaves from one structured push source."""
    offsets: set[cython.longlong] = set()

    def visit(value: object) -> None:
        child: object
        if not isinstance(value, (tuple, list)):
            return
        if (
            len(value) >= 2
            and value[0]
            in {
                CallsitePushSourceKind8616.BP_VALUE.value,
                CallsitePushSourceKind8616.BP_ADDRESS.value,
                CallsitePushSourceKind8616.BP_INDEX_ADDRESS.value,
            }
            and isinstance(value[1], int)
        ):
            offsets.add(value[1])
        children = value[1:] if value and isinstance(value[0], str) else value
        for child in children:
            visit(child)

    visit(source)
    return tuple(sorted(offsets))


@cython.ccall
def _field_stack_offset_8616(codegen: object, node: object) -> int | None:
    """Return the machine-BP offset of one field of a stack object, else ``None``.

    A field sits ``field_offset`` bytes above its variable, so an argument that
    addresses the field depends on that range and not on the whole object its
    variable declares. A field reached through a pointer reads the pointer's
    target, which is not stack storage: the pointer variable keeps its own
    offset. An inexact field offset or an object the coordinate owner cannot
    place also keep the variable's own offset.
    """
    base: object
    if not isinstance(node, CVariableField) or node.var_is_ptr:
        return None
    base = node.variable
    if not isinstance(base, CVariable):
        return None
    variable = base.variable
    if not isinstance(variable, SimStackVariable) or variable.base != "bp":
        return None
    field_offset = node.field.offset
    if not isinstance(field_offset, int) or isinstance(field_offset, bool) or field_offset < 0:
        return None
    bp_offset = final_c_function_machine_bp_offset_8616(codegen, variable)
    if not isinstance(bp_offset, int) or isinstance(bp_offset, bool):
        return None
    return bp_offset + field_offset


@cython.ccall
def _stack_offsets_from_c_argument_8616(
    codegen: object,
    argument: object,
) -> tuple[cython.longlong, ...]:
    """Collect direct BP-relative storage identities from a final C argument.

    A stack variable that a field of it already places is not a dependency of
    its own: the field is the storage the argument addresses.
    """
    projected_offset: object
    field_offset: object
    node: object
    projected_offset = _stack_byte_projection_offset_8616(codegen, argument)
    if projected_offset is not None:
        return (projected_offset,)

    offsets: set[cython.longlong] = set()
    field_bases: set[cython.longlong] = set()
    for node in _iter_c_nodes_deep_8616(argument):
        field_offset = _field_stack_offset_8616(codegen, node)
        if field_offset is None:
            continue
        offsets.add(field_offset)
        assert isinstance(node, CVariableField)
        field_bases.add(id(node.variable))
    for node in _iter_c_nodes_deep_8616(argument):
        if not isinstance(node, CVariable) or id(node) in field_bases:
            continue
        variable = node.variable
        if isinstance(variable, SimStackVariable) and variable.base == "bp":
            bp_offset = final_c_function_machine_bp_offset_8616(codegen, variable)
            if isinstance(bp_offset, int):
                offsets.add(bp_offset)
    return tuple(sorted(offsets))


@cython.ccall
def _node_classes_8616(argument: object) -> tuple[str, ...]:
    """Describe every node below one final C argument with its structured evidence."""
    described: list[str] = []
    for node in _iter_c_nodes_deep_8616(argument):
        text = type(node).__name__
        if isinstance(node, CVariableField):
            text += f"(offset={node.field.offset},ptr={bool(node.var_is_ptr)},base={type(node.variable).__name__})"
        elif isinstance(node, CVariable):
            variable = node.variable
            if isinstance(variable, SimStackVariable):
                text += f"(name={variable.name},base={variable.base},offset={variable.offset},size={variable.size})"
        elif isinstance(node, CUnaryOp):
            text += f"({node.op})"
        described.append(text)
    return tuple(described)


@cython.ccall
def _debug_argument_sources_8616(
    facts: tuple[CallArgumentSourceDependencyFact8616, ...], arguments: tuple[object, ...],
) -> None:
    """Log the nodes of every argument that lost a proven stack dependency (env-gated)."""
    fact: CallArgumentSourceDependencyFact8616
    if not os.environ.get("INERTIA_DEBUG_CALL_ARGUMENT_SOURCES"):
        return
    for fact in iter(facts):
        if fact.materialized:
            continue
        _LOG_8616.warning(
            "[call-argument-source] arg=%d expected=%s actual=%s nodes=%s",
            fact.argument_index,
            _stack_offsets_token_8616(fact.expected_stack_offsets),
            _stack_offsets_token_8616(fact.actual_stack_offsets),
            _node_classes_8616(arguments[fact.argument_index]),
        )


@cython.ccall
def _stack_byte_projection_offset_8616(
    codegen: object,
    argument: object,
) -> int | None:
    """Return the exact BP view selected by typed evidence or a right shift."""
    projection: object
    projection = validated_stack_projection_fact_8616(argument)
    if projection is not None:
        return int(projection.view_offset)
    while isinstance(argument, CTypeCast):
        argument = argument.expr
    if not isinstance(argument, CBinaryOp) or argument.op != "Shr":
        return None
    shift = argument.rhs
    if not isinstance(shift, CConstant) or not isinstance(shift.value, int):
        return None
    if shift.value < 0 or shift.value % 8 != 0:
        return None

    source = argument.lhs
    while isinstance(source, CTypeCast):
        source = source.expr
    if not isinstance(source, CVariable):
        return None
    variable = source.variable
    byte_index = shift.value // 8
    if (
        not isinstance(variable, SimStackVariable)
        or variable.base != "bp"
        or not isinstance(variable.offset, int)
        or not isinstance(variable.size, int)
        or byte_index >= variable.size
    ):
        return None
    bp_offset = final_c_function_machine_bp_offset_8616(codegen, variable)
    return bp_offset + byte_index if isinstance(bp_offset, int) else None


def call_argument_source_stack_dependencies_8616(
    summary: CallsiteSummary8616,
) -> tuple[tuple[int, ...], ...] | None:
    """Return C-order stack dependencies for an exact one-push interface."""
    sources = summary.push_arg_sources
    widths = summary.arg_widths
    if (
        not isinstance(summary.arg_count, int)
        or summary.arg_count <= 0
        or operator.ne(summary.arg_count, len(sources))
        or operator.ne(len(widths), len(sources))
        or any(source is None for source in iter(sources))
    ):
        return None
    return tuple(
        _stack_offsets_from_push_source_8616(source)
        for source in builtins.iter(reversed(sources))
    )


def _argument_dependencies_8616(
    codegen: object, call: CFunctionCall | None, summary: CallsiteSummary8616,
    index: int, expected: tuple[int, ...], expression: object, root: object,
) -> tuple[int, ...]:
    """Revalidate direct identities, then consider an exact pushed word copy."""
    actual = _stack_offsets_from_c_argument_8616(codegen, expression)
    if actual == expected or call is None or root is None:
        return actual
    sources = tuple(summary.push_arg_sources or ())
    sites = tuple(summary.push_arg_instruction_addrs or ())
    if len(sources) != len(sites) or not 0 <= index < len(sources):
        return actual
    source = call_argument_stack_value_source_8616(sources[-1 - index])
    site = sites[-1 - index]
    if source is None or source.width != 2 or type(site) is not int:
        return actual

    def stack_offset(node: CVariable) -> int | None:
        """Use the final function's canonical BP mapping for byte-source leaves."""
        variable = node.variable
        if not isinstance(variable, SimStackVariable) or variable.base != "bp":
            return None
        return final_c_function_machine_bp_offset_8616(codegen, variable)

    copied = call_argument_copy_dependencies_8616(root, call, expression, site, stack_offset)
    return copied if copied == expected else actual


def call_argument_source_dependency_facts_8616(
    codegen: object,
    summary: CallsiteSummary8616,
    arguments: tuple[object, ...],
    call: CFunctionCall | None = None,
    root: object = None,
) -> tuple[CallArgumentSourceDependencyFact8616, ...]:
    """Compare every classified source dependency with final C arguments."""
    dependencies: object
    dependencies = call_argument_source_stack_dependencies_8616(summary)
    if dependencies is None or operator.ne(len(arguments), len(dependencies)):
        return ()
    facts = tuple(
        CallArgumentSourceDependencyFact8616(
            argument_index=index,
            expected_stack_offsets=expected,
            actual_stack_offsets=_argument_dependencies_8616(codegen, call, summary, index, expected, arguments[index], root),
        )
        for index, expected in builtins.iter(enumerate(dependencies))
        if expected
    )
    _debug_argument_sources_8616(facts, arguments)
    return facts


__all__ = [
    "CallArgumentSourceDependencyFact8616",
    "CallArgumentSourceIssue8616",
    "CallArgumentSourceIssueKind8616",
    "call_argument_source_dependency_facts_8616",
    "call_argument_source_stack_dependencies_8616",
]
