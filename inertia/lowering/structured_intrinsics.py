# cython: language_level=3, infer_types=True
"""Lower typed structured-codegen intrinsics before C validation.

Layer: Types/Lowering.
Responsibility: consume known pure angr C intrinsics that are not valid C APIs.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.

angr may retain an AIL ``Insert`` expression as an ``_INSERT`` pseudo-call.
This pass lowers complete typed forms to exact x86 little-endian bit
operations. Its separate cleanup helper can remove a standalone form only
after proving that the value is unused and every operand is side-effect free.
Incomplete or effectful forms are retained; rewrite and CLI must not hide them.

The AIL expression owns the Insert widths. angr's post-codegen cast collapsing
drops the narrowing cast on the inserted value when the pseudo-call's synthetic
parameter type equals the cast target, so C types alone cannot prove the field
width. The codegen adapter here carries the AIL widths as typed tags on the
pseudo-call; the lowering reads them first and falls back to C types only for
untagged nodes.
"""

from __future__ import annotations

import dataclasses
import operator
from collections.abc import Callable, Mapping
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.analyses.decompiler.structured_codegen.c import CStructuredCodeGenerator
from angr.sim_type import SimType, SimTypeShort

from inertia.lowering.c_ast_utils import (
    _iter_c_node_occurrences_8616,
    _iter_c_nodes_deep_8616,
    _replace_c_children_8616,
)
from inertia.semantics.callsite_summary import StructuredCallKind8616, structured_call_kind_8616

__all__ = [
    "INSERT_BASE_BITS_TAG_8616",
    "INSERT_VALUE_BITS_TAG_8616",
    "InsertWidths8616",
    "StructuredIntrinsicLoweringStats8616",
    "apply_codegen_insert_widths_8616",
    "is_structured_insert_intrinsic_8616",
    "lower_structured_insert_call_8616",
    "lower_structured_insert_intrinsics_8616",
    "prune_unused_structured_insert_intrinsics_8616",
    "tagged_insert_widths_8616",
]

INSERT_BASE_BITS_TAG_8616: str = "inertia_x86_16_insert_base_bits"
INSERT_VALUE_BITS_TAG_8616: str = "inertia_x86_16_insert_value_bits"

@dataclasses.dataclass(frozen=True, )
class InsertWidths8616:
    """AIL Insert widths carried on angr's ``_INSERT`` pseudo-call.

    ``base_bits`` is the width of the composed base, hence of the Insert result.
    ``value_bits`` is the width of the field written at ``offset`` bytes.
    """

    base_bits: cython.longlong
    value_bits: cython.longlong


@cython.ccall
def _positive_integer_8616(value: object) -> int | None:
    """Return a positive int; reject bools and every other value."""
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


class _CodegenInsertSurface8616(Protocol):
    """Third-party codegen instance fields used by the Insert width adapter."""

    project: object


class _AilInsertValue8616(Protocol):
    """Third-party AIL expression width field read at the codegen boundary."""

    bits: object


class _AilInsert8616(Protocol):
    """Third-party AIL Insert expression fields read at the codegen boundary."""

    bits: object
    value: _AilInsertValue8616


@cython.ccall
def tagged_insert_widths_8616(call: object) -> InsertWidths8616 | None:
    """Return the AIL widths carried on one Insert pseudo-call; None when absent or malformed."""
    # Dynamic boundary: third-party C nodes carry a plain tag dictionary.
    tags = getattr(call, "tags", None)
    if not isinstance(tags, Mapping):
        return None
    base_bits = _positive_integer_8616(tags.get(INSERT_BASE_BITS_TAG_8616))
    value_bits = _positive_integer_8616(tags.get(INSERT_VALUE_BITS_TAG_8616))
    if base_bits is None or value_bits is None:
        return None
    return InsertWidths8616(base_bits, value_bits)


def apply_codegen_insert_widths_8616() -> None:
    """Install an idempotent adapter carrying AIL Insert widths onto angr's ``_INSERT`` pseudo-call."""
    original = cast(Callable[..., structured_c.CExpression], CStructuredCodeGenerator._handle_Expr_Insert)
    if original.__name__ == "_insert_with_width_tags_8616":
        return

    def _insert_with_width_tags_8616(
        self: object,
        expression: _AilInsert8616,
        **kwargs: object,
    ) -> structured_c.CExpression:
        """Keep angr's pseudo-call and attach the AIL base and inserted-field widths."""
        typed_self = cast(_CodegenInsertSurface8616, self)
        # Dynamic boundary: the arch name is a third-party angr attribute.
        if typed_self.project.arch.name != "86_16":
            return original(self, expression, **kwargs)
        base_bits = _positive_integer_8616(expression.bits)
        value_bits = _positive_integer_8616(expression.value.bits)
        if base_bits is None or value_bits is None:
            return original(self, expression, **kwargs)
        result = original(self, expression, **kwargs)
        # The node may share angr's tag container; own the copy before writing.
        result.tags = dict(result.tags)
        result.tags[INSERT_BASE_BITS_TAG_8616] = base_bits
        result.tags[INSERT_VALUE_BITS_TAG_8616] = value_bits
        return result

    CStructuredCodeGenerator._handle_Expr_Insert = _insert_with_width_tags_8616


class _CFunctionStructuredIntrinsics8616(Protocol):
    """Third-party C function root consumed by intrinsic lowering."""

    addr: cython.longlong
    statements: object


class _CodegenStructuredIntrinsics8616(Protocol):
    """Dynamic codegen contract used by intrinsic lowering."""

    cfunc: _CFunctionStructuredIntrinsics8616 | None
    _inertia_structured_intrinsic_lowering_stats_8616: StructuredIntrinsicLoweringStats8616


@dataclasses.dataclass(frozen=True, )
class StructuredIntrinsicLoweringStats8616:
    """Closed evidence counters for unused structured intrinsic removal."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong


@cython.ccall
def is_structured_insert_intrinsic_8616(node: object) -> cython.bint:
    """Return whether a structured call is angr's typed Insert intrinsic."""
    return (
        isinstance(node, structured_c.CFunctionCall)
        and structured_call_kind_8616(node) is StructuredCallKind8616.CODEGEN_INSERT_INTRINSIC
    )


@cython.ccall
def _expression_is_side_effect_free_8616(node: object) -> cython.bint:
    """Return whether evaluating one structured expression has no side effect."""
    candidate: object
    nodes = (node, *_iter_c_nodes_deep_8616(node))
    for candidate in nodes:
        if isinstance(
            candidate,
            (
                structured_c.CAssignment,
                structured_c.CDirtyExpression,
                structured_c.CMultiStatementExpression,
            ),
        ):
            return False
        if isinstance(candidate, structured_c.CFunctionCall) and not is_structured_insert_intrinsic_8616(candidate):
            return False
    return True


@cython.ccall
def _expression_width_bits_8616(expression: object) -> int | None:
    """Return the positive typed width of one structured expression."""
    expression_type = expression.type if isinstance(expression, structured_c.CExpression) else None
    if not isinstance(expression_type, SimType):
        return None
    try:
        width = expression_type.size
    except (AttributeError, ValueError):
        return None
    return width if isinstance(width, int) and width > 0 else None


@cython.ccall
def _insert_value_width_bits_8616(value: object) -> int | None:
    """Return the inserted field width, including typed segment helpers."""
    helper_width: object
    if isinstance(value, structured_c.CFunctionCall) and isinstance(value.callee_target, str):
        helper_width = {
            "SEG_U8": 8,
            "SEG_U16": 16,
            "SEG_U32": 32,
        }.get(value.callee_target.upper())
        if helper_width is not None:
            return helper_width
    return _expression_width_bits_8616(value)


def _decoded_insert_operands_8616(
    call: structured_c.CFunctionCall,
) -> object:
    """Validate Insert operands; return (base, shift, value, base_width, value_width, tagged).

    Tagged widths come from the AIL expression and are authoritative. Untagged
    nodes fall back to the C types, which must themselves prove a consistent form.
    """
    value_width: object
    base_width: object
    raw_args: object = call.args
    if not isinstance(raw_args, (list, tuple)):
        return None
    args: tuple[object, ...] = tuple(raw_args)
    if len(args) != 3:
        return None
    base, offset, value = args
    if not isinstance(offset, structured_c.CConstant) or not isinstance(offset.value, int):
        return None
    tagged = tagged_insert_widths_8616(call)
    result_width = _expression_width_bits_8616(call)
    if tagged is not None:
        # A known C result width must agree with the AIL base width.
        if result_width is not None and result_width != tagged.base_bits:
            return None
        base_width = tagged.base_bits
        value_width = tagged.value_bits
    else:
        base_width = _expression_width_bits_8616(base)
        value_width = _insert_value_width_bits_8616(value)
        if value_width is None:
            return None
        candidate_widths = tuple(width for width in iter((base_width, result_width)) if width is not None)
        if not candidate_widths:
            return None
        base_width = max(candidate_widths)
        if value_width > base_width:
            return None
    shift = offset.value * 8
    if shift < 0 or shift + value_width > base_width:
        return None
    return base, shift, value, base_width, value_width, tagged is not None


@cython.ccall
def lower_structured_insert_call_8616(
    call: object,
) -> structured_c.CExpression | None:
    """Lower one x86 little-endian Insert intrinsic to exact bit operations."""
    decoded: object
    if not is_structured_insert_intrinsic_8616(call):
        return None
    assert isinstance(call, structured_c.CFunctionCall)
    decoded = _decoded_insert_operands_8616(call)
    if decoded is None:
        return None
    base, shift, value, base_width, value_width, tagged = decoded

    base_type = base.type if isinstance(base, structured_c.CExpression) and isinstance(base.type, SimType) else None
    operation_type = base_type or SimTypeShort(False)
    if tagged and _expression_width_bits_8616(base) != base_width:
        # angr types a constant Concat base after its first lane; the result type carries the real width.
        result_type = call.type if isinstance(call.type, SimType) else None
        if result_type is None or result_type.size != base_width:
            return None
        operation_type = result_type
    full_mask = (1 << base_width) - 1
    value_mask = (1 << value_width) - 1
    field_mask = (value_mask << shift) & full_mask
    preserve_mask = full_mask ^ field_mask

    inserted: structured_c.CExpression = structured_c.CBinaryOp(
        "And",
        value,
        structured_c.CConstant(value_mask, operation_type, codegen=call.codegen),
        codegen=call.codegen,
    )
    if shift:
        inserted = structured_c.CBinaryOp(
            "Shl",
            inserted,
            structured_c.CConstant(shift, operation_type, codegen=call.codegen),
            codegen=call.codegen,
        )
    if preserve_mask == 0:
        return inserted
    preserved = structured_c.CBinaryOp(
        "And",
        base,
        structured_c.CConstant(preserve_mask, operation_type, codegen=call.codegen),
        codegen=call.codegen,
    )
    return structured_c.CBinaryOp("Or", preserved, inserted, codegen=call.codegen)


def lower_structured_insert_intrinsics_8616(codegen: object) -> cython.bint:
    """Lower every complete typed Insert pseudo-call in one C function."""
    cfunc: object
    typed_codegen = cast(_CodegenStructuredIntrinsics8616, codegen)
    cfunc = typed_codegen.cfunc
    if cfunc is None or cfunc.statements is None:
        typed_codegen._inertia_structured_intrinsic_lowering_stats_8616 = (
            StructuredIntrinsicLoweringStats8616(0, 0, 0, 0, 0)
        )
        return False
    root = cfunc.statements

    raw_node_ids: set[cython.longlong] = set()
    classified_node_ids: set[cython.longlong] = set()
    materialized_node_ids: set[cython.longlong] = set()

    def transform(node: object) -> object:
        replacement: object
        if not is_structured_insert_intrinsic_8616(node):
            return node
        raw_node_ids.add(id(node))
        replacement = lower_structured_insert_call_8616(node)
        if replacement is None:
            return node
        classified_node_ids.add(id(node))
        materialized_node_ids.add(id(node))
        return replacement

    new_root = transform(root)
    changed = new_root is not root
    if changed:
        cfunc.statements = new_root
    if _replace_c_children_8616(cfunc.statements, transform):
        changed = True
    classified_count = len(classified_node_ids)
    materialized_count = len(materialized_node_ids)
    typed_codegen._inertia_structured_intrinsic_lowering_stats_8616 = (
        StructuredIntrinsicLoweringStats8616(
            raw_fact_count=len(raw_node_ids),
            normalized_fact_count=len(raw_node_ids),
            classified_fact_count=classified_count,
            materialized_count=materialized_count,
            failure_count=max(classified_count - materialized_count, 0),
        )
    )
    return changed


@cython.ccall
def _cvariable_is_unread_elsewhere_8616(
    lhs: structured_c.CVariable,
    identity_occurrence_counts: Mapping[cython.longlong, cython.longlong],
) -> cython.bint:
    """Return whether one exact variable identity has no other AST occurrence."""
    identity = lhs.unified_variable or lhs.variable
    return identity_occurrence_counts.get(id(identity), 0) <= 1


def _unused_insert_statement_8616(
    statement: object,
    identity_occurrence_counts: Mapping[cython.longlong, cython.longlong],
) -> structured_c.CFunctionCall | None:
    """Return a pure standalone Insert intrinsic, otherwise refuse it."""
    if isinstance(statement, structured_c.CExpressionStatement):
        expression = statement.expr
    elif (
        isinstance(statement, structured_c.CAssignment)
        and isinstance(statement.lhs, structured_c.CVariable)
        and _cvariable_is_unread_elsewhere_8616(statement.lhs, identity_occurrence_counts)
    ):
        expression = statement.rhs
    else:
        expression = statement
    if not is_structured_insert_intrinsic_8616(expression):
        return None
    assert isinstance(expression, structured_c.CFunctionCall)
    raw_args: object = expression.args
    if not isinstance(raw_args, (list, tuple)):
        return None
    if not all(_expression_is_side_effect_free_8616(argument) for argument in iter(raw_args)):
        return None
    return expression


@cython.ccall
def _insert_identity_occurrence_counts_8616(root: object) -> object:
    """Count uses of each unified variable identity under the root."""
    node: object
    counts: dict[cython.longlong, cython.longlong] = {}
    for node in _iter_c_node_occurrences_8616(root):
        if isinstance(node, structured_c.CVariable):
            identity = node.unified_variable or node.variable
            identity_id = id(identity)
            counts[identity_id] = counts.get(identity_id, 0) + 1
    return counts


@cython.ccall
def _insert_statement_lists_8616(root: object) -> object:
    """Collect each distinct statement-list node reachable under the root."""
    node: object
    statement_lists: list[structured_c.CStatements] = []
    seen_statement_list_ids: set[cython.longlong] = set()
    for node in (root, *tuple(_iter_c_nodes_deep_8616(root))):
        if not isinstance(node, structured_c.CStatements) or id(node) in seen_statement_list_ids:
            continue
        seen_statement_list_ids.add(id(node))
        statement_lists.append(node)
    return statement_lists


@cython.ccall
def _prune_statement_list_8616(
    statements_node: structured_c.CStatements,
    identity_occurrence_counts: object,
) -> tuple[cython.longlong, cython.longlong, cython.bint]:
    """Drop unused Insert statements; return (raw, dropped, changed)."""
    intrinsic: object
    statement: object
    raw_count = 0
    dropped_count = 0
    old_statements = list(statements_node.statements or ())
    new_statements: list[object] = []
    for statement in old_statements:
        if isinstance(statement, structured_c.CExpressionStatement):
            expression = statement.expr
        elif isinstance(statement, structured_c.CAssignment):
            expression = statement.rhs
        else:
            expression = statement
        if is_structured_insert_intrinsic_8616(expression):
            raw_count += 1
        intrinsic = _unused_insert_statement_8616(statement, identity_occurrence_counts)
        if intrinsic is None:
            new_statements.append(statement)
            continue
        dropped_count += 1
    if operator.ne(len(new_statements), len(old_statements)):
        statements_node.statements = new_statements
        return raw_count, dropped_count, True
    return raw_count, dropped_count, False


@cython.ccall
def prune_unused_structured_insert_intrinsics_8616(codegen: object) -> cython.bint:
    """Remove pure standalone Insert pseudo-calls whose values are unused."""
    cfunc: object
    root: object
    statements_node: object
    typed_codegen = cast(_CodegenStructuredIntrinsics8616, codegen)
    cfunc = typed_codegen.cfunc
    root = cfunc.statements if cfunc is not None else None
    if root is None:
        typed_codegen._inertia_structured_intrinsic_lowering_stats_8616 = (
            StructuredIntrinsicLoweringStats8616(0, 0, 0, 0, 0)
        )
        return False

    raw_count = 0
    classified_count = 0
    changed = False
    identity_occurrence_counts = _insert_identity_occurrence_counts_8616(root)
    for statements_node in _insert_statement_lists_8616(root):
        raw, dropped, list_changed = _prune_statement_list_8616(
            statements_node,
            identity_occurrence_counts,
        )
        raw_count += raw
        classified_count += dropped
        changed = changed or list_changed
    materialized_count = classified_count

    typed_codegen._inertia_structured_intrinsic_lowering_stats_8616 = (
        StructuredIntrinsicLoweringStats8616(
            raw_fact_count=raw_count,
            normalized_fact_count=raw_count,
            classified_fact_count=classified_count,
            materialized_count=materialized_count,
            failure_count=max(classified_count - materialized_count, 0),
        )
    )
    return changed
