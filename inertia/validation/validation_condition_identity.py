# cython: language_level=3, infer_types=True
"""Typed condition identity bridge for final semantic validation.

Layer: Tail validation.
Responsibility: compare proven ConditionIR storage with its final lowered C AST
identity without recovering or rewriting semantics.
Forbidden: semantic recovery, AST mutation, or source/COD/assembly/rendered-C
inspection.

Package ownership contract (canonical inertia/validation package):
Layer: Validation.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

import operator
import re
from collections.abc import Callable
from copy import copy
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import CBinaryOp, CConstant, CExpression, CVariable
from angr.sim_type import SimTypeChar, SimTypeInt, SimTypeLong, SimTypeLongLong, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import IRBinaryValue, IRValue, MemSpace
from inertia.lowering.semantic_cast import (
    CSemanticCast8616,
    declared_variable_type_8616,
    is_identity_semantic_variable_cast_8616,
)
from inertia.structuring.condition_materialization import materialize_condition_ir_expression_8616

from .tail_validation_fingerprint import _expr_fingerprint


class _IntegerTypeBoundary8616(Protocol):
    """Third-party integer type metadata used by Validation."""

    size: int | None
    signed: bool | None


@cython.ccall
def condition_precision_view_fingerprint_8616(
    expression: object,
    fingerprint: Callable[[object], str],
) -> str:
    """Preserve integer views across explicit casts and declaration refinement.

    A same-width variable cast and a variable declared with that destination
    type have identical value interpretations. Keep the width and signedness
    in the immutable token; removing a non-identity cast must not match.
    Other casts retain their original fingerprint, including narrowing casts.
    """
    if isinstance(expression, CBinaryOp):
        lhs = condition_precision_view_fingerprint_8616(expression.lhs, fingerprint)
        rhs = condition_precision_view_fingerprint_8616(expression.rhs, fingerprint)
        return f"{expression.op}({lhs},{rhs})"
    integer_types = (SimTypeChar, SimTypeShort, SimTypeInt, SimTypeLong, SimTypeLongLong)
    variable = expression
    type_ = None
    if isinstance(expression, CSemanticCast8616) and isinstance(expression.expr, CVariable):
        source = expression.src_type
        destination = expression.dst_type
        if not isinstance(source, integer_types) or not isinstance(destination, integer_types):
            return fingerprint(expression)
        try:
            if operator.ne(source.size, destination.size):
                return fingerprint(expression)
        except ValueError:
            return fingerprint(expression)
        variable = expression.expr
        type_ = destination
    elif isinstance(expression, CVariable):
        type_ = declared_variable_type_8616(expression)
    if not isinstance(type_, integer_types):
        return fingerprint(expression)
    try:
        width = type_.size
    except ValueError:
        return fingerprint(expression)
    if not isinstance(width, int) or width <= 0 or not isinstance(type_.signed, bool):
        return fingerprint(expression)
    signedness = "signed" if type_.signed else "unsigned"
    return f"IntegerView({width},{signedness},{fingerprint(variable)})"


@cython.ccall
def _typed_operand_fingerprint_8616(
    operand: object,
    expression: object,
    project: object,
) -> str:
    """Fingerprint one typed operand through final lowering evidence."""
    if isinstance(operand, IRBinaryValue) and isinstance(expression, CBinaryOp):
        lhs = _typed_operand_fingerprint_8616(operand.lhs, expression.lhs, project)
        rhs = _typed_operand_fingerprint_8616(operand.rhs, expression.rhs, project)
        return f"{expression.op}({lhs},{rhs})"
    if isinstance(operand, IRValue):
        direct_global = (
            operand.space is MemSpace.DS
            and operand.expr is None
            and operand.index is None
            and operand.name is None
            and operand.offset >= 0
        )
        if direct_global:
            return f"global:{operand.offset:#x}"
    if isinstance(operand, IRValue) and operand.space is not MemSpace.CONST:
        return str(_expr_fingerprint(expression, project))
    return str(_expr_fingerprint(expression, project))


def _project_equality_sign_views_8616(comparison: CBinaryOp) -> CBinaryOp:
    """Drop same-width signedness views from an equality comparison.

    Only casts whose source and destination share the operand's exact bit
    width project; any width-changing or non-cast operand is preserved
    untouched. The comparison node itself is never mutated.
    """
    operand: object
    operands = []
    changed = False
    for operand in (comparison.lhs, comparison.rhs):
        if isinstance(operand, CSemanticCast8616):
            source = cast(_IntegerTypeBoundary8616, operand.src_type)
            destination = cast(_IntegerTypeBoundary8616, operand.dst_type)
            try:
                same_width = (
                    operator.eq(source.size, destination.size)
                    and source.size is not None
                    and source.size > 0
                )
            except AttributeError:
                same_width = False
            if same_width:
                operands.append(operand.expr)
                changed = True
                continue
        operands.append(operand)
    if not changed:
        return comparison
    return CBinaryOp(
        comparison.op, operands[0], operands[1],
        codegen=comparison.codegen, tags=comparison.tags,
    )


@cython.ccall
def condition_ir_semantic_fingerprint_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
) -> str | None:
    """Fingerprint proven ConditionIR using a detached current-type view.

    Redundant casts may compare equal here without removing their proof from
    the live AST, whose declarations can still be refined before emission.
    """
    expression = materialize_condition_ir_expression_8616(project, codegen, condition)
    signedness = condition.is_signed if condition.is_signed or condition.is_unsigned else None
    expression = project_identity_semantic_casts_8616(expression, required_signedness=signedness)
    if (condition.op in {"eq", "ne"} or condition.is_zero_test) and isinstance(expression, CBinaryOp):
        # Equality at one width is sign-agnostic: a same-width signedness
        # view on either operand changes no machine bit and no equality
        # outcome, and a zero test is an equality against zero. Project those
        # views so the typed fingerprint compares with a candidate whose
        # lowering legitimately dropped the view — the same contract the
        # candidate-side semantic projection applies.
        expression = _project_equality_sign_views_8616(expression)
    if not isinstance(expression, CBinaryOp):
        return None
    lhs = _typed_operand_fingerprint_8616(condition.lhs, expression.lhs, project)
    rhs = _typed_operand_fingerprint_8616(condition.rhs, expression.rhs, project)
    return f"{expression.op}({lhs},{rhs})"


_TRUNCATING_CAST_FINGERPRINT_RE_8616 = re.compile(
    r"SemanticCast\(SimType(?P<source_name>[A-Za-z]+):bits=(?P<source_bits>\d+):signed=(?:true|false)"
    r"(?=->SimType(?P<destination_name>[A-Za-z]+):bits=(?P<destination_bits>\d+):signed=(?:true|false),)"
)


def project_truncating_cast_source_sign_8616(fingerprint: str) -> str:
    """Drop the source signedness of every truncating integer cast in a fingerprint.

    A cast to a narrower integer type keeps the low bits of its source, and
    whether that wider source is signed selects no machine bit. A typed view
    built before its owner's declaration was refined (``unsigned long`` then,
    ``long`` now) therefore compares equal with the view built from the current
    declaration. Widths, type names and the destination signedness stay, and a
    cast that widens or keeps the width, whose result does depend on the source
    signedness, is untouched.
    """

    def _project(match: re.Match[str]) -> str:
        source_bits = int(match.group("source_bits"))
        destination_bits = int(match.group("destination_bits"))
        if destination_bits >= source_bits:
            return match.group(0)
        return f"SemanticCast(SimType{match.group('source_name')}:bits={source_bits}:signed=*"

    return _TRUNCATING_CAST_FINGERPRINT_RE_8616.sub(_project, fingerprint)


@cython.ccall
def project_identity_semantic_casts_8616(
    expression: object,
    *,
    required_signedness: bool | None = None,
) -> object:
    """Project proven cast identities for comparison without mutating live AST.

    This is a current-declaration comparison view, not a rewrite or historical
    fingerprint normalization. Non-identity casts and all operators survive.
    """
    if isinstance(expression, CSemanticCast8616):
        if not is_identity_semantic_variable_cast_8616(expression):
            operand = project_identity_semantic_casts_8616(
                expression.expr, required_signedness=required_signedness,
            )
            if operand is expression.expr:
                return expression
            # Preserve the outer conversion and all metadata; only its proven
            # identity children differ in this detached comparison view.
            projected_cast = copy(expression)
            projected_cast.expr = cast(CExpression, operand)
            return projected_cast
        destination = cast(_IntegerTypeBoundary8616, expression.dst_type)
        if required_signedness is not None and destination.signed is not required_signedness:
            return expression
        return expression.expr
    if not isinstance(expression, CBinaryOp):
        return expression
    lhs = project_identity_semantic_casts_8616(expression.lhs, required_signedness=required_signedness)
    rhs = project_identity_semantic_casts_8616(expression.rhs, required_signedness=required_signedness)
    if lhs is expression.lhs and rhs is expression.rhs:
        return expression
    projected = copy(expression)
    projected.lhs = lhs
    projected.rhs = rhs
    return projected


def _matches_zero_test_8616(condition: ConditionIR, candidate: CBinaryOp) -> bool:
    """Require the same polarity as a one-bit equality comparison against zero."""
    if candidate.op not in {"CmpEQ", "CmpNE"}:
        return False
    # Dynamic angr boundary: a comparison operand need not expose a constant value.
    constant = getattr(candidate.rhs, "value", None)
    if constant not in {0, 1} or condition.op != "eq":
        return False
    operand = condition.rhs
    if not isinstance(operand, IRValue) or operand.space is not MemSpace.CONST or operator.ne(operand.const, 0):
        return False
    return bool(
        (candidate.op == "CmpNE" and constant == 1)
        or (candidate.op == "CmpEQ" and constant == 0)
    )


def _low_byte_bit_zero_stack_slot_8616(candidate: CBinaryOp) -> SimStackVariable | None:
    """Identify the stack word only for the exact two masks (word & 255) & 1."""
    inner = candidate.lhs
    if not isinstance(inner, CBinaryOp) or inner.op != "And":
        return None
    if getattr(inner.rhs, "value", None) != 1:
        return None
    masked = inner.lhs
    if not isinstance(masked, CBinaryOp) or masked.op != "And":
        return None
    if getattr(masked.rhs, "value", None) != 255:
        return None
    if not isinstance(masked.lhs, CVariable):
        return None
    # Dynamic angr boundary: a partial codegen variable may lack its storage binding.
    variable = getattr(masked.lhs, "variable", None)
    if not isinstance(variable, SimStackVariable) or not isinstance(variable.offset, int):
        return None
    return variable


def _project_masked_word_bit_test_8616(
    condition: ConditionIR,
    candidate: object,
    condition_fingerprint: Callable[[object], str],
) -> str | None:
    """Fingerprint a masked-word bit test through the fact's byte view.

    The machine test may be lifted as ``word & 255 & 1`` while the typed
    fact proves ``byte & 1`` on the SAME stack slot: bit 0 of the word IS
    bit 0 of its low byte, and the polarity pair EQ(x,0)/NE(x,1) names the
    same outcome. Build the fact-shaped byte-view predicate from the typed
    operand and fingerprint THAT — every mask, constant and slot address is
    checked, nothing is guessed.
    """
    if not isinstance(candidate, CBinaryOp) or not _matches_zero_test_8616(condition, candidate):
        return None
    word_variable = _low_byte_bit_zero_stack_slot_8616(candidate)
    if word_variable is None:
        return None
    byte_operand = condition.lhs
    if not isinstance(byte_operand, IRValue) or byte_operand.space is not MemSpace.SS:
        return None
    if not isinstance(byte_operand.offset, int) or operator.ne(byte_operand.offset, word_variable.offset):
        return None
    if not isinstance(byte_operand.size, int) or byte_operand.size != 1:
        return None
    codegen = getattr(candidate, "codegen", None)
    if codegen is None:
        return None
    byte_variable = SimStackVariable(
        word_variable.offset, 1, base=word_variable.base,
        name=word_variable.name, region=word_variable.region,
    )
    byte_cvar = CVariable(byte_variable, codegen=codegen)
    word_type = SimTypeChar(False)
    bit_test = CBinaryOp(
        "And", byte_cvar, CConstant(1, word_type, codegen=codegen),
        codegen=codegen,
    )
    comparison = CBinaryOp(
        "CmpEQ", bit_test, CConstant(0, word_type, codegen=codegen),
        codegen=codegen,
    )
    return condition_fingerprint(comparison)


def _matching_integer_view_8616(
    operand: IRValue | IRBinaryValue,
    expression: CSemanticCast8616,
    required_signedness: bool | None,
) -> bool:
    """Check the cast width and signedness against the proven operand."""
    width_bits = operand.size * 8
    source = cast(_IntegerTypeBoundary8616, expression.src_type)
    destination = cast(_IntegerTypeBoundary8616, expression.dst_type)
    try:
        return bool(
            width_bits > 0
            and operator.eq(source.size, width_bits)
            and operator.eq(destination.size, width_bits)
            and (
                required_signedness is None
                or destination.signed is required_signedness
            )
        )
    except AttributeError:
        return False


@cython.ccall
def condition_semantic_view_projection_fingerprint_8616(
    condition: ConditionIR,
    candidate: object,
    *,
    condition_fingerprint: Callable[[object], str],
) -> str | None:
    """Fingerprint a C predicate after proving its explicit casts match typed IR.

    A same-width semantic cast is a typed view of unchanged machine bits.  It
    may therefore be compared with the storage-domain ConditionIR fingerprint,
    but only when its destination signedness agrees with the proven comparison.
    """
    required_signedness: bool | None
    expression: object
    operand: object
    projected_bit_test = _project_masked_word_bit_test_8616(
        condition, candidate, condition_fingerprint,
    )
    if projected_bit_test is not None:
        return projected_bit_test
    if not isinstance(candidate, CBinaryOp):
        return None
    if condition.op not in {
        "eq", "ne", "slt", "sle", "sgt", "sge", "ult", "ule", "ugt", "uge",
    }:
        return None
    required_signedness = (
        condition.op.startswith("s")
        if condition.op not in {"eq", "ne"}
        else None
    )
    identity_projection = cast(CBinaryOp, project_identity_semantic_casts_8616(
        candidate, required_signedness=required_signedness,
    ))
    if identity_projection is not candidate:
        return condition_fingerprint(identity_projection)
    if not isinstance(candidate.lhs, CSemanticCast8616) and not isinstance(
        candidate.rhs,
        CSemanticCast8616,
    ):
        return None
    projected: list[str] = []
    for operand, expression in (
        (condition.lhs, candidate.lhs),
        (condition.rhs, candidate.rhs),
    ):
        if not isinstance(expression, CSemanticCast8616):
            projected.append(condition_fingerprint(expression))
            continue
        if not isinstance(operand, (IRValue, IRBinaryValue)):
            return None
        if not _matching_integer_view_8616(operand, expression, required_signedness):
            return None
        projected.append(condition_fingerprint(expression.expr))
    return f"{candidate.op}({projected[0]},{projected[1]})"
