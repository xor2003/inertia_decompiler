# cython: language_level=3, infer_types=True
"""Preserve explicit AIL arithmetic types at native C construction.

Layer: Types/Lowering.
Responsibility: consume proven scalar operation widths and signedness before
native C type inference can replace them with DOS int-sized operand types, and
keep the bits of a value that a wider conversion takes.
Consumes alias, widening, and typed facts at the native codegen boundary.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations
import cython

from angr.ailment.expression import BinaryOp, Const, Convert
from angr.analyses.decompiler.structured_codegen.c import (
    CBinaryOp,
    CConstant,
    CExpression,
    CTypeCast,
    CUnaryOp,
)
from angr.sim_type import SimTypeNum

from .semantic_cast import CSemanticCast8616
import operator

_DWORD_BITS = 32
_WORD_BITS = 16
_BYTE_BITS = 8
#: Widths whose reduction is a named C integer type. A flag bit has none.
_REDUCIBLE_WIDTHS_8616 = frozenset({_BYTE_BITS, _WORD_BITS, _DWORD_BITS})
#: Operations C evaluates in a wider integer than their narrower operands.
_CARRYING_OPS_8616 = frozenset({"Add", "Sub", "Mul", "Shl", "Or", "Xor", "Neg", "BitwiseNeg"})


@cython.ccall
def lower_native_integer_operation_8616(expression: BinaryOp, native: CExpression) -> CExpression | None:
    """Keep word/dword shifts and dword division at their proven native widths.

    Shifts operate on unsigned bitvectors even when a sign-extended value feeds
    them. Division instead consumes the signedness explicitly supplied by AIL.
    Variable shifts are refused until their valid-count contract is available.
    """
    non_scalar = expression.floating_point or expression.vector_count is not None or expression.vector_size is not None
    if non_scalar or not isinstance(native, CBinaryOp):
        return None
    if operator.eq(expression.bits, _WORD_BITS):
        return _lower_native_word_shift_8616(expression, native)
    if operator.ne(expression.bits, _DWORD_BITS):
        return None
    left, right = expression.operands
    if operator.ne(left.bits, _DWORD_BITS):
        return None
    if expression.op == "Shl":
        if not isinstance(right, Const) or not isinstance(right.value, int) or not 0 <= right.value < _DWORD_BITS:
            return None
        signed = False
        rhs = native.rhs
    elif expression.op in {"Div", "Mod"} and operator.eq(right.bits, _DWORD_BITS):
        signed = expression.signed
        rhs = CSemanticCast8616(None, SimTypeNum(_DWORD_BITS, signed), native.rhs, codegen=native.codegen)
    else:
        return None
    lhs = CSemanticCast8616(None, SimTypeNum(_DWORD_BITS, signed), native.lhs, codegen=native.codegen)
    return CBinaryOp(expression.op, lhs, rhs, codegen=native.codegen, tags=native.tags)


@cython.ccall
def _lower_native_word_shift_8616(expression: BinaryOp, native: CBinaryOp) -> CExpression | None:
    """Widen byte-derived operands before DOS promotion, then restore the word.

    Unsigned word operands stay unsigned on a 16-bit C implementation. On a
    32-bit host their largest supported intermediate, 65535 << 15, remains
    within signed int32; the final conversion preserves native truncation.
    No memory reads, argument identities, or nonliteral counts are inferred.
    """
    left, right = expression.operands
    if expression.op != "Shl" or operator.ne(native.op, expression.op) or operator.ne(left.bits, _WORD_BITS):
        return None
    if not isinstance(right, Const) or not isinstance(right.value, int) or not 0 <= right.value < _WORD_BITS:
        return None
    type_ = SimTypeNum(_WORD_BITS, False)
    lhs = CSemanticCast8616(None, type_, native.lhs, codegen=native.codegen)
    shifted = CBinaryOp("Shl", lhs, native.rhs, codegen=native.codegen, tags=native.tags)
    return CSemanticCast8616(None, type_, shifted, codegen=native.codegen, tags=native.tags)


@cython.ccall
def _is_all_ones_mask_8616(operand: object, bits: cython.longlong) -> cython.bint:
    """Return whether one native expression is ``value & all ones`` of ``bits`` bits."""
    mask: cython.longlong = (1 << bits) - 1
    side: object
    if not isinstance(operand, CBinaryOp) or operand.op != "And":
        return False
    for side in (operand.lhs, operand.rhs):
        if isinstance(side, CConstant) and isinstance(side.value, int) and side.value == mask:
            return True
    return False


@cython.ccall
def _arithmetic_below_casts_8616(operand: object, bits: cython.longlong) -> object | None:
    """Return the arithmetic below the cosmetic casts of one native operand, or ``None`` when there is none.

    C evaluates a sum, difference, product, shift, combination or negation of
    narrower values in a wider integer, whatever type the native generator gives
    the result. A load, a variable, a literal, a call and a mask of the whole
    width hold their value and are not arithmetic here.
    """
    while type(operand) is CTypeCast:
        operand = operand.expr
    if isinstance(operand, CBinaryOp):
        return None if _is_all_ones_mask_8616(operand, bits) or operand.op not in _CARRYING_OPS_8616 else operand
    if isinstance(operand, CUnaryOp) and operand.op in _CARRYING_OPS_8616:
        return operand
    return None


@cython.ccall
def lower_native_widening_conversion_8616(expression: Convert, native: CExpression) -> CExpression | None:
    """Keep the bits of a value that a wider conversion takes.

    The native cast of a widening conversion is a same-size cast of the 16-bit C
    type model, which native cast cleanup removes, so arithmetic on narrower
    values would reach the wider value with its carry. An unsigned value is
    reduced by the mask of its width, the way the native generator reduces a
    non-standard width; a signed one by a semantic cast, which also extends the
    sign. A conversion that does not widen, whose source has no C width, or
    whose operand is not arithmetic is left as is.
    """
    bits: object = expression.from_bits
    reduced: CExpression
    if expression.to_bits <= bits or bits not in _REDUCIBLE_WIDTHS_8616:
        return None
    if not isinstance(native, CTypeCast):
        return None
    if _arithmetic_below_casts_8616(native.expr, expression.from_bits) is None:
        return None
    if expression.is_signed:
        reduced = CSemanticCast8616(
            native.src_type, SimTypeNum(expression.from_bits, True), native.expr,
            codegen=native.codegen, tags=native.tags,
        )
    else:
        reduced = CBinaryOp(
            "And", native.expr,
            CConstant((1 << expression.from_bits) - 1, native.src_type, codegen=native.codegen, tags=native.tags),
            codegen=native.codegen, tags=native.tags,
        )
    return CTypeCast(
        native.src_type, native.dst_type, reduced, codegen=native.codegen, tags=native.tags,
    )
