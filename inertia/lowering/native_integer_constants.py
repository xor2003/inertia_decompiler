# cython: language_level=3, infer_types=True
"""Evaluate integer constants while their native bit-width proof is available.

Layer: Types/Lowering, native codegen compatibility boundary.
Responsibility: preserve AIL modular arithmetic and dispatch explicit operation
types before native simplification removes casts, and keep the bits of a value
that a wider conversion takes; below the address of a memory access the native
shape stays, because the later lowerings read it to name the storage. No
store-width recovery, rendered-text matching,
signedness inference or instruction interpretation.
Consumes alias, widening, and typed facts at the native codegen boundary.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations
import typing
import cython

import operator
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol, cast

from angr.ailment.expression import BinaryOp, Const, Convert, Load, Register, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Store
from angr.analyses.decompiler.structured_codegen.c import (
    CConstant,
    CExpression,
    CStructuredCodeGenerator,
    CTypeCast,
    MakeTypecastsImplicit,
)
from angr.sim_type import SimType, SimTypeChar, SimTypeInt, SimTypeNum

from .native_integer_operations import (
    lower_native_integer_operation_8616,
    lower_native_widening_conversion_8616,
)
from .semantic_cast import CSemanticCast8616
import dataclasses

_INTEGER_TYPES = (SimTypeChar, SimTypeInt, SimTypeNum)
# Dynamic angr generator attribute: the chain of AIL nodes being handled, outermost first.
_HANDLE_PATH_8616 = "_inertia_handle_path_8616"
_INTEGER_OPERATIONS: dict[str, Callable[[int, int], cython.longlong]] = {
    "Add": operator.add, "Sub": operator.sub, "Mul": operator.mul,
    "And": operator.and_, "Or": operator.or_, "Xor": operator.xor,
}


@cython.ccall
def _same_pure_native_register_value_8616(left: object, right: object) -> cython.bint:
    """Recognize identical register reads or immutable SSA register values."""
    if isinstance(left, Register) and isinstance(right, Register):
        return bool(left.reg_offset == right.reg_offset)
    if isinstance(left, VirtualVariable) and isinstance(right, VirtualVariable):
        return bool(
            left.category is VirtualVariableCategory.REGISTER
            and right.category is VirtualVariableCategory.REGISTER
            and left.varid == right.varid
            and left.oident == right.oident
        )
    return False


@cython.ccall
def native_integer_constant_value_8616(expression: BinaryOp) -> int | None:
    """Evaluate literals or a pure register XOR cancellation at native width.

    Register reads in one expression share a machine state; equal SSA register
    identifiers denote one immutable value. Loads, calls, dirty expressions and
    composite operands have no such proof here and remain unevaluated.
    """
    operation: object
    operation = _INTEGER_OPERATIONS.get(expression.op)
    bits = expression.bits
    non_scalar = expression.floating_point or expression.vector_count is not None or expression.vector_size is not None
    if operation is None or non_scalar or not isinstance(bits, int) or bits <= 0:
        return None
    left, right = expression.operands
    if left.bits != bits or right.bits != bits:
        return None
    if expression.op == "Xor" and _same_pure_native_register_value_8616(left, right):
        return 0
    if not isinstance(left, Const) or not isinstance(right, Const):
        return None
    if not isinstance(left.value, int) or not isinstance(right.value, int):
        return None
    modulus = 1 << bits
    value = operation(left.value, right.value) & (modulus - 1)
    if expression.signed and value >= modulus // 2:
        value -= modulus
    return value


@cython.dataclasses.dataclass()
class NativeIntegerConstantReport8616:
    """Census of candidate expressions and exactly evaluated integer values."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0


class _CodegenReportBoundary8616(Protocol):
    """Owned evaluation report attached to the third-party code generator."""

    _inertia_integer_constant_report_8616: NativeIntegerConstantReport8616


@cython.ccall
def _report_8616(codegen: object) -> NativeIntegerConstantReport8616:
    """Return the owned aggregate census at the native codegen boundary."""
    boundary = cast(_CodegenReportBoundary8616, codegen)
    try:
        return boundary._inertia_integer_constant_report_8616
    except AttributeError:
        report = NativeIntegerConstantReport8616()
        boundary._inertia_integer_constant_report_8616 = report
        return report


def fold_unsigned_narrowing_constant_8616(destination: SimType, expression: CTypeCast) -> CConstant | None:
    """Evaluate an integer literal only under an exact unsigned narrowing proof."""
    source = expression.src_type
    converted = expression.dst_type
    literal = expression.expr
    if not isinstance(literal, CConstant) or not isinstance(literal.value, int):
        return None
    if not all(isinstance(type_, _INTEGER_TYPES) for type_ in iter((source, converted, destination))):
        return None
    converted_integer = cast(SimTypeChar | SimTypeInt | SimTypeNum, converted)
    destination_integer = cast(SimTypeChar | SimTypeInt | SimTypeNum, destination)
    if converted_integer.signed is not False or destination_integer.signed is not False:
        return None
    try:
        source_bits, converted_bits, destination_bits = source.size, converted.size, destination.size
    except ValueError:
        return None
    if not isinstance(source_bits, int) or not isinstance(converted_bits, int):
        return None
    if not 0 < converted_bits < source_bits or destination_bits != converted_bits:
        return None
    value = literal.value & ((1 << converted_bits) - 1)
    return CConstant(value, converted, codegen=expression.codegen, tags=expression.tags)


def apply_native_unsigned_constant_casts_8616() -> None:
    """Preserve required conversions and exact constants during cast cleanup."""
    original = cast(Callable[[SimType, CExpression], CExpression], MakeTypecastsImplicit.collapse)
    if original.__name__ == "_collapse_unsigned_constants_8616":
        return

    def _collapse_unsigned_constants_8616(
        _cls: type[MakeTypecastsImplicit], destination: SimType, expression: CExpression,
    ) -> CExpression:
        """Retain machine conversions and fold only proven literal conversions."""
        replacement: object
        # A machine conversion is not a cosmetic contextual promotion. In
        # particular, removing an unsigned-word conversion before a shift
        # reintroduces signed DOS-int promotion of an unsigned byte.
        if isinstance(expression, CSemanticCast8616):
            return expression
        result = original(destination, expression)
        if type(expression) is not CTypeCast or result is not expression.expr:
            return result
        if expression.codegen.project.arch.name != "86_16":
            return result
        report = _report_8616(expression.codegen)
        report.raw_fact_count += 1
        replacement = fold_unsigned_narrowing_constant_8616(destination, expression)
        if replacement is None:
            return result
        report.normalized_fact_count += 1
        report.classified_fact_count += 1
        report.materialized_count += 1
        return replacement

    # Installing a classmethod is a dynamic third-party descriptor boundary.
    cast(Any, MakeTypecastsImplicit).collapse = classmethod(_collapse_unsigned_constants_8616)


@cython.ccall
def _below_memory_address_8616(codegen: object, expression: Convert) -> cython.bint:
    """Return whether a conversion lies below the address of a load or a store.

    The nearest access on the handled chain decides: below its address the
    expression is not a value to reduce, below its stored or loaded value it is.
    A chain without the conversion names no access above it.
    """
    path: object
    node: object
    path = getattr(codegen, _HANDLE_PATH_8616, None)
    if not isinstance(path, list) or not path:
        return False
    position = len(path) - 1
    # AIL node wrappers compare by value: the same node reached twice is not the same object.
    while position > 0 and not bool(path[position] == expression):
        position -= 1
    while position > 0:
        position -= 1
        node = path[position]
        if isinstance(node, (Load, Store)):
            return bool(path[position + 1] == node.addr)
    return False


def apply_native_handle_path_8616() -> None:
    """Keep the chain of AIL nodes the native generator handles, outermost first."""
    dispatch = CStructuredCodeGenerator._handle
    if dispatch.__name__ == "_handle_under_path_8616":
        return

    def _handle_under_path_8616(
        self: CStructuredCodeGenerator, node: object, is_expr: bool = True, lvalue: bool = False,
        likely_signed: bool = False, type_: SimType | None = None, ref: bool = False,
    ) -> object:
        """Handle one AIL node below the nodes it is part of, with the parameters of the native dispatch."""
        # Dynamic angr generator boundary: the chain lives on the instance that handles the nodes.
        path = getattr(self, _HANDLE_PATH_8616, None)
        if path is None:
            path = []
            setattr(self, _HANDLE_PATH_8616, path)
        path.append(node)
        try:
            # The native dispatch takes its parameters in this order.
            return dispatch(self, node, is_expr, lvalue, likely_signed, type_, ref)
        finally:
            path.pop()

    cast(Any, CStructuredCodeGenerator)._handle = _handle_under_path_8616


def apply_native_widening_conversions_8616() -> None:
    """Reduce the operand of a wider conversion to its bits at native C construction."""
    original = CStructuredCodeGenerator._handle_Expr_Convert
    if original.__name__ == "_handle_widening_conversion_8616":
        return
    apply_native_handle_path_8616()

    def _handle_widening_conversion_8616(
        self: CStructuredCodeGenerator, expression: Convert, **kwargs: object,
    ) -> CExpression:
        """Reduce a value to its own bits before the native wider conversion takes it.

        Below the address of a memory access the conversion is not a value: it
        keeps the shape the native generator built.
        """
        native = cast(CExpression, original(self, expression, **kwargs))
        if self.project.arch.name != "86_16":
            return native
        report = _report_8616(self)
        report.raw_fact_count += 1
        if _below_memory_address_8616(self, expression):
            return native
        replacement = lower_native_widening_conversion_8616(expression, native)
        if replacement is None:
            return native
        report.normalized_fact_count += 1
        report.classified_fact_count += 1
        report.materialized_count += 1
        return replacement

    cast(Any, CStructuredCodeGenerator)._handle_Expr_Convert = _handle_widening_conversion_8616


def apply_native_integer_constant_values_8616() -> None:
    """Evaluate proven constant results while AIL bit widths are known."""
    apply_native_unsigned_constant_casts_8616()
    apply_native_widening_conversions_8616()
    original = CStructuredCodeGenerator._handle_Expr_BinaryOp
    if original.__name__ == "_handle_integer_constant_8616":
        return

    def _handle_integer_constant_8616(
        self: CStructuredCodeGenerator, expression: BinaryOp, **kwargs: object,
    ) -> CExpression:
        """Preserve explicit scalar AIL types while leaving variable-backed nodes intact."""
        replacement: object
        value: object
        if self.project.arch.name == "86_16" and self._variable_map.variable(expression) is None:
            report = _report_8616(self)
            report.raw_fact_count += 1
            value = native_integer_constant_value_8616(expression)
            if value is not None:
                report.normalized_fact_count += 1
                report.classified_fact_count += 1
                type_ = self.default_simtype_from_bits(expression.bits, expression.signed)
                result = CConstant(value, type_, codegen=self, tags=expression.tags)
                report.materialized_count += 1
                return result
        native = cast(CExpression, original(self, expression, **kwargs))
        if self.project.arch.name == "86_16" and self._variable_map.variable(expression) is None:
            replacement = lower_native_integer_operation_8616(expression, native)
            if replacement is not None:
                report.normalized_fact_count += 1
                report.classified_fact_count += 1
                report.materialized_count += 1
                return replacement
        return native

    cast(Any, CStructuredCodeGenerator)._handle_Expr_BinaryOp = _handle_integer_constant_8616
