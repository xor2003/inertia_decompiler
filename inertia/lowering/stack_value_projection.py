# cython: language_level=3, infer_types=True
"""Project typed values from Alias-owned machine-BP stack storage.

Layer: Types/Lowering.
Responsibility: turn a proven byte range inside one canonical stack value into
an unsigned structured-C load expression or exact writable byte view. Byte
writes use the existing little-endian C storage layout and never read other
bytes of the scalar owner. This preserves the ``SEG_U*`` load
contract while reusing the owning function argument instead of materializing a
second stack object. Storage identity remains owned by
``stack_variable_coordinates``. The bytes of an aggregate owner are reached
through its integer fields: a range inside one field is that field narrowed
to the view, and a range no field holds in full is a typed refusal.
Do not infer ranges from source, COD, assembly text, or rendered C.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import dataclasses
import operator
from dataclasses import replace
from enum import StrEnum
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import (
    SimStruct,
    SimType,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLong,
    SimTypeLongLong,
    SimTypePointer,
    SimTypeShort,
    TypeRef,
)
from angr.sim_variable import SimStackVariable, SimTemporaryVariable
from archinfo import Arch

from .c_ast_utils import _iter_c_nodes_deep_8616
from .semantic_cast import CSemanticCast8616
from .stack_variable_coordinates import (
    StackVariableCoordinateProjection8616,
    StackVariableCoordinateRegistry8616,
    stack_variable_coordinate_registry_8616,
)


class StackValueProjectionStatus8616(StrEnum):
    """Typed outcome of one machine-BP value projection attempt."""

    EXACT_VALUE = "exact-value"
    CONTAINED_VALUE = "contained-value"
    INVALID_RANGE = "invalid-range"
    NO_OWNER = "no-owner"
    AMBIGUOUS_OWNER = "ambiguous-owner"
    OUTSIDE_VALUE = "outside-value"
    OWNER_NOT_EXPRESSION = "owner-not-expression"
    NO_MEMBER_FIELD = "no-member-field"
    UNSUPPORTED_POINTER_WIDTH = "unsupported-pointer-width"
    UNSUPPORTED_WRITE_VIEW = "unsupported-write-view"


@dataclasses.dataclass(frozen=True, )
class StackAggregateMember8616:
    """The integer field of one struct-typed stack value that holds a byte range.

    The bytes of an aggregate are reached through its fields, so an integer
    view of a range inside one field is that field narrowed to the view.
    Offsets are bytes from the object base; ``field_type`` is the bound field type.
    """

    struct_type: SimStruct
    name: str
    offset: cython.longlong
    width: cython.longlong
    field_type: SimType

    def field_node(self, codegen: object) -> structured_c.CStructField:
        """Return the structured-C field selector of this member."""
        return structured_c.CStructField(self.struct_type, self.offset, self.name, codegen=codegen)


#: The struct fields an integer view of a member can be narrowed from.
_AGGREGATE_INTEGER_FIELDS_8616 = (SimTypeChar, SimTypeShort, SimTypeInt, SimTypeLong, SimTypeLongLong)


@dataclasses.dataclass(frozen=True, )
class StackValueOwnerHint8616:
    """Alias-proven canonical machine-BP owner for one projected subrange."""

    bp_offset: cython.longlong
    size: cython.longlong


@dataclasses.dataclass(frozen=True, )
class StackValueProjectionResult8616:
    """One projected stack expression or an evidence-backed refusal."""

    status: StackValueProjectionStatus8616
    expression: structured_c.CExpression | None = None
    owner: StackVariableCoordinateProjection8616 | None = None

    @property
    def materialized(self) -> cython.bint:
        """Return whether this result owns a usable structured expression."""
        return self.expression is not None and self.owner is not None


@dataclasses.dataclass(frozen=True, )
class StackValueProjectionStats8616:
    """Closed evidence loop for typed stack-value projections."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0

    def record(
        self,
        result: StackValueProjectionResult8616,
    ) -> StackValueProjectionStats8616:
        """Return counters including one classified projection result."""
        return StackValueProjectionStats8616(
            raw_fact_count=self.raw_fact_count + 1,
            normalized_fact_count=self.normalized_fact_count + 1,
            classified_fact_count=self.classified_fact_count + 1,
            materialized_count=self.materialized_count + int(result.materialized),
            failure_count=self.failure_count + int(not result.materialized),
        )


class _ProjectBoundary8616(Protocol):
    """Third-party project field used to bind C integer widths."""

    arch: Arch


class _CodegenBoundary8616(Protocol):
    """Third-party codegen fields used by stack-value projection."""

    project: _ProjectBoundary8616
    cfunc: _CFunctionBoundary8616
    _inertia_stack_value_projection_stats_8616: StackValueProjectionStats8616
    _inertia_pointer_scalar_temporary_stats_8616: StackValueProjectionStats8616


class _CFunctionBoundary8616(Protocol):
    """Third-party function interface used to identify canonical arguments."""

    arg_list: object
    statements: object


@cython.ccall
def stack_value_projection_stats_8616(
    codegen: object,
) -> StackValueProjectionStats8616:
    """Return typed projection counters attached at the angr boundary."""
    boundary = cast(_CodegenBoundary8616, codegen)
    try:
        stats = boundary._inertia_stack_value_projection_stats_8616
    except AttributeError:
        return StackValueProjectionStats8616()
    return stats if isinstance(stats, StackValueProjectionStats8616) else StackValueProjectionStats8616()


@cython.ccall
def _publish_result_8616(
    codegen: object,
    result: StackValueProjectionResult8616,
) -> StackValueProjectionResult8616:
    """Publish one projection outcome and return it unchanged."""
    boundary = cast(_CodegenBoundary8616, codegen)
    boundary._inertia_stack_value_projection_stats_8616 = (
        stack_value_projection_stats_8616(codegen).record(result)
    )
    return result


@cython.ccall
def _unsigned_type_for_width_8616(codegen: object, width: cython.longlong) -> SimType:
    """Return an unsigned C type matching one supported runtime load width."""
    type_: SimType
    if width == 1:
        type_ = SimTypeChar(False)
    elif width == 2:
        type_ = SimTypeShort(False)
    elif width == 4:
        type_ = SimTypeLong(False)
    else:
        type_ = SimTypeInt(False)
    try:
        return type_.with_arch(cast(_CodegenBoundary8616, codegen).project.arch)
    except AttributeError:
        return type_


@cython.ccall
def project_pointer_storage_value_8616(
    codegen: object,
    expression: structured_c.CExpression,
    width: cython.longlong,
) -> structured_c.CExpression | None:
    """Project a host C pointer view to its guest scalar storage value.

    A 16/32-bit real-mode register or memory slot stores the pointer's guest
    offset bits, not the host address represented by structured C. Non-pointer
    values pass through unchanged; unsupported pointer widths refuse.
    """
    helper_name: object
    try:
        source_type = expression.type
    except (AttributeError, ValueError):
        source_type = None
    is_explicit_address = (
        isinstance(expression, structured_c.CUnaryOp)
        and expression.op == "AddressOf"
    )
    if not isinstance(source_type, SimTypePointer) and not is_explicit_address:
        return expression
    helper_name = {2: "PTR_U16", 4: "PTR_U32"}.get(width)
    if helper_name is None:
        return None
    return structured_c.CFunctionCall(
        helper_name,
        None,
        [expression],
        tags={"inertia_x86_16_runtime_pointer_helper": helper_name},
        codegen=codegen,
    )


@cython.ccall
def normalize_pointer_scalar_temporaries_8616(codegen: object) -> cython.bint:
    """Keep machine scalar temporaries scalar after typed argument substitution.

    A pointer view recovered for a stack argument cannot change the declared
    width of a machine temporary receiving its stored offset. Consume the
    existing pointer-storage bridge only for matching 16/32-bit integer storage;
    pointer destinations and inconsistent or unknown widths stay untouched.
    """
    cfunc: object
    scalar: object
    node: object
    boundary = cast(_CodegenBoundary8616, codegen)
    cfunc = boundary.cfunc
    root = cfunc.statements if cfunc is not None else None
    raw = materialized = 0
    for node in _iter_c_nodes_deep_8616(root):
        if not isinstance(node, structured_c.CAssignment):
            continue
        lhs, rhs = node.lhs, node.rhs
        if not (
            isinstance(lhs, structured_c.CVariable)
            and isinstance(lhs.variable, SimTemporaryVariable)
            and isinstance(rhs, structured_c.CExpression)
            and isinstance(rhs.type, SimTypePointer)
        ):
            continue
        raw += 1
        width = lhs.variable.size
        if (
            width not in (2, 4)
            or not isinstance(lhs.type, (SimTypeShort, SimTypeInt, SimTypeLong))
            or operator.ne(lhs.type.size, width * 8)
        ):
            continue
        scalar = project_pointer_storage_value_8616(codegen, rhs, width)
        if scalar is None:
            continue
        node.rhs = scalar
        materialized += 1
    boundary._inertia_pointer_scalar_temporary_stats_8616 = StackValueProjectionStats8616(
        raw, raw, materialized, materialized, raw - materialized,
    )
    return materialized > 0


def _range_owners_8616(
    codegen: object,
    registry: StackVariableCoordinateRegistry8616,
    bp_offset: cython.longlong,
    size: cython.longlong,
    owner_hint: object,
) -> object:
    """Collect range-covering owners, honoring the hint and interface ties."""
    owners = tuple(
        projection
        for projection in iter(registry.projections)
        if projection.bp_offset <= bp_offset
        and projection.bp_offset + projection.size >= bp_offset + size
    )
    if owner_hint is not None:
        owners = tuple(
            owner
            for owner in iter(owners)
            if operator.eq(owner.bp_offset, owner_hint.bp_offset)
            and operator.eq(owner.size, owner_hint.size)
        )
    if len(owners) > 1:
        try:
            arguments = tuple(cast(_CodegenBoundary8616, codegen).cfunc.arg_list)
        except AttributeError:
            arguments = ()
        interface_owners = tuple(
            replace(owner, cvar=argument)
            for owner in iter(owners)
            for argument in iter(arguments)
            if isinstance(argument, structured_c.CVariable)
            and isinstance(argument.variable, SimStackVariable)
            and registry.for_variable(argument.variable) is owner
        )
        if len(interface_owners) == 1:
            owners = interface_owners
    return owners


@cython.ccall
def aggregate_member_lvalue_8616(
    codegen: object,
    owner_cvar: structured_c.CVariable,
    struct_type: SimStruct,
    *,
    byte_delta: cython.longlong,
    size: cython.longlong,
) -> structured_c.CExpression | None:
    """Return the writable view of ``size`` bytes at ``byte_delta`` inside one struct-typed stack owner.

    The view is the integer field holding the range: the field itself when
    the range is exactly the field, or one byte of a word field. Any other
    range has no such view.
    """
    member: StackAggregateMember8616 | None
    member = stack_aggregate_member_8616(codegen, struct_type, byte_delta=byte_delta, size=size)
    if member is None:
        return None
    field_view = structured_c.CVariableField(
        _owner_value_node_8616(owner_cvar, owner_cvar.type, codegen),
        member.field_node(codegen),
        var_is_ptr=False,
        codegen=codegen,
    )
    return _field_write_view_8616(
        codegen, field_view, member.field_type, byte_delta - member.offset, size, member.width,
    )


@cython.ccall
def _field_write_view_8616(
    codegen: object,
    expression: structured_c.CExpression,
    source_type: SimType | None,
    relative_offset: cython.longlong,
    size: cython.longlong,
    value_size: cython.longlong,
) -> structured_c.CExpression | None:
    """Return the writable view of ``size`` bytes of one word field, or one byte of it; ``None`` refuses."""
    byte_pointer: SimTypePointer
    if relative_offset == 0 and operator.eq(size, value_size):
        return expression
    if size != 1 or value_size != 2 or not isinstance(source_type, SimTypeShort):
        return None
    byte_pointer = SimTypePointer(SimTypeChar(False, label="unsigned char")).with_arch(
        cast(_CodegenBoundary8616, codegen).project.arch,
    )
    reference = structured_c.CUnaryOp("Reference", expression, codegen=codegen)
    return structured_c.CIndexedVariable(
        CSemanticCast8616(None, byte_pointer, reference, codegen=codegen),
        structured_c.CConstant(relative_offset, _unsigned_type_for_width_8616(codegen, 2), codegen=codegen),
        codegen=codegen,
    )


@cython.ccall
def _lvalue_projection_8616(
    codegen: object,
    owner: StackVariableCoordinateProjection8616,
    expression: structured_c.CExpression,
    source_type: SimType | None,
    relative_offset: cython.longlong,
    size: cython.longlong,
    value_size: cython.longlong,
) -> StackValueProjectionResult8616:
    """Project a proven writable byte view of a word owner."""
    view: structured_c.CExpression | None
    view = _field_write_view_8616(codegen, expression, source_type, relative_offset, size, value_size)
    if view is None:
        return _publish_result_8616(codegen, StackValueProjectionResult8616(
            StackValueProjectionStatus8616.UNSUPPORTED_WRITE_VIEW, owner=owner,
        ))
    status = (
        StackValueProjectionStatus8616.EXACT_VALUE
        if relative_offset == 0 and operator.eq(size, value_size)
        else StackValueProjectionStatus8616.CONTAINED_VALUE
    )
    return _publish_result_8616(codegen, StackValueProjectionResult8616(status, view, owner))


@cython.ccall
def declared_aggregate_type_8616(type_: object) -> object:
    """Return the struct or array type one declared type denotes, else ``None``.

    A variable may be declared through a named ``TypeRef`` instead of the
    aggregate itself; both denote storage reached through members.
    """
    if isinstance(type_, TypeRef):
        type_ = type_.type
    return type_ if isinstance(type_, (SimStruct, SimTypeArray)) else None


@cython.ccall
def unified_entry_type_8616(cvar: object, vartype: object) -> object:
    """Return the type one unified-local entry states for its variable in the C.

    An entry that records no type makes no statement about its variable. When
    its variable already declares an aggregate, the entry adopts that type: the
    default integer would otherwise replace an object that a lowering published
    without a manager type behind it.
    """
    declared: object
    if type(vartype) is SimTypeBottom:
        # Dynamic boundary: the angr variable in the C reaches this owner through a function's map.
        declared = getattr(cvar, "variable_type", None)
        if declared_aggregate_type_8616(declared) is not None:
            return declared
    return vartype


@cython.ccall
def stack_aggregate_member_8616(
    codegen: object,
    struct_type: SimStruct,
    *,
    byte_delta: cython.longlong,
    size: cython.longlong,
) -> StackAggregateMember8616 | None:
    """Return the integer field of one struct that holds ``size`` bytes at ``byte_delta``.

    A range that leaves every integer field, or one inside a non-integer
    field, has no such field.
    """
    name: object
    field_byte_offset: object
    field_type: object
    field_offset: cython.longlong
    width: cython.longlong
    try:
        bound = struct_type.with_arch(cast(_CodegenBoundary8616, codegen).project.arch)
    except (AttributeError, TypeError, ValueError):
        return None
    for name, field_byte_offset in bound.offsets.items():
        field_type = bound.fields[name]
        if not isinstance(field_type, _AGGREGATE_INTEGER_FIELDS_8616):
            continue
        field_offset = field_byte_offset
        width = field_type.size // 8
        if field_offset <= byte_delta and byte_delta + size <= field_offset + width:
            return StackAggregateMember8616(bound, name, field_offset, width, field_type)
    return None


@cython.ccall
def project_stack_value_range_8616(
    codegen: object,
    bp_offset: cython.longlong,
    size: cython.longlong,
    *,
    owner_hint: StackValueOwnerHint8616 | None = None,
    require_lvalue: cython.bint = False,
) -> StackValueProjectionResult8616:
    """Project one proven stack value range as a typed C expression.

    ABI padding is not part of the typed value. A byte read at ``arg+1`` may
    therefore project from a word argument, but must refuse for a one-byte
    argument occupying a two-byte stack slot. An exact function-pointer load
    remains a function pointer; only data-pointer storage views become numeric
    guest offsets. The bytes of an aggregate owner are reached through its
    fields: the view is the field holding the range, narrowed to it.
    """
    member: StackAggregateMember8616 | None
    if size <= 0:
        return _publish_result_8616(
            codegen,
            StackValueProjectionResult8616(StackValueProjectionStatus8616.INVALID_RANGE),
        )
    registry = stack_variable_coordinate_registry_8616(codegen)
    owners = _range_owners_8616(
        codegen,
        registry,
        bp_offset,
        size,
        owner_hint,
    )
    if len(owners) != 1:
        # No owner and several owners refuse alike; only the typed status differs.
        owner_status: StackValueProjectionStatus8616 = (
            StackValueProjectionStatus8616.AMBIGUOUS_OWNER if owners else StackValueProjectionStatus8616.NO_OWNER
        )
        return _publish_result_8616(codegen, StackValueProjectionResult8616(owner_status))
    owner = owners[0]
    relative_offset = bp_offset - owner.bp_offset
    if relative_offset < 0 or relative_offset + size > owner.value_size:
        return _publish_result_8616(
            codegen,
            StackValueProjectionResult8616(
                StackValueProjectionStatus8616.OUTSIDE_VALUE,
                owner=owner,
            ),
        )
    if not isinstance(owner.cvar, structured_c.CExpression):
        return _publish_result_8616(
            codegen,
            StackValueProjectionResult8616(
                StackValueProjectionStatus8616.OWNER_NOT_EXPRESSION,
                owner=owner,
            ),
        )
    try:
        source_type = owner.cvar.type
    except (AttributeError, ValueError):
        source_type = None
    expression: structured_c.CExpression = owner.cvar
    value_size = owner.value_size
    member = None
    struct_type = declared_aggregate_type_8616(source_type)
    if struct_type is not None:
        # An array's elements are not struct members: it has no integer field view.
        if not isinstance(struct_type, SimStruct):
            return _publish_result_8616(
                codegen,
                StackValueProjectionResult8616(
                    StackValueProjectionStatus8616.NO_MEMBER_FIELD,
                    owner=owner,
                ),
            )
        member = stack_aggregate_member_8616(codegen, struct_type, byte_delta=relative_offset, size=size)
        if member is None:
            return _publish_result_8616(
                codegen,
                StackValueProjectionResult8616(
                    StackValueProjectionStatus8616.NO_MEMBER_FIELD,
                    owner=owner,
                ),
            )
        expression = structured_c.CVariableField(
            _owner_value_node_8616(cast(structured_c.CVariable, owner.cvar), source_type, codegen),
            member.field_node(codegen),
            var_is_ptr=False,
            codegen=codegen,
        )
        source_type = member.field_type
        relative_offset -= member.offset
        value_size = member.width
    if require_lvalue:
        return _lvalue_projection_8616(
            codegen,
            owner,
            expression,
            source_type,
            relative_offset,
            size,
            value_size,
        )
    return _value_projection_8616(
        codegen,
        owner,
        expression,
        source_type,
        relative_offset,
        size,
        value_size,
    )


@cython.ccall
def _owner_value_node_8616(
    owner_cvar: structured_c.CVariable, owner_type: SimType, codegen: object,
) -> structured_c.CVariable:
    """Return a fresh node for one aggregate owner value, leaving the canonical node unshared."""
    return structured_c.CVariable(
        owner_cvar.variable,
        unified_variable=owner_cvar.unified_variable,
        variable_type=owner_type,
        codegen=codegen,
    )


@cython.ccall
def _value_projection_8616(
    codegen: object,
    owner: StackVariableCoordinateProjection8616,
    expression: structured_c.CExpression,
    source_type: SimType | None,
    relative_offset: cython.longlong,
    size: cython.longlong,
    value_size: cython.longlong,
) -> StackValueProjectionResult8616:
    """Project the proven owner value at one contained offset and width."""
    projected_pointer: object
    if (
        isinstance(source_type, SimTypePointer)
        and isinstance(source_type.pts_to, SimTypeFunction)
        and relative_offset == 0
        and operator.eq(size, value_size)
    ):
        return _publish_result_8616(
            codegen,
            StackValueProjectionResult8616(
                StackValueProjectionStatus8616.EXACT_VALUE,
                expression=expression,
                owner=owner,
            ),
        )
    if isinstance(source_type, SimTypePointer):
        projected_pointer = project_pointer_storage_value_8616(
            codegen,
            expression,
            owner.value_size,
        )
        if projected_pointer is None:
            return _publish_result_8616(
                codegen,
                StackValueProjectionResult8616(
                    StackValueProjectionStatus8616.UNSUPPORTED_POINTER_WIDTH,
                    owner=owner,
                ),
            )
        expression = projected_pointer
        source_type = _unsigned_type_for_width_8616(codegen, owner.value_size)
    if relative_offset:
        shift_type = _unsigned_type_for_width_8616(codegen, 2)
        expression = structured_c.CBinaryOp(
            "Shr",
            expression,
            structured_c.CConstant(relative_offset * 8, shift_type, codegen=codegen),
            codegen=codegen,
        )
    expression = CSemanticCast8616(
        source_type,
        _unsigned_type_for_width_8616(codegen, size),
        expression,
        codegen=codegen,
    )
    status = (
        StackValueProjectionStatus8616.EXACT_VALUE
        if relative_offset == 0 and operator.eq(size, value_size)
        else StackValueProjectionStatus8616.CONTAINED_VALUE
    )
    return _publish_result_8616(
        codegen,
        StackValueProjectionResult8616(status, expression=expression, owner=owner),
    )


def compose_stack_word_8616(
    codegen: object,
    low: structured_c.CExpression,
    high: structured_c.CExpression,
    ty: SimTypeShort | None = None,
) -> CSemanticCast8616:
    """Join proved little-endian byte lanes in a word before applying the caller's type.

    C integer promotions differ from the AST's operand-based type inference.
    Explicitly widen before masking so a signed low byte cannot fill the high
    lane, and shift an unsigned word even when bit 15 is set. These conversions
    belong to the returned value even after contextual cast cleanup.
    """
    arch = low.codegen.project.arch
    word = SimTypeShort(signed=False).with_arch(arch)
    low_word = CSemanticCast8616(None, word, low, codegen=codegen)
    high_word = CSemanticCast8616(None, word, high, codegen=codegen)
    low_value = structured_c.CBinaryOp("And", low_word, structured_c.CConstant(0xff, word, codegen=codegen), codegen=codegen)
    high_value = structured_c.CBinaryOp("And", high_word, structured_c.CConstant(0xff, word, codegen=codegen), codegen=codegen)
    high_part = structured_c.CBinaryOp("Shl", high_value, structured_c.CConstant(8, word, codegen=codegen), codegen=codegen)
    composed = structured_c.CBinaryOp("Or", low_value, high_part, codegen=codegen)
    return CSemanticCast8616(None, ty if ty is not None else word, composed, codegen=codegen)


__all__ = [
    "StackAggregateMember8616",
    "StackValueOwnerHint8616",
    "StackValueProjectionResult8616",
    "StackValueProjectionStats8616",
    "StackValueProjectionStatus8616",
    "aggregate_member_lvalue_8616",
    "compose_stack_word_8616",
    "declared_aggregate_type_8616",
    "project_pointer_storage_value_8616",
    "project_stack_value_range_8616",
    "stack_aggregate_member_8616",
    "stack_value_projection_stats_8616",
    "unified_entry_type_8616",
]
