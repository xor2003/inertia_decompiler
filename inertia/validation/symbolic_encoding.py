# cython: language_level=3, infer_types=True
"""Exact-width bit-vector meaning of typed IR operations with definedness.

Layer: Validation.
Responsibility: own the typed encoding contracts (definitions, storages,
refusals) and the exact-width bit-vector rules for the typed IR operations an
opt-in symbolic diagnostic may bind: modular arithmetic, Boolean lanes,
comparisons, constant shifts, conversions and entry states over the
authoritative register layout. Every rule is a pure function of supplied
terms that performs no solver query and never completes an undefined bit
with zero. Operation names and conversion truth stay with the IR owner.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

import z3

from inertia.ir.condition_ir import condition_compare_symbol_8616, is_signed_condition_8616
from inertia.ir.scalar_value_projection import ScalarBinaryKind8616
from inertia.semantics.register_value_preservation import (
    register_value_family_8616,
    register_value_projection_8616,
)

__all__ = [
    "SymbolicBit8616",
    "SymbolicDefinition8616",
    "SymbolicEncodingRefusal8616",
    "SymbolicEncodingRefusalKind8616",
    "SymbolicPremiseGap8616",
    "SymbolicStorage8616",
    "symbolic_arithmetic_8616",
    "symbolic_authored_8616",
    "symbolic_bit_8616",
    "symbolic_boolean_8616",
    "symbolic_comparison_8616",
    "symbolic_conversion_8616",
    "symbolic_defined_arithmetic_8616",
    "symbolic_entry_state_8616",
    "symbolic_full_mask_8616",
    "symbolic_is_fully_known_8616",
    "symbolic_shift_8616",
    "symbolic_storage_parent_8616",
    "symbolic_store_result_8616",
    "symbolic_unsupported_8616",
    "term_references_8616",
]

_EQUALITY_RELATIONS_8616: frozenset[str] = frozenset({"EQ", "NE"})
_ORDERED_RELATIONS_8616: frozenset[str] = frozenset({"LT", "LE", "GT", "GE"})


class SymbolicEncodingRefusalKind8616(StrEnum):
    """Typed reason why one typed IR definition could not be bound exactly."""

    UNSUPPORTED_OPERATION = "unsupported_operation"
    UNSUPPORTED_VALUE = "unsupported_value"
    UNSUPPORTED_EFFECT = "unsupported_effect"
    UNSUPPORTED_MAPPING = "unsupported_mapping"
    BAD_WIDTH = "bad_width"
    OUT_OF_RANGE_SHIFT = "out_of_range_shift"


@dataclass(frozen=True, )
class SymbolicEncodingRefusal8616:
    """First typed definition that refused exact binding, with its source identity."""

    kind: SymbolicEncodingRefusalKind8616
    op: str
    detail: str
    instruction_index: int = -1
    instruction_addr: int | None = None


@dataclass(frozen=True, )
class SymbolicPremiseGap8616:
    """One live-input premise the region reads but does not define.

    The reading side receives an unconstrained term with no proven bits. A
    live dependency therefore makes the obligation inconclusive; a gap is
    ignored only after the observations are shown not to reference it.
    """

    source_tmp: int
    value: z3.BitVecRef
    reader_index: int
    reader_addr: int | None


def term_references_8616(term: object, variable: z3.BitVecRef) -> bool:
    """Return whether one solver term references one free variable anywhere in its structure."""
    pending = [term]
    visited: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, z3.ExprRef):
            continue
        if z3.eq(current, variable):
            return True
        identity = current.get_id()
        if identity in visited:
            continue
        visited.add(identity)
        pending.extend(current.children())
    return False


@dataclass(frozen=True, )
class SymbolicDefinition8616:
    """One exact-width term with the bits that are proven defined.

    ``value`` and ``known`` share the storage width; a set ``known`` bit
    proves the corresponding ``value`` bit. An undefined bit has no proven
    content: its term may be anything, and no rule may read it as a zero.
    ``semantic_bits`` is
    the authored result width: a one-bit predicate occupies one byte of IR
    storage and only a conversion consumes it at its authored width.
    ``produced`` is the decoration the producer earned from the IR owner.
    """

    value: z3.BitVecRef
    known: z3.BitVecRef
    semantic_bits: int
    produced: tuple[str, ...] = ()


@dataclass(frozen=True, )
class SymbolicStorage8616:
    """One architectural storage parent: its symbolic term and defined bits."""

    name: str
    value: z3.BitVecRef
    known: z3.BitVecRef


@dataclass(frozen=True, )
class SymbolicBit8616:
    """Value and definedness of one bit as Boolean terms."""

    value: z3.BoolRef
    defined: z3.BoolRef


def symbolic_unsupported_8616(
    kind: SymbolicEncodingRefusalKind8616, op: str, detail: str,
    index: int = -1, addr: int | None = None,
) -> SymbolicEncodingRefusal8616:
    """Build one typed refusal that names its operation and source position."""
    return SymbolicEncodingRefusal8616(kind, op, detail, index, addr)


def symbolic_full_mask_8616(bits: int) -> z3.BitVecRef:
    """Return the all-defined mask for one exact width."""
    return z3.BitVecVal((1 << bits) - 1, bits)


def symbolic_is_fully_known_8616(known: z3.BitVecRef) -> bool:
    """Return whether a definedness mask is the constant all-defined mask."""
    return isinstance(known, z3.BitVecNumRef) and known.as_long() == (1 << known.size()) - 1


def symbolic_store_result_8616(
    value: z3.BitVecRef, known: z3.BitVecRef, semantic_bits: int, storage_bits: int,
    produced: tuple[str, ...] = (),
) -> SymbolicDefinition8616:
    """Place an authored result into IR storage without defining padding bits."""
    if semantic_bits == storage_bits:
        return SymbolicDefinition8616(value, known, semantic_bits, produced)
    padding = storage_bits - semantic_bits
    return SymbolicDefinition8616(
        z3.ZeroExt(padding, value), z3.ZeroExt(padding, known), semantic_bits, produced,
    )


def symbolic_bit_8616(definition: SymbolicDefinition8616, index: int) -> SymbolicBit8616:
    """Return the value and definedness of one authored bit of a definition."""
    if not 0 <= index < definition.semantic_bits:
        raise ValueError(f"bit {index} is outside a {definition.semantic_bits}-bit authored result")
    one = z3.BitVecVal(1, 1)
    value, known = symbolic_authored_8616(definition)
    return SymbolicBit8616(
        z3.Extract(index, index, value) == one, z3.Extract(index, index, known) == one,
    )


def symbolic_authored_8616(definition: SymbolicDefinition8616) -> tuple[z3.BitVecRef, z3.BitVecRef]:
    """Return value and definedness at the authored width, dropping storage padding."""
    if definition.value.size() == definition.semantic_bits:
        return definition.value, definition.known
    top = definition.semantic_bits - 1
    return z3.Extract(top, 0, definition.value), z3.Extract(top, 0, definition.known)


def symbolic_defined_arithmetic_8616(left: SymbolicDefinition8616, right: SymbolicDefinition8616) -> z3.BitVecRef:
    """Return the all-or-nothing definedness of an arithmetic or comparison result.

    A result is proven only when every operand bit is proven; partial
    knowledge stays undefined rather than being completed with zero.
    """
    bits = left.value.size()
    if symbolic_is_fully_known_8616(left.known) and symbolic_is_fully_known_8616(right.known):
        return symbolic_full_mask_8616(bits)
    if z3.is_bv_value(left.known) and z3.is_bv_value(right.known):
        return z3.BitVecVal(0, bits)
    full = symbolic_full_mask_8616(bits)
    return z3.If(z3.And(left.known == full, right.known == full), full, z3.BitVecVal(0, bits))


def symbolic_boolean_8616(
    kind: ScalarBinaryKind8616, left: SymbolicDefinition8616, right: SymbolicDefinition8616,
) -> SymbolicDefinition8616:
    """Apply one Boolean operation bit by bit with its exact definedness rule.

    An undefined bit may carry any content in its term, so a result bit is
    proven only from proven operand bits: And needs both proven or one
    proven zero, Or needs both proven or one proven one, Xor needs both.
    """
    if kind is ScalarBinaryKind8616.AND:
        value = left.value & right.value
        known = (left.known & right.known) | (left.known & ~left.value) | (right.known & ~right.value)
    elif kind is ScalarBinaryKind8616.OR:
        value = left.value | right.value
        known = (left.known & right.known) | (left.known & left.value) | (right.known & right.value)
    else:
        value = left.value ^ right.value
        known = left.known & right.known
    return SymbolicDefinition8616(value, known, value.size())


def symbolic_arithmetic_8616(
    kind: ScalarBinaryKind8616, left: SymbolicDefinition8616, right: SymbolicDefinition8616,
) -> SymbolicDefinition8616:
    """Apply one modular arithmetic operation at the exact operand width."""
    if kind is ScalarBinaryKind8616.ADD:
        value = left.value + right.value
    elif kind is ScalarBinaryKind8616.SUB:
        value = left.value - right.value
    elif kind is ScalarBinaryKind8616.MUL:
        value = left.value * right.value
    else:
        raise ValueError(f"{kind} is not a modular arithmetic operation")
    return SymbolicDefinition8616(value, symbolic_defined_arithmetic_8616(left, right), value.size())


def symbolic_comparison_8616(op: str) -> tuple[str, bool, int] | None:
    """Decode one typed comparison name into relation, signedness and operand width.

    Equality carries no signedness; ordered comparisons carry a trailing
    ``S`` or ``U`` at every width, exactly as the frontend emits them.
    """
    if not op.startswith("Iop_Cmp"):
        return None
    for relation in sorted(_ORDERED_RELATIONS_8616 | _EQUALITY_RELATIONS_8616):
        prefix = f"Iop_Cmp{relation}"
        if not op.startswith(prefix):
            continue
        tail = op[len(prefix):]
        if relation in _EQUALITY_RELATIONS_8616:
            signed = False
        elif tail[-1:] in {"S", "U"}:
            signed = tail[-1] == "S"
            tail = tail[:-1]
        else:
            return None
        return (relation, signed, int(tail)) if tail.isdigit() and int(tail) > 0 else None
    return None


def symbolic_predicate_8616(
    comparison: tuple[str, bool, int], left: z3.BitVecRef, right: z3.BitVecRef,
) -> z3.BoolRef:
    """Return the bit-vector predicate of one decoded comparison."""
    relation, signed, _bits = comparison
    if relation == "EQ":
        return left == right
    if relation == "NE":
        return left != right
    if signed:
        return {"LT": left < right, "LE": left <= right, "GT": left > right, "GE": left >= right}[relation]
    return {
        "LT": z3.ULT(left, right), "LE": z3.ULE(left, right),
        "GT": z3.UGT(left, right), "GE": z3.UGE(left, right),
    }[relation]


_CONDITION_RELATIONS_8616: dict[str, str] = {"==": "EQ", "!=": "NE", "<": "LT", "<=": "LE", ">": "GT", ">=": "GE"}


def symbolic_condition_predicate_8616(op: str, left: z3.BitVecRef, right: z3.BitVecRef) -> z3.BoolRef | None:
    """Return the bit-vector predicate of one typed IR comparison, or ``None`` outside that family.

    The IR condition owner supplies the comparison symbol and its signedness;
    this layer only binds them to exact-width operands.
    """
    symbol = condition_compare_symbol_8616(op)
    if symbol is None or symbol not in _CONDITION_RELATIONS_8616:
        return None
    return symbolic_predicate_8616(
        (_CONDITION_RELATIONS_8616[symbol], bool(is_signed_condition_8616(op)), left.size()), left, right,
    )


def symbolic_shift_8616(
    kind: ScalarBinaryKind8616, operand: SymbolicDefinition8616, count: int,
) -> SymbolicDefinition8616:
    """Shift by a constant in-range count, proving the vacated bits zero."""
    bits = operand.value.size()
    if not 0 <= count < bits:
        raise ValueError(f"shift count {count} is outside a {bits}-bit operand")
    wide = z3.BitVecVal(count, bits)
    if kind is ScalarBinaryKind8616.SHL:
        value = operand.value << wide
        known = (operand.known << wide) | z3.BitVecVal((1 << count) - 1, bits)
    elif kind is ScalarBinaryKind8616.SHR:
        value = z3.LShR(operand.value, wide)
        known = z3.LShR(operand.known, wide) | z3.BitVecVal(((1 << count) - 1) << (bits - count), bits)
    else:
        raise ValueError(f"{kind} is not a logical shift")
    return SymbolicDefinition8616(value, known, bits)


def symbolic_conversion_8616(
    signed: bool, operand: SymbolicDefinition8616, target_bits: int, storage_bits: int,
) -> SymbolicDefinition8616:
    """Extend or truncate one authored operand exactly, keeping definedness.

    Truncation keeps the target's defined bits. Zero extension proves the new
    high bits zero. Signed extension proves them only when the source sign bit
    is proven; an unknown sign leaves them undefined.
    """
    value, known = symbolic_authored_8616(operand)
    source_bits = value.size()
    if target_bits < source_bits:
        return symbolic_store_result_8616(
            z3.Extract(target_bits - 1, 0, value), z3.Extract(target_bits - 1, 0, known),
            target_bits, storage_bits,
        )
    extension = target_bits - source_bits
    high = z3.BitVecVal(((1 << extension) - 1) << source_bits, target_bits)
    if symbolic_is_fully_known_8616(known):
        known = symbolic_full_mask_8616(target_bits)
    elif signed:
        sign_known = z3.Extract(source_bits - 1, source_bits - 1, known) == z3.BitVecVal(1, 1)
        known = z3.If(sign_known, z3.ZeroExt(extension, known) | high, z3.ZeroExt(extension, known))
    else:
        known = z3.ZeroExt(extension, known) | high
    if signed:
        value = z3.SignExt(extension, value)
    else:
        value = z3.ZeroExt(extension, value)
    return symbolic_store_result_8616(value, known, target_bits, storage_bits)


def _joined_8616(parts: list[z3.BitVecRef]) -> z3.BitVecRef:
    """Return one bit vector from consecutive parts, from the most significant one."""
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def symbolic_storage_parent_8616(name: str) -> str | None:
    """Return the family member whose architectural view covers all others."""
    family = register_value_family_8616(name)
    for candidate in sorted(family):
        if all(
            register_value_projection_8616(candidate, member) is not None
            for member in iter(family)
        ):
            return candidate
    return None


def symbolic_entry_state_8616(
    registers: Sequence[str], *, undefined: Collection[str] = (), fixed: Mapping[str, int] | None = None,
) -> tuple[SymbolicStorage8616, ...]:
    """Create one fresh symbolic entry term per storage parent the region needs.

    ``registers`` names the views the region may read or write; every storage
    parent covering them receives one free input term. A view named in
    ``undefined`` belongs to a parent that starts with no defined bit, which
    models an uninitialized architectural input instead of a zero-filled one.
    A view named in ``fixed`` starts at one proven constant (an entry contract
    value); the other views of its parent stay unknown, and an opaque guest
    slot is fixed as a 16-bit value.
    """
    undefined_parents = set()
    for name in undefined:
        parent = symbolic_storage_parent_8616(name)
        if parent is not None:
            undefined_parents.add(parent)
    constants = {} if fixed is None else fixed
    storages: dict[str, SymbolicStorage8616] = {}
    for name in registers:
        parent = symbolic_storage_parent_8616(name)
        view = register_value_projection_8616(parent, parent) if parent is not None else None
        if parent is None:
            if name in constants:
                storages[name] = SymbolicStorage8616(name, z3.BitVecVal(constants[name] & 0xFFFF, 16), symbolic_full_mask_8616(16))
            continue
        if view is None or parent in storages:
            continue
        bits = view[1]
        known = z3.BitVecVal(0, bits) if parent in undefined_parents else symbolic_full_mask_8616(bits)
        value = z3.BitVec(f"entry_{parent}", bits)
        lane = register_value_projection_8616(parent, name)
        if lane is not None and name in constants:
            shift, lane_bits = lane
            upper = bits - shift - lane_bits
            value = _joined_8616([
                *([z3.BitVecVal(0, upper)] if upper else []),
                z3.BitVecVal(constants[name] & ((1 << lane_bits) - 1), lane_bits),
                *([z3.BitVecVal(0, shift)] if shift else []),
            ])
            known = _joined_8616([
                *([z3.BitVecVal(0, upper)] if upper else []), symbolic_full_mask_8616(lane_bits), *([z3.BitVecVal(0, shift)] if shift else []),
            ])
        storages[parent] = SymbolicStorage8616(parent, value, known)
    return tuple(storages[name] for name in sorted(storages))
