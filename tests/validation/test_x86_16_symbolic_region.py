"""Exact-width symbolic encoding of typed IR: hand-computed vectors and refusals.

Expected values below are worked by hand from the documented x86 rules. They
share nothing with the lifter, the importer or the encoder under test.
"""

from __future__ import annotations

import dataclasses

import pytest
import z3

from inertia.ir.core import (
    AddressStatus,
    IRActiveUnary8616,
    IRAddress,
    IRAtom,
    IRCondition,
    IRInstr,
    IRValue,
    MemSpace,
    SegmentOrigin,
)
from inertia.validation.symbolic_encoding import (
    SymbolicDefinition8616,
    SymbolicEncodingRefusal8616,
    SymbolicEncodingRefusalKind8616,
    SymbolicPremiseGap8616,
    symbolic_bit_8616,
    symbolic_comparison_8616,
    symbolic_conversion_8616,
    symbolic_entry_state_8616,
    symbolic_storage_parent_8616,
)
from inertia.validation.symbolic_obligation import (
    ObligationResult8616,
    ObligationStatus8616,
    SymbolicObservation8616,
    Z3SolverSession8616,
    check_obligation_8616,
)
from inertia.validation.symbolic_region import (
    SymbolicArgumentClass8616,
    SymbolicCallArgument8616,
    SymbolicCallContract8616,
    SymbolicExitKind8616,
    SymbolicFrameBase8616,
    SymbolicMemoryBinding8616,
    SymbolicMemoryCell8616,
    SymbolicMemoryRelation8616,
    SymbolicPremiseKind8616,
    SymbolicRegionEncoder8616,
    SymbolicRegionResult8616,
)

CF, ZF, SF, OF = 0, 6, 7, 11
ARITHMETIC_KEEP_8616 = 0xFFFF & ~(1 << CF) & ~(1 << ZF) & ~(1 << SF) & ~(1 << OF)


def const(value: int, size: int) -> IRValue:
    """Return one typed constant operand."""
    return IRValue(MemSpace.CONST, const=value & ((1 << (8 * size)) - 1), size=size)


def reg(name: str, size: int) -> IRValue:
    """Return one typed register operand."""
    return IRValue(MemSpace.REG, name=name, size=size)


class TypedRegion:
    """Hand-authored typed IR in the importer's own shape.

    Every temporary read carries the decoration its producer earned, exactly
    as the importer emits pinned reads.
    """

    def __init__(self) -> None:
        """Start one empty region."""
        self.instructions: list[IRInstr] = []
        self._produced: dict[int, tuple[str, ...]] = {}
        self._sizes: dict[int, int] = {}

    def read(self, number: int) -> IRValue:
        """Return the pinned read of one previously defined temporary."""
        return IRValue(
            MemSpace.TMP, name=f"t{number}", size=self._sizes[number],
            source_tmp=number, expr=self._produced[number] or None,
        )

    def _define(self, number: int, size: int, produced: tuple[str, ...]) -> IRValue:
        """Record and return the pinned destination of a temporary."""
        self._sizes[number] = size
        self._produced[number] = produced
        return IRValue(MemSpace.TMP, name=f"t{number}", size=size, source_tmp=number)

    def move(self, number: int, source: IRValue, *, size: int | None = None) -> IRValue:
        """Emit one move into a temporary, copying the source decoration."""
        width = source.size if size is None else size
        destination = self._define(number, width, tuple(source.expr) if isinstance(source.expr, tuple) else ())
        self.instructions.append(IRInstr("MOV", destination, (source,), size=width, addr=0x1000))
        return self.read(number)

    def compute(self, op: str, number: int, left: IRValue, right: IRValue) -> IRValue:
        """Emit one binary producer into a temporary."""
        destination = self._define(number, left.size if not op.startswith("Iop_Cmp") else 1, (op,))
        self.instructions.append(IRInstr(op, destination, (left, right), size=destination.size, addr=0x1000))
        return self.read(number)

    def store_register(self, name: str, source: IRValue) -> None:
        """Emit one move into an architectural register view."""
        self.instructions.append(
            IRInstr("MOV", reg(name, source.size), (source,), size=source.size, addr=0x1000),
        )

    def address(self, space: MemSpace, offset: int, size: int = 1, *bases: str) -> IRAddress:
        """Return one typed segmented address: a displacement over optional word registers."""
        return IRAddress(
            space, base=bases, offset=offset, size=size, status=AddressStatus.STABLE,
            segment_origin=SegmentOrigin.PROVEN, base_values=tuple(reg(name, 2) for name in bases),
        )

    def store(self, space: MemSpace, offset: int, data: int, size: int = 1, *bases: str) -> None:
        """Emit one typed store of a constant."""
        self.instructions.append(
            IRInstr("STORE", None, (self.address(space, offset, size, *bases), const(data, size)), size=size, addr=0x1000),
        )

    def load(self, number: int, space: MemSpace, offset: int, size: int = 1, *bases: str) -> IRValue:
        """Emit one typed load into a temporary and return its pinned read."""
        self._define(number, size, ("load",))
        destination = IRValue(MemSpace.TMP, name=f"t{number}", size=size, source_tmp=number)
        self.instructions.append(IRInstr("LOAD", destination, (self.address(space, offset, size, *bases),), size=size, addr=0x1000))
        return self.read(number)

    def effect(self, op: str, *arguments: IRAtom, addr: int = 0x1000) -> None:
        """Emit one typed memory or control effect without a destination."""
        self.instructions.append(IRInstr(op, None, arguments, size=0, addr=addr))

    def unary(self, op: str, number: int, operand: IRValue, result_bits: int, storage: int) -> IRValue:
        """Emit one move of a pending unary result into storage bytes."""
        authored = IRActiveUnary8616(op, operand, result_bits)
        view = IRValue(MemSpace.REG, name=operand.name, size=storage, expr=(op,), active_unary=authored)
        return self.move(number, view)


def zext16(region: TypedRegion, number: int, source: IRValue) -> IRValue:
    """Zero-extend one 16-bit temporary to 32 bits."""
    return region.unary("Iop_16Uto32", number, source, 32, 4)


def bit_of(region: TypedRegion, number: int, source: IRValue, source_op: str, storage: int) -> IRValue:
    """Narrow one temporary to its low authored bit inside one storage byte."""
    return region.unary(source_op, number, source, 1, storage)


def shifted_flag(region: TypedRegion, number: int, predicate: IRValue, shift: int) -> IRValue:
    """Place one one-bit predicate into its flag position as a 16-bit lane."""
    wide = region.unary("Iop_1Uto16", number, predicate, 16, 2)
    return region.compute("Iop_Shl16", number + 1, wide, const(shift, 1))


def sum_flags(region: TypedRegion, base: int, left: IRValue, result: IRValue, right: int, carry_in: IRValue) -> IRValue:
    """Hand-author CF, ZF, SF and OF of one 16-bit addition exactly as the rules define them."""
    wide_left = zext16(region, base, left)
    wide_carry = zext16(region, base + 1, carry_in)
    partial = region.compute("Iop_Add32", base + 2, wide_left, const(right, 4))
    wide = region.compute("Iop_Add32", base + 3, partial, wide_carry)
    carry_lane = region.compute("Iop_Shr32", base + 4, wide, const(16, 1))
    carry = bit_of(region, base + 5, carry_lane, "Iop_32to1", 1)
    zero_predicate = region.compute("Iop_CmpEQ16", base + 6, result, const(0, 2))
    sign_lane = region.compute("Iop_Shr16", base + 7, result, const(15, 1))
    sign = bit_of(region, base + 8, sign_lane, "Iop_16to1", 1)
    region.compute("Iop_Xor16", base + 9, left, result)
    region.compute("Iop_Xor16", base + 10, const(right, 2), result)
    overflow_both = region.compute("Iop_And16", base + 11, region.read(base + 9), region.read(base + 10))
    overflow_lane = region.compute("Iop_Shr16", base + 12, overflow_both, const(15, 1))
    overflow = bit_of(region, base + 13, overflow_lane, "Iop_16to1", 1)
    carry_flag = shifted_flag(region, base + 14, carry, 0)
    zero_flag = shifted_flag(region, base + 16, zero_predicate, ZF)
    sign_flag = shifted_flag(region, base + 18, sign, SF)
    overflow_flag = shifted_flag(region, base + 20, overflow, OF)
    low = region.compute("Iop_Or16", base + 22, carry_flag, zero_flag)
    middle = region.compute("Iop_Or16", base + 23, low, sign_flag)
    return region.compute("Iop_Or16", base + 24, middle, overflow_flag)


def typed_add(left: str, right: int) -> list[IRInstr]:
    """ADD r16, imm16 with CF, ZF, SF and OF."""
    region = TypedRegion()
    region.move(0, reg(left, 2))
    region.compute("Iop_Add16", 1, region.read(0), const(right, 2))
    region.store_register(left, region.read(1))
    region.move(2, reg("flags", 2))
    region.compute("Iop_And16", 31, region.read(2), const(ARITHMETIC_KEEP_8616, 2))
    computed = sum_flags(region, 3, region.read(0), region.read(1), right, region.move(30, const(0, 2)))
    region.compute("Iop_Or16", 32, region.read(31), computed)
    region.store_register("flags", region.read(32))
    return region.instructions


def typed_adc(left: str, right: int) -> list[IRInstr]:
    """ADC r16, imm16 consuming the incoming CF bit."""
    region = TypedRegion()
    region.move(0, reg(left, 2))
    region.move(2, reg("flags", 2))
    region.compute("Iop_Shr16", 3, region.read(2), const(0, 1))
    region.compute("Iop_And16", 4, const(1, 2), region.read(3))
    region.compute("Iop_Add16", 5, region.read(0), const(right, 2))
    region.compute("Iop_Add16", 1, region.read(5), region.read(4))
    region.store_register(left, region.read(1))
    region.compute("Iop_And16", 31, region.read(2), const(ARITHMETIC_KEEP_8616, 2))
    computed = sum_flags(region, 6, region.read(0), region.read(1), right, region.read(4))
    region.compute("Iop_Or16", 32, region.read(31), computed)
    region.store_register("flags", region.read(32))
    return region.instructions


def typed_inc(left: str) -> list[IRInstr]:
    """INC r16: SF, ZF and OF from the increment, CF preserved from the entry flags."""
    region = TypedRegion()
    region.move(0, reg(left, 2))
    region.compute("Iop_Add16", 1, region.read(0), const(1, 2))
    region.store_register(left, region.read(1))
    region.move(2, reg("flags", 2))
    region.compute("Iop_And16", 31, region.read(2), const(~((1 << ZF) | (1 << SF) | (1 << OF)) & 0xFFFF, 2))
    computed = sum_flags(region, 3, region.read(0), region.read(1), 1, region.move(30, const(0, 2)))
    without_carry = region.compute("Iop_And16", 33, computed, const(~1 & 0xFFFF, 2))
    region.store_register("flags", region.compute("Iop_Or16", 32, region.read(31), without_carry))
    return region.instructions


def encode(instructions: list[IRInstr], registers: tuple[str, ...], *, undefined: tuple[str, ...] = ()) -> SymbolicRegionEncoder8616:
    """Encode one region from a fresh entry state and require an exact binding."""
    entry = symbolic_entry_state_8616(registers, undefined=undefined)
    encoder = SymbolicRegionEncoder8616(entry)
    result = encoder.encode(instructions)
    assert result.refusal is None, result.refusal
    assert result.encoded_instructions == len(instructions)
    return encoder


def lane(encoder: SymbolicRegionEncoder8616, view: str) -> tuple[z3.BitVecRef, z3.BitVecRef]:
    """Return value and definedness of one register view."""
    bound = encoder.read_register(view)
    assert bound is not None
    return bound.value, bound.known


def evaluate(encoder: SymbolicRegionEncoder8616, entry_registers: tuple[str, ...], **values: int) -> z3.ModelRef:
    """Solve the entry inputs for the given 16-bit register values."""
    owned = {name: symbolic_storage_parent_8616(name) for name in entry_registers}
    terms = {parent: z3.BitVec(f"entry_{parent}", 32) for parent in sorted({parent for parent in owned.values() if parent is not None})}
    solver = z3.Solver()
    for name, parent in owned.items():
        assert parent is not None, name
        solver.add(z3.Extract(15, 0, terms[parent]) == values.get(name, 0))
    assert solver.check() == z3.sat
    return solver.model()


def constant(term: z3.BitVecRef) -> int:
    """Return one integer for a term that is constant under every input."""
    simplified = z3.simplify(term)
    if z3.is_bv_value(simplified):
        return simplified.as_long()
    solver = z3.Solver()
    assert solver.check() == z3.sat
    return z3.simplify(solver.model().eval(term, model_completion=True)).as_long()


def tautology(condition: z3.BoolRef) -> bool:
    """Return whether one Boolean term holds for every input."""
    simplified = z3.simplify(condition)
    if z3.is_true(simplified) or z3.is_false(simplified):
        return z3.is_true(simplified)
    solver = z3.Solver()
    solver.add(z3.Not(condition))
    return solver.check() == z3.unsat


def flags_of(model: z3.ModelRef, encoder: SymbolicRegionEncoder8616) -> int:
    """Return the complete defined 16-bit flags word of one state."""
    value, known = lane(encoder, "flags")
    assert z3.simplify(model.eval(known, model_completion=True)).as_long() == 0xFFFF
    return z3.simplify(model.eval(value, model_completion=True)).as_long()


def register_of(model: z3.ModelRef, encoder: SymbolicRegionEncoder8616, view: str) -> int:
    """Return one defined register view of one state."""
    value, known = lane(encoder, view)
    assert z3.simplify(model.eval(known, model_completion=True)).as_long() == (1 << value.size()) - 1
    return z3.simplify(model.eval(value, model_completion=True)).as_long()


REGISTERS: tuple[str, ...] = ("ax", "bx", "flags")


def model_for(encoder: SymbolicRegionEncoder8616, **values: int) -> z3.ModelRef:
    """Solve one state of the common fixture registers."""
    return evaluate(encoder, REGISTERS, **values)


@pytest.mark.parametrize(
    "register,start,incoming,outgoing,flags",
    [
        ("ax", 0xFFFF, 0x0000, 0x0000, (1 << CF) | (1 << ZF)),
        ("ax", 0x7FFF, 0x0000, 0x8000, (1 << SF) | (1 << OF)),
        ("ax", 0x0000, 0x0000, 0x0001, 0x0000),
        ("ax", 0x8000, 0x0000, 0x8001, 1 << SF),
        ("bx", 0x1234, (1 << CF) | (1 << ZF), 0x1235, 0x0000),
    ],
)
def test_add_vector(register: str, start: int, incoming: int, outgoing: int, flags: int) -> None:
    """ADD r16,1: hand-worked CF, ZF, SF and OF; the other incoming arithmetic flags clear."""
    encoder = encode(typed_add(register, 1), REGISTERS)
    model = model_for(encoder, **{"flags": incoming, register: start})
    assert register_of(model, encoder, register) == outgoing
    assert flags_of(model, encoder) == flags


def test_sub_borrows_and_keeps_the_sign_flag() -> None:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.compute("Iop_Sub16", 1, region.read(0), const(1, 2))
    region.store_register("ax", region.read(1))
    region.move(2, reg("flags", 2))
    sign_lane = region.compute("Iop_Shr16", 3, region.read(1), const(15, 1))
    sign = bit_of(region, 4, sign_lane, "Iop_16to1", 1)
    borrow = region.compute("Iop_CmpLT16U", 5, region.read(0), const(1, 2))
    region.store_register("flags", region.compute("Iop_Or16", 8, shifted_flag(region, 6, borrow, CF), shifted_flag(region, 10, sign, SF)))
    encoder = encode(region.instructions, REGISTERS)
    model = model_for(encoder, ax=0x0000, flags=0)
    assert register_of(model, encoder, "ax") == 0xFFFF
    assert flags_of(model, encoder) == (1 << CF) | (1 << SF)


def test_add_then_adc_carries_the_first_carry() -> None:
    add = encode(typed_add("ax", 1), REGISTERS)
    model = model_for(add, ax=0xFFFF, bx=0, flags=0)
    assert register_of(model, add, "ax") == 0x0000
    assert flags_of(model, add) == (1 << CF) | (1 << ZF)
    adc = encode(typed_adc("bx", 0), REGISTERS)
    carried = evaluate(adc, REGISTERS, ax=0, bx=0, flags=flags_of(model, add))
    assert register_of(carried, adc, "bx") == 0x0001
    assert flags_of(carried, adc) == 0x0000


def test_flipping_the_first_carry_changes_the_second_result() -> None:
    adc = encode(typed_adc("bx", 0), REGISTERS)
    without = evaluate(adc, REGISTERS, ax=0, bx=0, flags=0)
    assert register_of(without, adc, "bx") == 0x0000
    assert flags_of(without, adc) == (1 << ZF)
    with_carry = evaluate(adc, REGISTERS, ax=0, bx=0, flags=1 << CF)
    assert register_of(with_carry, adc, "bx") == 0x0001


@pytest.mark.parametrize("incoming", [0, 1 << CF])
def test_inc_preserves_the_incoming_carry(incoming: int) -> None:
    encoder = encode(typed_inc("ax"), REGISTERS)
    model = model_for(encoder, ax=0x7FFF, bx=0, flags=incoming)
    assert register_of(model, encoder, "ax") == 0x8000
    flags = flags_of(model, encoder)
    assert flags & (1 << CF) == incoming
    assert flags & ((1 << SF) | (1 << OF)) == (1 << SF) | (1 << OF)


def test_subregister_updates_keep_the_other_byte() -> None:
    region = TypedRegion()
    region.store_register("al", const(0x01, 1))
    region.store_register("ah", const(0xFF, 1))
    encoder = encode(region.instructions, ("ax",))
    model = evaluate(encoder, ("ax",), ax=0x1234)
    assert register_of(model, encoder, "ax") == 0xFF01


@pytest.mark.parametrize(
    "op,relation",
    [("Iop_CmpLT16S", "signed"), ("Iop_CmpLT16U", "unsigned"), ("Iop_CmpEQ8", "equal")],
)
def test_comparison_decode(op: str, relation: str) -> None:
    """Only the frontend's exact ``Cmp<relation><width><sign>`` spelling decodes."""
    assert symbolic_comparison_8616(op) is not None
    assert symbolic_comparison_8616("Iop_CmpLTS16") is None and symbolic_comparison_8616("Iop_CmpLT16") is None


def test_signed_and_unsigned_comparison_vectors() -> None:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.move(1, reg("bx", 2))
    region.compute("Iop_CmpLT16S", 2, region.read(0), region.read(1))
    region.compute("Iop_CmpLT16U", 3, region.read(0), region.read(1))
    region.move(4, region.read(2))
    region.move(5, region.read(3))
    region.store_register("al", region.read(4))
    region.store_register("bl", region.read(5))
    encoder = encode(region.instructions, ("ax", "bx"))
    model = evaluate(encoder, ("ax", "bx"), ax=0x8000, bx=0x7FFF)
    for view, expected in (("ax", 1), ("bx", 0)):
        # A one-bit predicate defines only bit 0 of its byte of storage.
        lane_value, lane_known = lane(encoder, view)
        assert model.eval(lane_value, model_completion=True).as_long() & 1 == expected
        assert z3.simplify(lane_known).as_long() & 1 == 1


def test_zero_extension_proves_the_new_high_bits() -> None:
    entry = symbolic_entry_state_8616(("ax",), undefined=("ax",))
    storage = {item.name: item for item in entry}
    low = z3.Extract(15, 0, storage["eax"].value)
    known = z3.Extract(15, 0, storage["eax"].known)
    extended = symbolic_conversion_8616(False, SymbolicDefinition8616(low, known, 16), 32, 32)
    assert constant(extended.known) == 0xFFFF0000


def test_undefined_entry_bits_stay_undefined_and_force_only_through_boolean_rules() -> None:
    region = TypedRegion()
    region.move(0, reg("dx", 2))
    region.compute("Iop_And16", 1, region.read(0), const(0x00FF, 2))
    region.compute("Iop_Or16", 2, region.read(0), const(0xFF00, 2))
    region.compute("Iop_Add16", 3, region.read(0), const(1, 2))
    encoder = encode(region.instructions, ("dx",), undefined=("dx",))
    undefined, forced_low, forced_high, arithmetic = (encoder._temporaries[number] for number in (0, 1, 2, 3))
    assert constant(undefined.known) == 0x0000
    assert constant(forced_low.known) == 0xFF00
    assert constant(forced_high.known) == 0xFF00
    assert constant(arithmetic.known) == 0x0000
    bit = symbolic_bit_8616(undefined, 3)
    assert not tautology(bit.defined)
    assert not tautology(bit.value) and not tautology(z3.Not(bit.value))


def test_definedness_of_a_subregister_does_not_define_its_neighbour() -> None:
    region = TypedRegion()
    region.store_register("al", const(0x5A, 1))
    encoder = encode(region.instructions, ("ax",), undefined=("ax",))
    value, known = lane(encoder, "ax")
    assert constant(known) == 0x00FF
    assert constant(value) == 0x005A


def test_wrong_width_mutant_passes_only_under_unbounded_arithmetic() -> None:
    """A 32-bit "sum" candidate agrees with the unbounded sum and disagrees with the exact 16-bit result."""
    encoder = encode(typed_add("ax", 1), REGISTERS)
    exact, _known = lane(encoder, "ax")
    entry_ax = z3.Extract(15, 0, z3.BitVec("entry_eax", 32))
    unbounded = z3.ZeroExt(16, entry_ax) + z3.BitVecVal(1, 32)
    solver = z3.Solver()
    solver.add(z3.ZeroExt(16, exact) != unbounded)
    assert solver.check() == z3.sat
    assert z3.simplify(solver.model().eval(entry_ax, model_completion=True)).as_long() == 0xFFFF
    assert z3.simplify(z3.ZeroExt(16, exact) - unbounded).sexpr() != "0"


@pytest.mark.parametrize(
    "instruction,kind,detail",
    [
        (IRInstr("LOAD", IRValue(MemSpace.TMP, name="t0", size=2, source_tmp=0), (IRAddress(MemSpace.DS),), size=2, addr=0x1000), SymbolicEncodingRefusalKind8616.BAD_WIDTH, "does not match the typed address width"),
        (IRInstr("STORE", None, (IRAddress(MemSpace.SS), const(1, 2)), size=2, addr=0x1000), SymbolicEncodingRefusalKind8616.BAD_WIDTH, "does not match the typed address width"),
        (IRInstr("STORE", None, (IRValue(MemSpace.REG, name="bx", size=2), const(1, 2)), size=2, addr=0x1000), SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "not a typed segmented address"),
        (IRInstr("CALL", None, (const(0x1000, 2),), size=0, addr=0x1000), SymbolicEncodingRefusalKind8616.UNSUPPORTED_EFFECT, "has no external contract"),
        (IRInstr("JMP", None, (const(0x1000, 4),), size=0, addr=0x1000), None, ""),
        (IRInstr("CJMP", None, (IRCondition("zero", (reg("ax", 2),)), const(0x1000, 2)), size=0, addr=0x1000), None, ""),
    ],
)
def test_memory_and_control_effects_carry_one_typed_outcome(instruction: IRInstr, kind: SymbolicEncodingRefusalKind8616 | None, detail: str) -> None:
    encoder = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("ax", "flags")))
    result = encoder.encode([instruction])
    if kind is None:
        assert result.refusal is None and result.encoded_instructions == 1
        return
    assert result.encoded_instructions == 0
    assert result.refusal is not None and result.refusal.kind is kind and detail in result.refusal.detail
    assert result.refusal.instruction_addr == 0x1000 and result.refusal.op == str(instruction.op)
def _refused_producer(registers: tuple[str, ...], op: str, right: IRValue) -> SymbolicRegionResult8616:
    """Encode one 16-bit producer over ``ax`` whose result a register read keeps live."""
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    destination = region._define(1, 2, (op,))
    region.instructions.append(IRInstr(op, destination, (region.read(0), right), size=2, addr=0x1000))
    region.store_register("ax", region.read(1))
    return SymbolicRegionEncoder8616(symbolic_entry_state_8616(registers)).encode(region.instructions)


def test_unsupported_operation_and_bad_width_refuse_distinctly() -> None:
    for result, kind in (
        (_refused_producer(("ax",), "Iop_DivS16", reg("ax", 2)), SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION),
        (_refused_producer(("ax",), "Iop_Add16", const(1, 4)), SymbolicEncodingRefusalKind8616.BAD_WIDTH),
        (_refused_producer(("ax",), "Iop_Shl16", const(16, 1)), SymbolicEncodingRefusalKind8616.OUT_OF_RANGE_SHIFT),
        (_refused_producer(("ax", "cx"), "Iop_Shl16", reg("cl", 1)), SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION),
    ):
        assert result.refusal is not None and result.refusal.kind is kind and result.dead_definitions == (), result.refusal


def _undefined_read(destination: int, size: int, address: int) -> IRInstr:
    """Emit one move that reads temporary 9, which nothing defined."""
    return IRInstr("MOV", IRValue(MemSpace.TMP, name=f"t{destination}", size=size, source_tmp=destination), (IRValue(MemSpace.TMP, name="t9", size=size, source_tmp=9),), size=size, addr=address)


def _pinned(number: int, size: int) -> IRValue:
    """Return the pinned definition or read of one temporary."""
    return IRValue(MemSpace.TMP, name=f"t{number}", size=size, source_tmp=number)


def _observations_8616(encoder: SymbolicRegionEncoder8616, views: tuple[str, ...]) -> list[SymbolicObservation8616]:
    """Return the observations of the listed register views at the boundary."""
    out = []
    for view in views:
        value, known = lane(encoder, view)
        out.append(SymbolicObservation8616(view, value, known == z3.BitVecVal((1 << value.size()) - 1, value.size()), known=known))
    return out


def _decide_8616(source: SymbolicRegionEncoder8616, candidate: SymbolicRegionEncoder8616, views: tuple[str, ...], gaps=()) -> ObligationResult8616:
    """Decide source against candidate over the listed views with one real solver session."""
    return check_obligation_8616(_observations_8616(source, views), _observations_8616(candidate, views), domain=[], inputs=[], solver=Z3SolverSession8616(5000), gaps=gaps)


def test_a_missing_definition_is_a_typed_premise_gap_not_a_refusal() -> None:
    live = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("ax",)))
    result = live.encode([_undefined_read(1, 2, 0x1000), IRInstr("MOV", reg("ax", 2), (_pinned(1, 2),), size=2, addr=0x1002)])
    assert result.refusal is None and result.encoded_instructions == 2
    (gap,) = result.premise_gaps
    assert (gap.source_tmp, gap.reader_index, gap.reader_addr, gap.value.size()) == (9, 0, 0x1000, 16)
    decided = _decide_8616(live, live, ("ax",), result.premise_gaps)
    assert decided.status is ObligationStatus8616.INCONCLUSIVE and decided.first_observation == "ax"
    assert decided.live_gaps == (gap,) and decided.dead_gaps == ()
    # A gap no observed value depends on is dead evidence: the obligation is decided without it.
    replaced = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("ax",)))
    forgotten = replaced.encode([_undefined_read(1, 2, 0x1000), IRInstr("MOV", reg("ax", 2), (const(5, 2),), size=2, addr=0x1002)])
    assert forgotten.premise_gaps == () and forgotten.dead_definitions == ()
    unused = SymbolicPremiseGap8616(9, z3.BitVec("gap_t9_16", 16), 0, 0x1000)
    decided = _decide_8616(replaced, replaced, ("ax",), (unused,))
    assert decided.status is ObligationStatus8616.PROVED and decided.dead_gaps == (unused,) and decided.live_gaps == ()
    reread = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("ax", "bx")))
    result = reread.encode([
        _undefined_read(1, 2, 0x1000), IRInstr("MOV", reg("ax", 2), (_pinned(1, 2),), size=2, addr=0x1002),
        _undefined_read(2, 1, 0x1004), IRInstr("MOV", reg("bl", 1), (_pinned(2, 1),), size=1, addr=0x1006),
    ])
    assert result.refusal is not None and result.refusal.kind is SymbolicEncodingRefusalKind8616.BAD_WIDTH and "16 bits and then as 8" in result.refusal.detail
    assert len(result.premise_gaps) == 1


def test_an_unbindable_dead_definition_is_reported_and_a_dead_reader_leaves_its_gap_to_a_live_one() -> None:
    unread = IRInstr("Iop_DivS16", _pinned(5, 2), (reg("ax", 2), reg("ax", 2)), size=2, addr=0x1000)
    encoder = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("ax",)))
    result = encoder.encode([unread])
    assert result.refusal is None and result.encoded_instructions == 1 and result.dead_definitions == (0,)
    # A later read of the unbound temporary is a missing live input naming that reader.
    result = encoder.encode([IRInstr("MOV", reg("ax", 2), (_pinned(5, 2),), size=2, addr=0x1002)])
    assert result.refusal is None and [(gap.source_tmp, gap.reader_index) for gap in result.premise_gaps] == [(5, 0)]
    # A temporary named as read after the sequence stays live, so its refusal surfaces.
    kept = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("ax",))).encode([unread], live_out=(5,))
    assert kept.refusal is not None and kept.refusal.kind is SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION and kept.dead_definitions == ()
    # A dead reader is never the first reader of a gap: the live reader that follows names itself.
    forwarded = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("ax",)))
    result = forwarded.encode([_undefined_read(1, 2, 0x1000), IRInstr("MOV", reg("ax", 2), (_pinned(9, 2),), size=2, addr=0x1002)])
    assert [(gap.source_tmp, gap.reader_index, gap.reader_addr) for gap in result.premise_gaps] == [(9, 1, 0x1002)]


def test_an_undecorated_move_cannot_impersonate_an_earned_decoration() -> None:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.compute("Iop_And16", 1, region.read(0), const(1, 2))
    region.move(2, region.read(1))
    region.store_register("ax", region.read(2))
    forged = list(region.instructions)
    forged[1] = dataclasses.replace(forged[1], op="MOV", args=(const(0, 2),))
    result = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("ax",))).encode(forged)
    assert result.encoded_instructions == 2
    assert result.refusal is not None and result.refusal.kind is SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE
    assert result.refusal.instruction_index == 2


def test_unnamed_guest_slot_is_an_observable_opaque_storage() -> None:
    region = TypedRegion()
    slot = IRValue(MemSpace.REG, name="r52", size=4)
    region.move(0, const(0xFFFFFFFF, 4))
    region.instructions.append(IRInstr("MOV", slot, (region.read(0),), size=4, addr=0x1000))
    region.move(1, slot)
    encoder = encode(region.instructions, ())
    slot_lane = encoder.read_register("r52")
    assert slot_lane is not None and slot_lane.bits == 32
    assert z3.simplify(slot_lane.known).as_long() == 0xFFFFFFFF
    other = SymbolicRegionEncoder8616(symbolic_entry_state_8616(("bx",)))
    refused = other.encode([
        *region.instructions,
        IRInstr("MOV", _pinned(9, 2), (IRValue(MemSpace.REG, name="r52", size=2),), size=2, addr=0x1000),
        IRInstr("MOV", reg("bx", 2), (_pinned(9, 2),), size=2, addr=0x1002),
    ])
    assert refused.refusal is not None and refused.refusal.kind is SymbolicEncodingRefusalKind8616.BAD_WIDTH


def test_encoding_is_deterministic_and_leaks_no_state_between_runs() -> None:
    instructions = typed_add("ax", 1)
    first, second = encode(instructions, REGISTERS), encode(instructions, REGISTERS)
    for view in ("ax", "flags"):
        assert str(lane(first, view)[0]) == str(lane(second, view)[0])
        assert str(lane(first, view)[1]) == str(lane(second, view)[1])
    assert encode(typed_add("ax", 2), REGISTERS).read_register("ax") is not None
    third = encode(typed_adc("bx", 7), REGISTERS)
    assert third.read_register("bx") is not None and third.read_register("cx") is None


def test_shift_rules_prove_vacated_bits_and_refuse_out_of_range_counts() -> None:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.compute("Iop_Shl16", 1, region.read(0), const(4, 1))
    region.compute("Iop_Shr16", 2, region.read(1), const(4, 1))
    encoder = encode(region.instructions, ("ax",), undefined=("ax",))
    left, right = (encoder._temporaries[number] for number in (1, 2))
    assert constant(left.known) == 0x000F
    assert constant(right.known) == 0xF000


def test_select_uses_the_one_bit_guard() -> None:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.move(1, reg("bx", 2))
    region.compute("Iop_CmpEQ16", 2, region.read(0), const(0, 2))
    chosen = region._define(4, 2, ())
    region.instructions.append(IRInstr("SELECT16", chosen, (region.read(2), region.read(0), region.read(1)), size=2, addr=0x1000))
    encoder = encode(region.instructions, ("ax", "bx"))
    model = evaluate(encoder, ("ax", "bx"), ax=0, bx=0x1234)
    assert z3.simplify(model.eval(encoder._temporaries[4].value, model_completion=True)).as_long() == 0x0000
    model = evaluate(encoder, ("ax", "bx"), ax=7, bx=0x1234)
    assert z3.simplify(model.eval(encoder._temporaries[4].value, model_completion=True)).as_long() == 0x1234


def _family_add(mutant: bool) -> list[IRInstr]:
    return typed_add("ax", 2 if mutant else 1)


def _family_carry(mutant: bool) -> list[IRInstr]:
    instructions = [*typed_add("ax", 1), *typed_adc("dx", 0)]
    lane_mask = instructions[len(instructions) - len(typed_adc("dx", 0)) + 3]
    replaced = dataclasses.replace(lane_mask, args=(const(0 if mutant else 1, 2), lane_mask.args[1]))
    position = instructions.index(lane_mask)
    return [*instructions[:position], replaced, *instructions[position + 1:]]


def _family_inc(mutant: bool) -> list[IRInstr]:
    instructions = typed_inc("ax")
    keep = ~((1 << ZF) | (1 << SF) | (1 << OF)) & 0xFFFF
    return [*instructions[:4], dataclasses.replace(instructions[4], args=(instructions[4].args[0], const(keep & ~(1 << CF) if mutant else keep, 2))), *instructions[5:]]


def _family_compare(mutant: bool) -> list[IRInstr]:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.move(1, reg("bx", 2))
    region.compute("Iop_CmpLT16U" if mutant else "Iop_CmpLT16S", 2, region.read(0), region.read(1))
    region.unary("Iop_1Uto16", 3, region.read(2), 16, 2)
    region.store_register("ax", region.read(3))
    return region.instructions


def _family_shift(mutant: bool) -> list[IRInstr]:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.compute("Iop_Shl16", 1, region.read(0), const(2 if mutant else 1, 1))
    region.store_register("ax", region.read(1))
    return region.instructions


def _family_conversion(mutant: bool) -> list[IRInstr]:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.unary("Iop_16Sto32" if mutant else "Iop_16Uto32", 1, region.read(0), 32, 4)
    region.store_register("edx", region.read(1))
    return region.instructions


def _family_select(mutant: bool) -> list[IRInstr]:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.move(1, reg("bx", 2))
    region.compute("Iop_CmpEQ16", 2, region.read(0), const(0, 2))
    chosen = region._define(4, 2, ())
    arms = (region.read(1), region.read(0)) if mutant else (region.read(0), region.read(1))
    region.instructions.append(IRInstr("SELECT16", chosen, (region.read(2), *arms), size=2, addr=0x1000))
    region.store_register("dx", region.read(4))
    return region.instructions


def _family_boolean(mutant: bool) -> list[IRInstr]:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.compute("Iop_Or16" if mutant else "Iop_And16", 1, region.read(0), const(0x00FF, 2))
    region.store_register("ax", region.read(1))
    return region.instructions


@pytest.mark.parametrize(
    ("family", "views", "first"),
    [
        ("add", ("ax", "flags"), "ax"),
        ("carry", ("ax", "dx", "flags"), "dx"),
        ("inc", ("ax", "flags"), "flags"),
        ("compare", ("ax", "bx"), "ax"),
        ("shift", ("ax",), "ax"),
        ("conversion", ("ax", "edx"), "edx"),
        ("select", ("ax", "bx", "dx"), "dx"),
        ("boolean", ("ax",), "ax"),
    ],
)
def test_each_formula_family_is_proved_for_real_and_detects_its_mutant(family: str, views: tuple[str, ...], first: str) -> None:
    builder = globals()[f"_family_{family}"]
    source = encode(builder(False), tuple({*views, "flags"}))
    same = encode(builder(False), tuple({*views, "flags"}))
    mutant = encode(builder(True), tuple({*views, "flags"}))
    proved = _decide_8616(source, same, views)
    assert proved.status is ObligationStatus8616.PROVED, proved
    detected = _decide_8616(source, mutant, views)
    assert detected.status is ObligationStatus8616.COUNTEREXAMPLE, detected
    assert detected.first_observation == first


def _masked_boolean(op: str, mask: int) -> list[IRInstr]:
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.compute(op, 1, region.read(0), const(mask, 2))
    region.store_register("ax", region.read(1))
    return region.instructions


def test_definedness_is_bit_exact_for_identity_loss_and_differences() -> None:
    undefined = ("ax", "flags")
    source = encode(_masked_boolean("Iop_And16", 0x00FF), undefined, undefined=("ax",))
    same = encode(_masked_boolean("Iop_And16", 0x00FF), undefined, undefined=("ax",))
    other = encode(_masked_boolean("Iop_Or16", 0x00FF), undefined, undefined=("ax",))
    assert _decide_8616(source, same, ("ax",)).status is ObligationStatus8616.INCONCLUSIVE
    detected = _decide_8616(source, other, ("ax",))
    assert detected.status is ObligationStatus8616.COUNTEREXAMPLE and detected.first_observation == "ax"
    defined = encode(_masked_boolean("Iop_And16", 0x00FF), undefined)
    lost = _decide_8616(defined, same, ("ax",))
    assert lost.status is ObligationStatus8616.COUNTEREXAMPLE
    # A difference confined to bits neither side proves is never a counterexample.
    region = TypedRegion()
    region.move(0, reg("ax", 2))
    region.compute("Iop_Xor16", 1, region.read(0), const(0x000F, 2))
    region.compute("Iop_And16", 2, region.read(1), const(0x00FF, 2))
    region.store_register("ax", region.read(2))
    confined_other = encode(region.instructions, undefined, undefined=("ax",))
    assert _decide_8616(source, confined_other, ("ax",)).status is ObligationStatus8616.INCONCLUSIVE
    proven = encode(region.instructions, undefined)
    assert _decide_8616(defined, proven, ("ax",)).status is ObligationStatus8616.COUNTEREXAMPLE


# ── Segmented memory, calls and the exits of one path ──

MEMORY_REGISTERS: tuple[str, ...] = ("ax", "bx", "cx", "dx", "si", "sp", "ss", "ds", "es")
FIXED_ENTRY_8616: dict[str, int] = {"sp": 0x7F00, "ss": 0x1000, "ds": 0x1000, "es": 0x1000}


def binding(left: MemSpace, right: MemSpace, relation: SymbolicMemoryRelation8616) -> SymbolicMemoryBinding8616:
    """Return one declared relation of two logical spaces."""
    return SymbolicMemoryBinding8616(left, right, relation, "test:declared")


def memory_encoder(
    *bindings: SymbolicMemoryBinding8616, fixed: dict[str, int] | None = None,
    memory: tuple[SymbolicMemoryCell8616, ...] = (), entries: frozenset[int] = frozenset(),
    contracts: tuple[SymbolicCallContract8616, ...] = (),
) -> SymbolicRegionEncoder8616:
    """Return one encoder over the segment, stack and index registers with the real-mode entry values."""
    entry = symbolic_entry_state_8616(MEMORY_REGISTERS, fixed={**FIXED_ENTRY_8616, **(fixed or {})})
    return SymbolicRegionEncoder8616(entry, memory=memory, bindings=bindings, entries=entries, contracts=contracts)


def refused(result: SymbolicRegionResult8616, kind: SymbolicEncodingRefusalKind8616, detail: str) -> SymbolicEncodingRefusal8616:
    """Return the typed refusal of one result and require its kind and detail."""
    assert result.refusal is not None and result.refusal.kind is kind, result.refusal
    assert detail in result.refusal.detail, result.refusal.detail
    return result.refusal


def test_equal_offsets_in_disjoint_spaces_keep_independent_storage() -> None:
    encoder = memory_encoder(binding(MemSpace.DS, MemSpace.SS, SymbolicMemoryRelation8616.DISJOINT))
    region = TypedRegion()
    region.store(MemSpace.DS, 0x10, 0x5A)
    region.store_register("al", region.load(1, MemSpace.SS, 0x10))
    assert encoder.encode(region.instructions).refusal is None
    assert z3.simplify(lane(encoder, "al")[0]).sexpr() == "memory_ss_0010"
    assert encoder.stores()[0].space is MemSpace.DS and encoder.loads()[0].space is MemSpace.SS
    assert [(space, offset) for space, offset, _term in encoder.memory_inputs()] == [(MemSpace.SS, 0x10)]


def test_only_a_proven_shared_backing_propagates_a_write_across_spaces() -> None:
    encoder = memory_encoder(binding(MemSpace.SS, MemSpace.DS, SymbolicMemoryRelation8616.SHARED))
    region = TypedRegion()
    region.store(MemSpace.SS, -2, 0xAB, 1, "sp")
    region.store_register("al", region.load(1, MemSpace.DS, 0x7EFE))
    assert encoder.encode(region.instructions).refusal is None
    assert constant(lane(encoder, "al")[0]) == 0xAB
    assert constant(encoder.stores()[0].offset) == 0x7EFE


@pytest.mark.parametrize("shared_store", [True, False])
def test_an_unproven_overlap_refuses_as_soon_as_both_spaces_are_accessed(shared_store: bool) -> None:
    region = TypedRegion()
    if shared_store:
        region.store(MemSpace.DS, 0x10, 0x5A)
    else:
        region.store_register("bl", region.load(1, MemSpace.DS, 0x10))
    region.store_register("al", region.load(2, MemSpace.SS, 0x10))
    refused(memory_encoder().encode(region.instructions), SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING, "overlap between ds and ss is unproven")


def test_word_accesses_are_little_endian_and_no_access_can_wrap_the_offset() -> None:
    region = TypedRegion()
    region.store(MemSpace.DS, 0x20, 0x1234, 2)
    region.store_register("ah", region.load(1, MemSpace.DS, 0x21))
    region.store_register("al", region.load(2, MemSpace.DS, 0x20))
    encoder = memory_encoder()
    assert encoder.encode(region.instructions).refusal is None
    assert constant(lane(encoder, "ax")[0]) == 0x1234
    assert [constant(event.data) for event in encoder.stores()] == [0x34, 0x12]
    oversized = TypedRegion()
    oversized.load(1, MemSpace.DS, 0xFFFF, 2)
    refused(memory_encoder().encode(oversized.instructions), SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING, "wraps the 16-bit offset")
    pushed = TypedRegion()
    pushed.store(MemSpace.SS, -2, 0xAB, 1, "sp")
    refused(memory_encoder(fixed={"sp": 1}).encode(pushed.instructions), SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING, "wraps the 16-bit offset")


def test_fixed_and_free_entry_bytes_belong_to_the_backing_not_to_one_space() -> None:
    encoder = memory_encoder(
        binding(MemSpace.SS, MemSpace.DS, SymbolicMemoryRelation8616.SHARED), memory=(SymbolicMemoryCell8616(MemSpace.SS, 0x7F00, b"\xf0\xff"),),
    )
    region = TypedRegion()
    region.store_register("ax", region.load(1, MemSpace.DS, 0x7F00, 2))
    region.store_register("cl", region.load(2, MemSpace.ES, 0x7F00))
    refused(encoder.encode(region.instructions), SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING, "overlap between ds and es is unproven")
    assert constant(lane(encoder, "ax")[0]) == 0xFFF0


def test_a_store_at_a_free_offset_reaches_only_a_later_read_at_that_offset() -> None:
    region = TypedRegion()
    region.store(MemSpace.DS, 0, 0x77, 1, "bx")
    region.store_register("al", region.load(1, MemSpace.DS, 0x10))
    encoder = memory_encoder()
    result = encoder.encode(region.instructions)
    assert result.refusal is None and [premise.kind for premise in result.premises] == [SymbolicPremiseKind8616.NO_WRAP]
    value, offset = lane(encoder, "al")[0], lane(encoder, "bx")[0]
    hitting = z3.Solver()
    hitting.add(offset == 0x10, value != 0x77)
    assert hitting.check() == z3.unsat
    assert z3.simplify(z3.substitute(value, (offset, z3.BitVecVal(0x11, 16)))).sexpr() == "memory_ds_0010"


def test_the_latest_store_to_one_byte_is_what_a_read_returns() -> None:
    region = TypedRegion()
    region.store(MemSpace.DS, 0x10, 0x11, 1)
    region.store(MemSpace.DS, 0x10, 0x22, 1)
    region.store_register("al", region.load(1, MemSpace.DS, 0x10))
    # A pushed argument and a pushed segment register share one frame byte: the read returns the later one.
    frame = TypedRegion()
    frame.store(MemSpace.SS, -0x28, 0x09, 1, "bp")
    frame.store(MemSpace.SS, -0x28, 0x5A, 1, "bp")
    frame.store_register("cl", frame.load(2, MemSpace.SS, -0x28, 1, "bp"))
    for encoder, typed, view, expected in ((memory_encoder(), region, "al", 0x22), (frame_encoder(), frame, "cl", 0x5A)):
        assert encoder.encode(typed.instructions).refusal is None
        assert constant(lane(encoder, view)[0]) == expected
        assert len(encoder.stores()) == 2 and encoder.loads()[0].defined is True


def test_a_load_at_a_free_offset_reads_the_entry_array_of_its_backing() -> None:
    region = TypedRegion()
    region.store_register("al", region.load(1, MemSpace.DS, 0, 1, "bx"))
    region.store_register("cl", region.load(2, MemSpace.DS, 0x20))
    encoder = memory_encoder(memory=(SymbolicMemoryCell8616(MemSpace.DS, 0x10, b"\x5a"),))
    result = encoder.encode(region.instructions)
    assert result.refusal is None and [premise.kind for premise in result.premises] == [SymbolicPremiseKind8616.NO_WRAP]
    free, named, offset = lane(encoder, "al")[0], lane(encoder, "cl")[0], lane(encoder, "bx")[0]
    # The free byte is no named input: it is one byte of the entry array of its backing.
    assert encoder.loads()[0].frame is None and encoder.loads()[0].defined is False
    assert [(space, position) for space, position, _term in encoder.memory_inputs()] == [(MemSpace.DS, 0x20)]
    # A fixed cell of the backing is one byte of that array.
    hitting = z3.Solver()
    hitting.add(offset == 0x10, free != 0x5A)
    assert hitting.check() == z3.unsat
    # So is a named free byte: one byte has one entry value under either kind of access.
    hitting = z3.Solver()
    hitting.add(offset == 0x20, free != named)
    assert hitting.check() == z3.unsat


FRAME_REGISTERS_8616: tuple[str, ...] = (*MEMORY_REGISTERS, "bp")


def frame_encoder(
    *bindings: SymbolicMemoryBinding8616, fixed: dict[str, int] | None = None, contracts: tuple[SymbolicCallContract8616, ...] = (),
) -> SymbolicRegionEncoder8616:
    """Return one encoder over the frame registers whose stack pointer and frame pointer are free entry inputs."""
    entry = symbolic_entry_state_8616(FRAME_REGISTERS_8616, fixed={**{name: value for name, value in FIXED_ENTRY_8616.items() if name != "sp"}, **(fixed or {})})
    return SymbolicRegionEncoder8616(entry, bindings=bindings, contracts=contracts)


def saved_segment(region: TypedRegion, number: int, loaded: bool) -> None:
    """Emit ``push ss`` and, when ``loaded`` holds, ``pop es``: the segment register then holds the value of ``ss``."""
    region.instructions.append(IRInstr("STORE", None, (region.address(MemSpace.SS, -2, 2, "sp"), reg("ss", 2)), size=2, addr=0x1000))
    if loaded:
        region.store_register("es", region.load(number, MemSpace.SS, -2, 2, "sp"))


def test_a_frame_slot_is_the_value_of_a_frame_register_plus_a_constant() -> None:
    region = TypedRegion()
    region.store(MemSpace.SS, -0x14, 0x5A, 1, "bp")
    region.store_register("al", region.load(1, MemSpace.SS, -0x14, 1, "bp"))
    region.store_register("cl", region.load(2, MemSpace.SS, -0x13, 1, "bp"))
    region.store_register("dl", region.load(3, MemSpace.DS, 4, 1, "bx"))
    # The index register reads through another segment with a declared disjoint window.
    encoder = frame_encoder(binding(MemSpace.DS, MemSpace.SS, SymbolicMemoryRelation8616.DISJOINT), fixed={"ds": 0x2000})
    assert encoder.encode(region.instructions).refusal is None
    stored, read, neighbour, unrelated = encoder.stores()[0], encoder.loads()[0], encoder.loads()[1], encoder.loads()[2]
    # The stored byte and its read are one slot, named as the def-use evidence names it.
    assert read.frame == stored.frame and read.frame is not None
    assert (read.frame.base, read.frame.displacement, read.frame.identity) == (SymbolicFrameBase8616.BP, -0x14, "SS:BP-0x14")
    assert constant(lane(encoder, "al")[0]) == 0x5A and read.defined is True
    # The next byte was never stored: its read is the entry content of the frame, one named free input.
    assert neighbour.frame is not None and (neighbour.frame.displacement, neighbour.frame.identity) == (-0x13, "SS:BP-0x13")
    assert neighbour.defined is False and z3.simplify(lane(encoder, "cl")[0]).sexpr() == "frame_bp_ffed"
    # An index register does not reach the frame: that byte belongs to the entry array.
    assert unrelated.frame is None and unrelated.defined is False
    assert [(space.value, position if isinstance(position, int) else position.identity) for space, position, _term in encoder.memory_inputs()] == [
        ("ss", "SS:BP-0x14"), ("ss", "SS:BP-0x13"),
    ]


def test_a_segment_register_the_path_loaded_from_ss_reaches_the_frame_and_another_one_does_not() -> None:
    def copied(loaded: bool) -> tuple[TypedRegion, int]:
        """Emit the copy of eight bytes from the stack through ``es`` into a local, as a string move does."""
        region = TypedRegion()
        saved_segment(region, 20, loaded)
        region.store_register("si", region.compute("Iop_Add16", 10, reg("bp", 2), const(0xFFEC, 2)))
        region.store(MemSpace.ES, 0, 0x1234, 2, "si")
        region.store_register("ax", region.load(3, MemSpace.SS, -0x14, 2, "bp"))
        return region, 2

    region, copy = copied(True)
    encoder = frame_encoder()
    assert encoder.encode(region.instructions).refusal is None
    stored = encoder.stores()[copy]
    # es holds the value of ss on the path: the store through es writes the bp-relative local.
    assert stored.space is MemSpace.ES and stored.frame is not None and stored.frame.identity == "SS:BP-0x14"
    read = encoder.loads()[2]
    assert read.space is MemSpace.SS and read.frame == stored.frame and read.defined is True
    assert constant(lane(encoder, "ax")[0]) == 0x1234
    assert [event.defined for event in encoder.loads()] == [True, True, True, True]

    region, copy = copied(False)
    encoder = frame_encoder(binding(MemSpace.ES, MemSpace.SS, SymbolicMemoryRelation8616.DISJOINT), fixed={"es": 0x2000})
    assert encoder.encode(region.instructions).refusal is None
    # es is another segment here: its store is no frame byte, and the local is still never stored.
    assert encoder.stores()[copy].frame is None
    read = encoder.loads()[0]
    assert read.frame is not None and read.frame.identity == "SS:BP-0x14"
    # The copy did not reach the local. The segment register was pushed through sp, and bp and sp are unrelated
    # registers here: whether that pushed byte is this byte is undecided, as it would be for the machine.
    assert read.defined is None and [event.defined for event in encoder.loads()] == [None, None]


def test_a_push_and_a_frame_read_share_one_byte_under_one_name() -> None:
    region = TypedRegion()
    lowered = region.compute("Iop_Sub16", 10, reg("sp", 2), const(2, 2))
    region.store_register("sp", lowered)                       # push bp
    region.store(MemSpace.SS, 0, 0xAB, 2, "sp")
    region.store_register("bp", reg("sp", 2))                  # mov bp, sp
    region.store_register("sp", region.compute("Iop_Sub16", 11, reg("sp", 2), const(4, 2)))
    region.store_register("sp", region.compute("Iop_Sub16", 12, reg("sp", 2), const(2, 2)))  # push
    region.store(MemSpace.SS, 0, 0xCD, 1, "sp")
    region.store_register("al", region.load(3, MemSpace.SS, -6, 1, "bp"))
    region.store_register("cx", region.load(4, MemSpace.SS, 0, 2, "bp"))
    region.store_register("dl", region.load(5, MemSpace.SS, -1, 1, "bp"))
    encoder = frame_encoder()
    assert encoder.encode(region.instructions).refusal is None
    saved, saved_high, pushed = encoder.stores()
    # The saved frame pointer was named through sp before the frame pointer existed; the push after it takes a bp-relative name.
    assert (saved.frame.identity, pushed.frame.identity) == ("SS:SP+0x0", "SS:BP-0x6")
    reads = encoder.loads()
    # The push through sp wrote the byte the bp-relative read returns; the saved frame pointer reads back whole under its first name.
    assert reads[0].frame == pushed.frame and reads[0].defined is True and constant(lane(encoder, "ax")[0]) == 0xCD
    assert (reads[1].frame == saved.frame, reads[2].frame == saved_high.frame) == (True, True)
    assert [event.defined for event in reads[1:3]] == [True, True]
    assert constant(lane(encoder, "cx")[0]) == 0xAB
    # The local below it was never stored.
    assert reads[3].frame.identity == "SS:BP-0x1" and reads[3].defined is False


def test_a_frame_register_the_path_replaced_names_another_generation() -> None:
    region = TypedRegion()
    region.store(MemSpace.SS, -2, 0x11, 1, "bp")
    region.store_register("bp", reg("ax", 2))
    region.store_register("al", region.load(3, MemSpace.SS, -2, 1, "bp"))
    encoder = frame_encoder()
    assert encoder.encode(region.instructions).refusal is None
    stored, read = encoder.stores()[0], encoder.loads()[0]
    # The same displacement over another frame pointer is another slot. The path took the new pointer from a
    # free register: it cannot prove the old store misses the byte, so the reach of that store stays undecided.
    assert read.frame != stored.frame and read.defined is None
    assert (stored.frame.identity, read.frame.generation, read.frame.identity) == ("SS:BP-0x2", 1, "SS:BP[1]-0x2")


def test_a_call_contract_may_release_the_stack_by_the_value_of_a_register() -> None:
    region = TypedRegion()
    region.store_register("ax", const(0x22, 2))
    # The call pushes its return address before the typed call, as the importer emits it.
    region.store_register("sp", region.compute("Iop_Sub16", 10, reg("sp", 2), const(2, 2)))
    region.store(MemSpace.SS, 0, 0x1234, 2, "sp")
    region.effect("CALL", const(0x2000, 4))
    probe = SymbolicCallContract8616("probe", 0x2000, 2, 0, ("bx", "cx"), (), "ax")
    encoder = frame_encoder(contracts=(probe,))
    assert encoder.encode(region.instructions).refusal is None
    model = evaluate(encoder, FRAME_REGISTERS_8616, sp=0x7F00)
    # The probe returns through the address the call pushed and leaves the frame size it was given on the stack.
    assert model.eval(encoder.calls()[0].stack.value).as_long() == 0x7F00 - 2
    assert model.eval(lane(encoder, "sp")[0]).as_long() == 0x7F00 - 0x22
    byte_view = SymbolicCallContract8616("probe", 0x2000, 2, 0, (), (), "al")
    refused(frame_encoder(contracts=(byte_view,)).encode(region.instructions), SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "not readable as 16 bits")


FIRST_CONTRACT_8616 = SymbolicCallContract8616(
    "first", 0x2000, 2, 4, ("ax",),
    (SymbolicCallArgument8616("bx", SymbolicArgumentClass8616.VALUE), SymbolicCallArgument8616("si", SymbolicArgumentClass8616.POINTER, MemSpace.DS, 2)),
)
SECOND_CONTRACT_8616 = SymbolicCallContract8616("second", 0x2004, 2, 0, ("dx",))


def test_calls_are_ordered_events_with_arguments_stack_and_the_contract_responses() -> None:
    region = TypedRegion()
    region.effect("CALL", const(0x2000, 4))
    region.effect("CALL", const(0x2004, 4), addr=0x1003)
    encoder = memory_encoder(fixed={"si": 0x30}, contracts=(FIRST_CONTRACT_8616, SECOND_CONTRACT_8616))
    assert encoder.encode(region.instructions).refusal is None
    first, second = encoder.calls()
    assert (first.target, second.target, first.index, second.index) == (0x2000, 0x2004, 0, 1)
    assert constant(first.stack.value) == 0x7F00 and constant(second.stack.value) == 0x7F06
    assert constant(lane(encoder, "sp")[0]) == 0x7F00 + 6 + 2
    assert z3.simplify(first.arguments[0].value).sexpr() == z3.simplify(lane(encoder, "bx")[0]).sexpr()
    assert constant(first.arguments[1].value) == 0x30
    assert [z3.simplify(byte.value).sexpr() for byte in first.arguments[1].pointee] == ["memory_ds_0030", "memory_ds_0031"]
    assert [view for view, _term in first.responses] == ["ax"]
    assert z3.simplify(lane(encoder, "ax")[0]).sexpr() == "call0_ax" and z3.simplify(lane(encoder, "dx")[0]).sexpr() == "call1_dx"
    assert "cx" not in {name for name, _bits in encoder.written_registers()}


def test_a_call_without_a_contract_or_with_an_unresolved_target_refuses() -> None:
    uncontracted = TypedRegion()
    uncontracted.effect("CALL", const(0x3000, 4))
    refused(memory_encoder(contracts=(FIRST_CONTRACT_8616,)).encode(uncontracted.instructions), SymbolicEncodingRefusalKind8616.UNSUPPORTED_EFFECT, "has no external contract")
    unresolved = TypedRegion()
    unresolved.effect("CALL", IRValue(MemSpace.TMP, name="t9", size=4, source_tmp=9))
    result = memory_encoder(contracts=(FIRST_CONTRACT_8616,)).encode(unresolved.instructions)
    refused(result, SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING, "call target is not a proven constant")
    assert [gap.source_tmp for gap in result.premise_gaps] == [9]


def test_a_path_leaves_through_a_return_or_an_outer_jump_and_goes_on_through_an_inner_one() -> None:
    region = TypedRegion()
    region.effect("JMP", const(0x2004, 4))
    region.effect("RET")
    encoder = memory_encoder(entries=frozenset({0x2004}))
    result = encoder.encode(region.instructions)
    assert result.refusal is None and result.encoded_instructions == 2
    assert encoder.exit.kind is SymbolicExitKind8616.RETURN and encoder.exit.target is None
    outer = TypedRegion()
    outer.effect("JMP", const(0x3000, 4))
    leaving = memory_encoder(entries=frozenset({0x2004}))
    assert leaving.encode(outer.instructions).refusal is None
    assert (leaving.exit.kind, leaving.exit.target) == (SymbolicExitKind8616.JUMP, 0x3000)
    refused(leaving.encode(region.instructions), SymbolicEncodingRefusalKind8616.UNSUPPORTED_EFFECT, "follows the exit of the path")


def test_a_conditional_exit_keeps_its_predicate_and_the_taken_edge_guards_later_writes() -> None:
    branch = IRInstr("CJMP", None, (IRCondition("zero", (reg("ax", 2),)), const(0x1004, 2)), size=0, addr=0x1000)
    encoder = memory_encoder()
    result = encoder.encode([branch])
    assert result.refusal is None and encoder.branch is not None and encoder.exit.kind is SymbolicExitKind8616.NONE
    assert encoder.branch.target == 0x1004 and z3.is_true(encoder.branch.known)
    region = TypedRegion()
    region.store_register("bx", const(1, 2))
    region.store(MemSpace.DS, 0x40, 0x99)
    with pytest.raises(ValueError, match="take one edge"):
        encoder.encode([region.instructions[0]])
    encoder.take_branch(True)
    assert encoder.encode(region.instructions).refusal is None and encoder.branch is None
    taken, offset = lane(encoder, "bx")[0], lane(encoder, "ax")[0]
    assert z3.simplify(z3.substitute(taken, (offset, z3.BitVecVal(0, 16)))).sexpr() == "#x0001"
    assert z3.simplify(z3.substitute(encoder.stores()[0].data, (offset, z3.BitVecVal(1, 16)))).sexpr() == "#x99"
    assert z3.is_false(z3.simplify(z3.substitute(encoder.stores()[0].guard, (offset, z3.BitVecVal(1, 16)))))
    unsigned = IRInstr("CJMP", None, (IRCondition("ult", (reg("bx", 2), reg("cx", 2))), const(0x1008, 2)), size=0, addr=0x1000)
    ordered = memory_encoder()
    assert ordered.encode([unsigned]).refusal is None
    solver = z3.Solver()
    solver.add(ordered.branch.condition, z3.UGT(lane(ordered, "bx")[0], lane(ordered, "cx")[0]))
    assert solver.check() == z3.unsat
