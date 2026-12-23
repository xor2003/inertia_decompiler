# cython: language_level=3, infer_types=True
"""Exact-width symbolic encoding of one existing typed IR region.

Layer: Validation.
Responsibility: bind the typed definitions of one typed IR path to the
exact-width terms owned by ``symbolic_encoding`` under one entry state. The
encoder is a pure function of typed ``IRValue``, ``IRAddress``, ``IRCondition``
and ``IRInstr`` objects: it decodes no machine opcode, reads no rendered text,
mutates no IR and performs no solver query. It reads every operand from the
pre-instruction state before committing the destination, follows the IR read
contract for pinned temporaries and earned decorations, and uses the
authoritative register layout for overlapping views. Memory is a finite byte
model: the logical spaces stay separate, a store or a load is one ordered
event, an entry byte is a free input or a fixed cell, and two spaces interact
only through a typed proven relation. A byte the path addresses through a
frame register plus a constant is a named frame slot, whichever register or
segment register the path reaches it through once their values are proven
equal; any other unresolved byte belongs to the entry array of its backing. A
load records whether an earlier store of the path defined its byte. A call to
a target outside the path is
one ordered event whose effect on the caller comes from a typed external
contract. A path stops at a conditional exit or leaves the region through a
jump or a return. Every definition it cannot bind exactly refuses with a typed
cause instead of guessing a value, a width, an address or a defined bit.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

import typing
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

import z3

from inertia.ir.condition_ir import normalize_condition_op_8616
from inertia.ir.core import IRActiveUnary8616, IRAddress, IRCondition, IRInstr, IRValue, MemSpace
from inertia.ir.scalar_instruction_effects import scalar_select_result_bits_8616
from inertia.ir.scalar_value_projection import (
    ScalarBinaryKind8616,
    ScalarProjection8616,
    ScalarProjectionKind8616,
    scalar_binary_operation_8616,
    scalar_produced_decoration_8616,
    scalar_read_projection_8616,
)
from inertia.semantics.register_value_preservation import register_value_projection_8616

from .symbolic_encoding import (
    SymbolicDefinition8616,
    SymbolicEncodingRefusal8616,
    SymbolicEncodingRefusalKind8616,
    SymbolicPremiseGap8616,
    SymbolicStorage8616,
    symbolic_arithmetic_8616,
    symbolic_authored_8616,
    symbolic_bit_8616,
    symbolic_boolean_8616,
    symbolic_comparison_8616,
    symbolic_condition_predicate_8616,
    symbolic_conversion_8616,
    symbolic_defined_arithmetic_8616,
    symbolic_full_mask_8616,
    symbolic_is_fully_known_8616,
    symbolic_predicate_8616,
    symbolic_shift_8616,
    symbolic_storage_parent_8616,
    symbolic_store_result_8616,
    symbolic_unsupported_8616,
)

__all__ = [
    "Bound8616",
    "SymbolicAccessEvent8616",
    "SymbolicAccessKind8616",
    "SymbolicArgumentClass8616",
    "SymbolicBranch8616",
    "SymbolicCallArgument8616",
    "SymbolicCallArgumentEvent8616",
    "SymbolicCallContract8616",
    "SymbolicCallEvent8616",
    "SymbolicExit8616",
    "SymbolicExitKind8616",
    "SymbolicFrameBase8616",
    "SymbolicFrameSlot8616",
    "SymbolicLane8616",
    "SymbolicMemoryBinding8616",
    "SymbolicMemoryCell8616",
    "SymbolicMemoryRelation8616",
    "SymbolicPremiseKind8616",
    "SymbolicRegionEncoder8616",
    "SymbolicRegionPremise8616",
    "SymbolicRegionResult8616",
    "region_readers_8616",
    "symbolic_register_lane_8616",
]

Bound8616 = typing.TypeAliasType("Bound8616", SymbolicDefinition8616 | SymbolicEncodingRefusal8616)  # noqa: UP040 - Cython cannot parse PEP 695 type statements.

_STORAGE_SIZES_8616: frozenset[int] = frozenset({1, 2, 4, 8})
_SHIFT_KINDS_8616: frozenset[ScalarBinaryKind8616] = frozenset({
    ScalarBinaryKind8616.SHL, ScalarBinaryKind8616.SHR,
})
_BOOLEAN_KINDS_8616: frozenset[ScalarBinaryKind8616] = frozenset({
    ScalarBinaryKind8616.AND, ScalarBinaryKind8616.OR, ScalarBinaryKind8616.XOR,
})
_ONE_8616: z3.BitVecRef = z3.BitVecVal(1, 1)
# A one-bit predicate occupies one byte of IR storage.
_PREDICATE_STORAGE_BITS_8616: int = 8
# The IR's typed effects: memory accesses, the exits of a path, and the
# annotations a path binds no meaning to.
_MEMORY_OPERATIONS_8616: frozenset[str] = frozenset({"LOAD", "STORE"})
_EXIT_OPERATIONS_8616: frozenset[str] = frozenset({"CJMP", "JMP", "RET"})
_UNBOUND_OPERATIONS_8616: frozenset[str] = frozenset({"NOP", "DIRTY", "EXIT", "IMARK"})
# A refused instruction of one of these kinds always stops the path, whatever
# reads its destination: it changes memory, the stack or the control state.
_EFFECT_OPERATIONS_8616: frozenset[str] = _MEMORY_OPERATIONS_8616 | _EXIT_OPERATIONS_8616 | _UNBOUND_OPERATIONS_8616 | frozenset({"CALL"})
_MEMORY_SPACES_8616: frozenset[MemSpace] = frozenset({MemSpace.SS, MemSpace.DS, MemSpace.ES, MemSpace.CS})
_OFFSET_BITS_8616: int = 16
_ADDRESS_BITS_8616: int = 32
_MAX_ACCESS_BYTES_8616: int = 4


@dataclass(frozen=True, )
class SymbolicLane8616:
    """Value and definedness of one register view at a program point."""

    value: z3.BitVecRef
    known: z3.BitVecRef
    bits: int


class SymbolicFrameBase8616(StrEnum):
    """The frame register a stack slot counts from: ``bp`` is named before ``sp`` when both reach a byte."""

    BP = "bp"
    SP = "sp"


@dataclass(frozen=True, )
class SymbolicFrameSlot8616:
    """One byte of the stack frame of an encoded path.

    ``byte`` is the identity of the byte inside the state of the path: the
    identity of the lane term of a frame register combined with the
    displacement from it, so two accesses that reach the same byte through
    different registers or with different names share one slot. The other
    fields only name it and take no part in equality:
    ``base`` and ``displacement`` relate the byte to the value of a frame
    register at the first access that named it, taken modulo 65536 (the
    no-wrap premise of that access excludes a wrap), and ``generation``
    counts how many times the path had replaced that register's value before.
    ``identity`` is the name the def-use evidence of the validation uses for
    the byte, such as ``SS:BP-0x14``.
    """

    byte: int
    base: SymbolicFrameBase8616 = field(compare=False)
    displacement: int = field(compare=False)
    generation: int = field(default=0, compare=False)

    def __post_init__(self) -> None:
        """Refuse a displacement outside the signed 16-bit range and a negative generation."""
        if not -0x8000 <= self.displacement < 0x8000:
            raise ValueError(f"frame slot displacement {self.displacement:#x} is outside the signed 16-bit range")
        if self.generation < 0:
            raise ValueError("a frame slot generation is not negative")

    @property
    def identity(self) -> str:
        """Return the def-use name of this byte: ``SS:BP-0x14``, naming the generation once the frame was replaced."""
        frame = f"{self.base.value.upper()}[{self.generation}]" if self.generation else self.base.value.upper()
        return f"SS:{frame}{self.displacement:+#x}"


@dataclass(frozen=True, )
class SymbolicRegionResult8616:
    """Outcome of encoding one region: the bound prefix and its first refusal."""

    encoded_instructions: int
    refusal: SymbolicEncodingRefusal8616 | None
    premise_gaps: tuple[SymbolicPremiseGap8616, ...] = ()
    premises: tuple[SymbolicRegionPremise8616, ...] = ()
    dead_definitions: tuple[int, ...] = ()


def _splice_lane_8616(storage: z3.BitVecRef, shift: int, bits: int, lane: z3.BitVecRef) -> z3.BitVecRef:
    """Splice one lane into a storage term, keeping the surrounding bits."""
    width = storage.size()
    high = width - (shift + bits)
    parts: list[z3.BitVecRef] = []
    if high:
        parts.append(z3.Extract(width - 1, shift + bits, storage))
    parts.append(lane)
    if shift:
        parts.append(z3.Extract(shift - 1, 0, storage))
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def symbolic_register_lane_8616(storage: SymbolicStorage8616, view: str, parent: str) -> SymbolicLane8616 | None:
    """Return one register view as an exact lane of its storage parent."""
    lane = register_value_projection_8616(parent, view)
    if lane is None:
        return None
    shift, bits = lane
    # A constant parent mask must stay a constant lane mask: later rules
    # recognize fully defined operands through constant masks.
    return SymbolicLane8616(
        z3.Extract(shift + bits - 1, shift, storage.value),
        z3.simplify(z3.Extract(shift + bits - 1, shift, storage.known)),
        bits,
    )


def _shape_refusal_8616(value: object) -> SymbolicEncodingRefusal8616 | None:
    """Return why one operand cannot be a scalar definition at a supported width."""
    if not isinstance(value, IRValue):
        return symbolic_unsupported_8616(
            SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "operand",
            f"{type(value).__name__} is not a scalar typed value",
        )
    if value.index is not None or value.call_output is not None or value.offset:
        return symbolic_unsupported_8616(
            SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "operand",
            "indexed, displaced or call-produced value has no scalar definition",
        )
    if value.size not in _STORAGE_SIZES_8616:
        return symbolic_unsupported_8616(
            SymbolicEncodingRefusalKind8616.BAD_WIDTH, "operand",
            f"storage size {value.size} is not a supported scalar width",
        )
    return None


def _constant_8616(bound: SymbolicDefinition8616) -> int | None:
    """Return the value of one fully defined constant term, or ``None`` for any other term."""
    known = z3.simplify(bound.known)
    if not isinstance(known, z3.BitVecNumRef) or known.as_long() != (1 << known.size()) - 1:
        return None
    decoded = z3.simplify(bound.value)
    return typing.cast(z3.BitVecNumRef, decoded).as_long() if isinstance(decoded, z3.BitVecNumRef) else None


def _first_refusal_8616(bounds: Sequence[Bound8616]) -> SymbolicEncodingRefusal8616 | None:
    """Return the first typed refusal among operand bindings, if any."""
    for bound in bounds:
        if isinstance(bound, SymbolicEncodingRefusal8616):
            return bound
    return None


def _owned_decoration_8616(instruction: IRInstr) -> tuple[str, ...]:
    """Return the IR scalar owner's decoration as a tuple of strings, empty when it gives none.

    The owner types its result as ``object``. A value that is not a tuple of
    strings breaks that owner contract and is raised here, never coerced.
    """
    earned = scalar_produced_decoration_8616(instruction)
    if earned is None:
        return ()
    if not isinstance(earned, tuple) or not all(isinstance(item, str) for item in earned):
        raise TypeError(f"the IR scalar owner labelled {instruction.op} with {earned!r}")
    return earned


def _earned_decoration_8616(instruction: IRInstr) -> tuple[str, ...]:
    """Return the decoration one encoded producer earns for later pinned reads.

    The IR scalar owner labels the operations it supports and lets a move
    copy its source decoration. The importer also copies a producing
    expression's own operation tag onto later reads of the same temporary, so
    a comparison or shift that this encoder binds exactly keeps its own
    operation name; an unearned or different decoration still refuses.
    """
    label = _owned_decoration_8616(instruction)
    if label or instruction.op == "MOV":
        return label
    return (str(instruction.op),)


class SymbolicMemoryRelation8616(StrEnum):
    """Proven relation between two logical memory spaces."""

    SHARED = "shared"
    DISJOINT = "disjoint"


class SymbolicPremiseKind8616(StrEnum):
    """The condition an exact access encoding depends on."""

    NO_WRAP = "no_wrap"


class SymbolicExitKind8616(StrEnum):
    """How one encoded path leaves its region."""

    NONE = "none"
    JUMP = "jump"
    RETURN = "return"


class SymbolicAccessKind8616(StrEnum):
    """Which side of memory one ordered byte access touches."""

    STORE = "store"
    LOAD = "load"


class SymbolicArgumentClass8616(StrEnum):
    """What one call argument of the caller's path denotes."""

    VALUE = "value"
    POINTER = "pointer"


@dataclass(frozen=True, )
class SymbolicMemoryBinding8616:
    """Typed evidence for the relation of two logical spaces.

    ``provenance`` names the owner that proved the relation. A pair without a
    binding has an unknown overlap and refuses as soon as one path accesses
    both of its spaces.
    """

    left: MemSpace
    right: MemSpace
    relation: SymbolicMemoryRelation8616
    provenance: str


@dataclass(frozen=True, )
class SymbolicMemoryCell8616:
    """Bytes one logical space is proven to hold at entry."""

    space: MemSpace
    offset: int
    data: bytes


@dataclass(frozen=True, )
class SymbolicCallArgument8616:
    """One argument the caller's path hands to a called target.

    A ``VALUE`` argument is the register view itself. A ``POINTER`` argument
    is the register view and the ``width`` bytes it addresses in ``space``:
    both are observed at the call, so a changed pointee or a changed pointer
    is a visible difference.
    """

    view: str
    kind: SymbolicArgumentClass8616
    space: MemSpace | None = None
    width: int = 0


@dataclass(frozen=True, )
class SymbolicCallContract8616:
    """External effect of one called target on the caller's path.

    The callee's code is outside the path: a call is one ordered event, every
    register view in ``responses`` is read afterwards as a fresh response of
    that event, and every other view keeps its value. ``return_bytes`` is the
    width of the return address the call pushed (2 near, 4 far) and
    ``stack_release`` the number of further bytes the callee removes before it
    returns (``0`` for ``ret`` and ``retf``, ``n`` for ``ret n``).
    ``stack_release_view`` names a 16-bit register view whose value at the
    call the callee also removes before it returns: a stack probe that leaves
    the frame size it was given on the stack removes ``ax``. The stack pointer
    after the return is the one at the call plus ``return_bytes`` and
    ``stack_release`` minus that value.
    """

    name: str
    target: int
    return_bytes: int
    stack_release: int = 0
    responses: tuple[str, ...] = ()
    arguments: tuple[SymbolicCallArgument8616, ...] = ()
    stack_release_view: str | None = None


@dataclass(frozen=True, )
class SymbolicAccessEvent8616:
    """One ordered byte access: its logical space, its 16-bit offset and its data.

    ``index`` numbers the accesses of the same kind along the path;
    ``instruction`` is the position of the machine instruction that performed
    the access along the path and orders accesses of different kinds.
    ``frame`` names the frame slot the encoder proved the byte to be, or is
    ``None`` for a constant offset or a byte of the entry array. ``defined`` on
    a load tells whether an earlier store of the path wrote the byte: ``True``
    when one provably did, ``False`` when none can have, ``None`` when an
    earlier store reaches it only under a condition; a store carries ``None``.
    """

    index: int
    kind: SymbolicAccessKind8616
    space: MemSpace
    offset: z3.BitVecRef
    offset_known: z3.BitVecRef
    data: z3.BitVecRef
    data_known: z3.BitVecRef
    instruction: int
    guard: z3.BoolRef | None = None
    frame: SymbolicFrameSlot8616 | None = None
    defined: bool | None = None


@dataclass(frozen=True, )
class SymbolicCallArgumentEvent8616:
    """One observed call argument: the register view and, for a pointer, the bytes it addresses."""

    view: str
    kind: SymbolicArgumentClass8616
    value: z3.BitVecRef
    known: z3.BitVecRef
    pointee: tuple[SymbolicDefinition8616, ...] = ()


@dataclass(frozen=True, )
class SymbolicCallEvent8616:
    """One ordered call to a target outside the path, with its arguments and stack pointer.

    ``index`` numbers the calls along the path; ``instruction`` is the position
    of the machine instruction that performed the call along the path.
    """

    index: int
    target: int
    arguments: tuple[SymbolicCallArgumentEvent8616, ...]
    stack: SymbolicLane8616
    instruction: int
    responses: tuple[tuple[str, z3.BitVecRef], ...] = ()
    guard: z3.BoolRef | None = None


@dataclass(frozen=True, )
class SymbolicExit8616:
    """How and where one encoded path left its region."""

    kind: SymbolicExitKind8616
    target: int | None
    guard: z3.BoolRef | None = None


@dataclass(frozen=True, )
class SymbolicBranch8616:
    """The conditional exit one path stopped at.

    The typed IR branches to ``target`` when ``condition`` holds and goes on
    with the block's next instruction otherwise.
    """

    condition: z3.BoolRef
    known: z3.BoolRef
    target: int
    guard: z3.BoolRef | None


@dataclass(frozen=True, )
class SymbolicRegionPremise8616:
    """One condition the exact encoding of an access depends on."""

    kind: SymbolicPremiseKind8616
    term: z3.BoolRef
    space: MemSpace
    instruction_index: int
    address: int | None


class _AccessRefused8616(Exception):
    """One access the finite memory model cannot bind; the encoder turns it into a typed refusal."""

    def __init__(self, kind: SymbolicEncodingRefusalKind8616, detail: str) -> None:
        """Keep the typed cause and the detail of the refused access."""
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


@dataclass(frozen=True, )
class _Write8616:
    """One stored byte: the proven backing it belongs to, its offset, its data, its guard and its frame slot when it has one."""

    backing: MemSpace
    offset: SymbolicDefinition8616
    data: SymbolicDefinition8616
    guard: z3.BoolRef | None
    slot: SymbolicFrameSlot8616 | None = None


# The byte position of one access inside the backing of its space: a constant offset or a frame slot.
_Position8616 = typing.TypeAliasType("_Position8616", int | SymbolicFrameSlot8616)  # noqa: UP040 - Cython cannot parse PEP 695 type statements.


def _signed_offset_8616(value: int) -> int:
    """Return one 16-bit offset as the signed displacement it denotes."""
    return value - 0x10000 if value >= 0x8000 else value


def _decided_8616(term: z3.BoolRef) -> bool | None:
    """Return whether one simplified condition is proven true, proven false or undecided."""
    if z3.is_true(term):
        return True
    return False if z3.is_false(term) else None


def _same_byte_8616(write: _Write8616, position: _Position8616 | None, offset: z3.BitVecRef) -> bool | None:
    """Return whether one earlier write and one access address the same byte of their backing.

    Two resolved positions are decided by identity alone, except that two
    different frame slots fall back to the equality of their offset terms:
    one byte reached under two names is still one byte.
    """
    if write.slot is not None and position is not None:
        if write.slot == position:
            return True
        if isinstance(position, SymbolicFrameSlot8616):
            return _decided_8616(z3.simplify(write.offset.value == offset))
        return False
    return _decided_8616(z3.simplify(write.offset.value == offset))


def _input_order_8616(key: tuple[MemSpace, _Position8616]) -> tuple[str, int, int, int, int]:
    """Order the named entry bytes by backing, then the constant offsets before the frame slots."""
    space, position = key
    if isinstance(position, SymbolicFrameSlot8616):
        rank = 0 if position.base is SymbolicFrameBase8616.BP else 1
        return (space.value, 1, rank, position.generation, position.displacement)
    return (space.value, 0, 0, 0, position)


def _grouped_spaces_8616(
    bindings: Sequence[SymbolicMemoryBinding8616],
) -> tuple[dict[MemSpace, set[MemSpace]], list[tuple[MemSpace, MemSpace]]]:
    """Merge the spaces joined by a proven shared backing and keep the declared disjoint pairs."""
    groups: dict[MemSpace, set[MemSpace]] = {space: {space} for space in _MEMORY_SPACES_8616}
    disjoint: list[tuple[MemSpace, MemSpace]] = []
    for binding in bindings:
        if binding.left == binding.right or binding.left not in _MEMORY_SPACES_8616 or binding.right not in _MEMORY_SPACES_8616:
            raise ValueError(f"memory binding {binding.left.value}~{binding.right.value} does not relate two segmented spaces")
        if binding.relation is SymbolicMemoryRelation8616.SHARED:
            merged = groups[binding.left] | groups[binding.right]
            for space in merged:
                groups[space] = merged
        else:
            disjoint.append((binding.left, binding.right))
    for left, right in disjoint:
        if min(groups[left], key=lambda item: item.value) == min(groups[right], key=lambda item: item.value):
            raise ValueError(f"memory spaces {left.value} and {right.value} are declared both shared and disjoint")
    return groups, disjoint


def _fixed_bytes_8616(cells: Sequence[SymbolicMemoryCell8616], backing: Callable[[MemSpace], MemSpace]) -> dict[tuple[MemSpace, int], int]:
    """Normalize the fixed entry bytes to their proven backing; two values for one byte are a contradiction."""
    fixed: dict[tuple[MemSpace, int], int] = {}
    for cell in cells:
        if cell.space not in _MEMORY_SPACES_8616 or cell.offset < 0 or not cell.data or cell.offset + len(cell.data) > 0x10000:
            raise ValueError(f"memory cell {cell.space.value}:{cell.offset:#x} is not a byte range of one segmented space")
        for position, byte in enumerate(cell.data):
            key = (backing(cell.space), cell.offset + position)
            if key in fixed and fixed[key] != byte:
                raise ValueError(f"conflicting entry bytes for {cell.space.value}:{cell.offset + position:#x}")
            fixed[key] = byte
    return fixed


class _Memory8616:
    """Finite byte model of the logical memory spaces.

    Entry memory is read on demand: a fixed cell is a constant and any other
    byte is a free input recorded for the witness. A byte of a frame slot is
    one named free input; any other byte the path addresses through an
    unresolved offset belongs to the entry array of its backing, under the
    fixed cells and named inputs of that backing. Writes
    form one ordered log, and a load folds the writes of the same proven
    backing in order, so the latest write to a byte is what a read returns.
    Two spaces interact only through a typed proven
    relation; a pair without one refuses as soon as the path accesses both.
    """

    def __init__(
        self, cells: Sequence[SymbolicMemoryCell8616] = (), bindings: Sequence[SymbolicMemoryBinding8616] = (),
    ) -> None:
        """Group the spaces by proven shared backing and normalize the fixed entry bytes to it."""
        self._groups, self._disjoint = _grouped_spaces_8616(bindings)
        self._fixed = _fixed_bytes_8616(cells, self.backing)
        self._writes: list[_Write8616] = []
        self._stores: list[SymbolicAccessEvent8616] = []
        self._loads: list[SymbolicAccessEvent8616] = []
        self._inputs: dict[tuple[MemSpace, _Position8616], z3.BitVecRef] = {}
        self._seen: dict[tuple[MemSpace, _Position8616], MemSpace] = {}
        self._slot_offsets: dict[SymbolicFrameSlot8616, z3.BitVecRef] = {}
        self._arrays: dict[MemSpace, z3.ArrayRef] = {}
        self._touched: list[MemSpace] = []

    def backing(self, space: MemSpace) -> MemSpace:
        """Return the canonical space of the proven backing ``space`` belongs to."""
        return min(self._groups[space], key=lambda item: item.value)

    def relation(self, left: MemSpace, right: MemSpace) -> SymbolicMemoryRelation8616 | None:
        """Return the proven relation of two spaces, or ``None`` when their overlap is unknown."""
        if self.backing(left) == self.backing(right):
            return SymbolicMemoryRelation8616.SHARED
        for first, second in self._disjoint:
            if {self.backing(first), self.backing(second)} == {self.backing(left), self.backing(right)}:
                return SymbolicMemoryRelation8616.DISJOINT
        return None

    def _touch(self, space: MemSpace) -> None:
        """Require a proven relation with every space the path accessed before."""
        for other in self._touched:
            if self.relation(space, other) is None:
                first, second = sorted((other.value, space.value))
                raise _AccessRefused8616(
                    SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING,
                    f"overlap between {first} and {second} is unproven: only a proven relation compares them",
                )
        if space not in self._touched:
            self._touched.append(space)

    def entry_byte(self, space: MemSpace, offset: int) -> SymbolicDefinition8616:
        """Return the entry byte of one backing: a fixed constant or one free input."""
        backing = self.backing(space)
        fixed = self._fixed.get((backing, offset))
        if fixed is not None:
            return SymbolicDefinition8616(z3.BitVecVal(fixed, 8), symbolic_full_mask_8616(8), 8)
        return self._named_byte_8616(space, offset, z3.BitVecVal(offset, _OFFSET_BITS_8616))

    def _named_byte_8616(self, space: MemSpace, position: _Position8616, offset: z3.BitVecRef) -> SymbolicDefinition8616:
        """Return the entry byte of one resolved position, creating its free input at first use.

        A frame slot has no fixed cell. Once the path has read the backing
        through an unresolved offset, a new free input is the byte of that
        entry array at its own index; an unresolved access read before it
        folds the fixed cells and the named inputs of its backing over the
        array. One byte has one entry value under either kind of access.
        """
        backing = self.backing(space)
        if not isinstance(position, SymbolicFrameSlot8616):
            fixed = self._fixed.get((backing, position))
            if fixed is not None:
                return SymbolicDefinition8616(z3.BitVecVal(fixed, 8), symbolic_full_mask_8616(8), 8)
        key = (backing, position)
        term = self._inputs.get(key)
        if term is None:
            if isinstance(position, SymbolicFrameSlot8616):
                generation = f"{position.generation}_" if position.generation else ""
                term = z3.BitVec(f"frame_{position.base.value}_{generation}{position.displacement & 0xFFFF:04x}", 8)
                self._slot_offsets[position] = offset
                index: z3.BitVecRef = offset
            else:
                term = z3.BitVec(f"memory_{backing.value}_{position:04x}", 8)
                index = z3.BitVecVal(position, _OFFSET_BITS_8616)
            array = self._arrays.get(backing)
            if array is not None:
                term = z3.Select(array, index)
            self._inputs[key] = term
            self._seen[key] = space
        return SymbolicDefinition8616(term, symbolic_full_mask_8616(8), 8)

    def _unresolved_byte_8616(self, space: MemSpace, offset: z3.BitVecRef) -> z3.BitVecRef:
        """Return the entry content of one unresolved byte of ``space`` at ``offset``.

        The entry array of the backing holds every byte; a fixed cell or a
        named free byte of that backing takes precedence at its own index, so
        one byte has one entry value under either kind of access.
        """
        backing = self.backing(space)
        value: z3.BitVecRef = z3.Select(self._entry_array_8616(space), offset)
        for (owner, position), byte in self._fixed.items():
            if owner == backing:
                value = z3.If(offset == z3.BitVecVal(position, _OFFSET_BITS_8616), z3.BitVecVal(byte, 8), value)
        for (owner, position), term in self._inputs.items():
            if owner == backing:
                index = self._slot_offsets[position] if isinstance(position, SymbolicFrameSlot8616) else z3.BitVecVal(position, _OFFSET_BITS_8616)
                value = z3.If(offset == index, term, value)
        return value

    def _entry_array_8616(self, space: MemSpace) -> z3.ArrayRef:
        """Return the free entry array of one backing, created at first use."""
        backing = self.backing(space)
        array = self._arrays.get(backing)
        if array is None:
            array = z3.Array(f"entry_{backing.value}", z3.BitVecSort(_OFFSET_BITS_8616), z3.BitVecSort(8))
            self._arrays[backing] = array
        return array

    def inputs(self) -> tuple[tuple[MemSpace, _Position8616, z3.BitVecRef], ...]:
        """Return every free entry byte the path accessed, named by the space it was first reached through."""
        return tuple(
            (self._seen.get(key, key[0]), key[1], self._inputs[key])
            for key in sorted(self._inputs, key=_input_order_8616)
        )

    def load(
        self, space: MemSpace, offset: SymbolicDefinition8616, guard: z3.BoolRef | None, instruction: int,
        frame: SymbolicFrameSlot8616 | None = None,
    ) -> SymbolicDefinition8616:
        """Return one byte of ``space`` at ``offset`` after every earlier write of its backing.

        ``instruction`` is the position of the machine instruction that reads
        the byte. ``frame`` names the frame slot the encoder proved the byte
        to be: the byte then belongs to the stack space whatever segment
        register the access used, and its entry content is one named input.
        """
        owner = MemSpace.SS if frame is not None else space
        self._touch(owner)
        position: _Position8616 | None = frame
        if frame is not None:
            bound = self._named_byte_8616(owner, frame, offset.value)
        else:
            resolved = _constant_8616(offset)
            position = resolved
            if resolved is None:
                bound = SymbolicDefinition8616(self._unresolved_byte_8616(space, offset.value), symbolic_full_mask_8616(8), 8)
            else:
                offset = SymbolicDefinition8616(z3.BitVecVal(resolved, _OFFSET_BITS_8616), symbolic_full_mask_8616(_OFFSET_BITS_8616), _OFFSET_BITS_8616)
                bound = self.entry_byte(space, resolved)
        backing = self.backing(owner)
        value, known = bound.value, bound.known
        defined: bool | None = False
        # Chronological order: every later write to the byte replaces what the earlier ones left.
        for write in self._writes:
            if write.backing != backing:
                continue
            here = _same_byte_8616(write, position, offset.value)
            if here is False:
                continue
            stored_value, stored_known = write.data.value, write.data.known
            if write.guard is not None:
                stored_value, stored_known = z3.If(write.guard, stored_value, value), z3.If(write.guard, stored_known, known)
            if here is True:
                value, known, defined = stored_value, stored_known, True
            else:
                condition = write.offset.value == offset.value
                value, known = z3.If(condition, stored_value, value), z3.If(condition, stored_known, known)
                if defined is not True:
                    defined = None
        self._loads.append(
            SymbolicAccessEvent8616(len(self._loads), SymbolicAccessKind8616.LOAD, space, offset.value, offset.known, value, known, instruction, guard, frame, defined)
        )
        return SymbolicDefinition8616(value, known, 8)

    def store(
        self, space: MemSpace, offset: SymbolicDefinition8616, data: SymbolicDefinition8616, guard: z3.BoolRef | None, instruction: int,
        frame: SymbolicFrameSlot8616 | None = None,
    ) -> None:
        """Append one stored byte of ``space`` to the ordered write log; ``instruction`` positions the storing machine instruction."""
        owner = MemSpace.SS if frame is not None else space
        self._touch(owner)
        if frame is not None:
            self._named_byte_8616(owner, frame, offset.value)
        self._stores.append(
            SymbolicAccessEvent8616(len(self._stores), SymbolicAccessKind8616.STORE, space, offset.value, offset.known, data.value, data.known, instruction, guard, frame, None)
        )
        self._writes.append(_Write8616(self.backing(owner), offset, data, guard, frame))

    def stores(self) -> tuple[SymbolicAccessEvent8616, ...]:
        """Return the ordered store events of the path."""
        return tuple(self._stores)

    def loads(self) -> tuple[SymbolicAccessEvent8616, ...]:
        """Return the ordered load events of the path."""
        return tuple(self._loads)


class _RegisterFile8616:
    """Storage terms keyed by parent; every laid-out view is an extract or update.

    A register name without an authoritative layout is an opaque guest slot:
    the IR owner names such a slot by its offset and publishes no view for
    it. Its first access creates one free input term at the accessed width,
    later accesses must keep that width, and its value stays observable. No
    architectural meaning is assumed for an opaque slot.
    """

    def __init__(self, storages: dict[str, SymbolicStorage8616]) -> None:
        """Own one mutable copy of the supplied parent storages."""
        self._storages = dict(storages)

    def read(self, name: str, bits: int | None) -> SymbolicLane8616 | None:
        """Return one register view, or ``None`` when its layout or width refuses.

        ``bits`` is needed only for an opaque guest slot; a laid-out view
        carries its own width.
        """
        parent = symbolic_storage_parent_8616(name)
        if parent is None:
            if bits is None:
                return None
            storage = self._opaque(name, bits)
            return None if storage is None else SymbolicLane8616(storage.value, storage.known, bits)
        storage = self._storages.get(parent)
        return None if storage is None else symbolic_register_lane_8616(storage, name, parent)

    def write(self, name: str, value: z3.BitVecRef, known: z3.BitVecRef) -> bool:
        """Update one register lane inside its parent, preserving the other bits."""
        bits = value.size()
        parent = symbolic_storage_parent_8616(name)
        if parent is None:
            storage = self._opaque(name, bits)
            if storage is None:
                return False
            self._storages[name] = SymbolicStorage8616(name, value, known)
            return True
        storage = self._storages.get(parent)
        lane = register_value_projection_8616(parent, name)
        if storage is None or lane is None:
            return False
        shift, lane_bits = lane
        if lane_bits != bits or known.size() != bits:
            return False
        self._storages[parent] = SymbolicStorage8616(
            parent,
            _splice_lane_8616(storage.value, shift, bits, value),
            _splice_lane_8616(storage.known, shift, bits, known),
        )
        return True

    def write_refusal(self, name: str, bits: int) -> SymbolicEncodingRefusalKind8616:
        """Return why one register view of ``bits`` cannot be written."""
        parent = symbolic_storage_parent_8616(name)
        if parent is None:
            storage = self._storages.get(name)
            return SymbolicEncodingRefusalKind8616.BAD_WIDTH if storage is not None and storage.value.size() != bits else SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE
        if self._storages.get(parent) is None:
            return SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE
        return SymbolicEncodingRefusalKind8616.BAD_WIDTH

    def _opaque(self, name: str, bits: int) -> SymbolicStorage8616 | None:
        """Return the opaque slot of one width, creating its free input at first use."""
        storage = self._storages.get(name)
        if storage is None:
            storage = SymbolicStorage8616(name, z3.BitVec(f"entry_{name}", bits), symbolic_full_mask_8616(bits))
            self._storages[name] = storage
        return storage if storage.value.size() == bits else None

    def storage(self, name: str) -> SymbolicStorage8616 | None:
        """Return the opaque slot stored under one name, if the region created it."""
        return self._storages.get(name) if symbolic_storage_parent_8616(name) is None else None

    def refusal(self, name: str, bits: int) -> SymbolicEncodingRefusalKind8616:
        """Return why one register view of ``bits`` cannot be read."""
        parent = symbolic_storage_parent_8616(name)
        if parent is not None:
            storage = self._storages.get(parent)
            if storage is None:
                return SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE
            return SymbolicEncodingRefusalKind8616.BAD_WIDTH
        storage = self._storages.get(name)
        if storage is None:
            return SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE
        return SymbolicEncodingRefusalKind8616.BAD_WIDTH if storage.value.size() != bits else SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE


def _referenced_temporaries_8616(value: object, found: set[int]) -> None:
    """Collect every pinned temporary one typed operand reads, directly or through an address, condition or pending operation."""
    if isinstance(value, IRValue):
        if value.source_tmp is not None:
            found.add(value.source_tmp)
        if value.active_unary is not None:
            _referenced_temporaries_8616(value.active_unary.operand, found)
        if value.index is not None:
            _referenced_temporaries_8616(value.index, found)
    elif isinstance(value, IRAddress):
        for base in value.base_values:
            _referenced_temporaries_8616(base, found)
    elif isinstance(value, IRCondition):
        for argument in value.args:
            _referenced_temporaries_8616(argument, found)


def region_readers_8616(instructions: Iterable[IRInstr]) -> frozenset[int]:
    """Return every pinned temporary one sequence of typed instructions reads."""
    found: set[int] = set()
    for instruction in instructions:
        for argument in instruction.args:
            _referenced_temporaries_8616(argument, found)
    return frozenset(found)


def _later_readers_8616(instructions: Sequence[IRInstr], live_out: frozenset[int]) -> list[frozenset[int]]:
    """Return, for every instruction, the temporaries that instructions after it, or the region's exit, read."""
    later: set[int] = set(live_out)
    readers: list[frozenset[int]] = [frozenset()] * len(instructions)
    for index in range(len(instructions) - 1, -1, -1):
        readers[index] = frozenset(later)
        for argument in instructions[index].args:
            _referenced_temporaries_8616(argument, later)
    return readers


def _is_unread_scalar_8616(instruction: IRInstr, later: frozenset[int]) -> bool:
    """Return whether one instruction is a side-effect-free temporary definition that nothing later reads."""
    destination = instruction.dst
    return (
        str(instruction.op) not in _EFFECT_OPERATIONS_8616
        and isinstance(destination, IRValue) and destination.space is MemSpace.TMP
        and destination.source_tmp is not None and destination.source_tmp not in later
    )


def _numeral_conversion_8616(op: str, result_bits: int) -> ScalarProjection8616 | None:
    """Return the conversion a pending operation declares when its operand is a numeral.

    A numeral has one value at every width, so the conversion's own declared
    source width is the constant's authored width; byte storage alone would
    prove nothing for a produced operand.
    """
    for source in (1, 8, 16, 32, 64):
        decision = scalar_read_projection_8616(read_expr=(op,), read_bits=result_bits, produced=(), produced_bits=source)
        if decision is not None and decision.kind is ScalarProjectionKind8616.CONVERSION:
            return decision
    return None


def _indexed_contracts_8616(contracts: Sequence[SymbolicCallContract8616]) -> dict[int, SymbolicCallContract8616]:
    """Index the external call contracts by target after checking that each one is well formed."""
    indexed: dict[int, SymbolicCallContract8616] = {}
    for contract in contracts:
        if contract.target in indexed:
            raise ValueError(f"two external contracts name call target {contract.target:#x}")
        if contract.return_bytes not in {2, 4} or contract.stack_release < 0 or contract.stack_release % 2:
            raise ValueError(f"contract {contract.name} does not state a near or far return and an even cleanup")
        if contract.stack_release_view is not None and not contract.stack_release_view:
            raise ValueError(f"contract {contract.name} names an empty stack release view")
        for argument in contract.arguments:
            if argument.kind is SymbolicArgumentClass8616.POINTER and (
                argument.space is None or argument.space not in _MEMORY_SPACES_8616 or not 1 <= argument.width <= _MAX_ACCESS_BYTES_8616
            ):
                raise ValueError(f"contract {contract.name} states pointer argument {argument.view} without a segmented space and width")
        indexed[contract.target] = contract
    return indexed


class SymbolicRegionEncoder8616:
    """Bind typed IR definitions to exact-width terms from one entry state."""

    def __init__(
        self, entry: Sequence[SymbolicStorage8616], *, memory: Sequence[SymbolicMemoryCell8616] = (),
        bindings: Sequence[SymbolicMemoryBinding8616] = (), entries: Collection[int] = (),
        contracts: Sequence[SymbolicCallContract8616] = (),
    ) -> None:
        """Start from a fresh copy of the supplied symbolic entry storages.

        ``entries`` are the instruction addresses that begin a block inside
        the region: a jump to one of them stays inside and any other jump
        leaves. ``contracts`` are the external effects of the called targets;
        two contracts for one target are a contradiction.
        """
        self._registers = _RegisterFile8616({item.name: item for item in entry})
        self._memory = _Memory8616(memory, bindings)
        self._entries = frozenset(entries)
        self._contracts = _indexed_contracts_8616(contracts)
        self._calls: list[SymbolicCallEvent8616] = []
        # The position of the machine instruction being encoded along the path: it advances whenever the address changes.
        self._machine = -1
        self._machine_address: int | None = None
        self._premises: list[SymbolicRegionPremise8616] = []
        self._guard: z3.BoolRef | None = None
        self._branch: SymbolicBranch8616 | None = None
        self._exit = SymbolicExit8616(SymbolicExitKind8616.NONE, None)
        self._jump: int | None = None
        self._temporaries: dict[int, SymbolicDefinition8616] = {}
        self._written: dict[str, int] = {}
        self._gaps: dict[int, SymbolicPremiseGap8616] = {}
        self._reading: tuple[int, int | None] = (-1, None)
        # Per frame register: the identity of its lane term at the last frame slot named through it, and that slot's generation.
        self._frame_generations: dict[SymbolicFrameBase8616, tuple[int, int]] = {}
        # Per frame byte key: the slot that names it, so every access to one byte shares one slot ...
        self._frame_slots: dict[int, SymbolicFrameSlot8616] = {}
        # ... with the simplified offset term each slot was first reached through, to know a byte reached under another key.
        self._frame_terms: dict[SymbolicFrameSlot8616, z3.BitVecRef] = {}

    @property
    def exit(self) -> SymbolicExit8616:
        """Return how and where the path left its region, or that it did not."""
        return self._exit

    @property
    def branch(self) -> SymbolicBranch8616 | None:
        """Return the conditional exit the path stopped at, if it stopped at one."""
        return self._branch

    @property
    def guard(self) -> z3.BoolRef | None:
        """Return the conjunction of the branch edges the path has taken."""
        return self._guard

    def stores(self) -> tuple[SymbolicAccessEvent8616, ...]:
        """Return the ordered store events of the path."""
        return self._memory.stores()

    def loads(self) -> tuple[SymbolicAccessEvent8616, ...]:
        """Return the ordered load events of the path."""
        return self._memory.loads()

    def calls(self) -> tuple[SymbolicCallEvent8616, ...]:
        """Return the ordered call events of the path."""
        return tuple(self._calls)

    def memory_inputs(self) -> tuple[tuple[MemSpace, int | SymbolicFrameSlot8616, z3.BitVecRef], ...]:
        """Return every free entry byte the path accessed: a constant offset or one frame slot."""
        return self._memory.inputs()

    def premises(self) -> tuple[SymbolicRegionPremise8616, ...]:
        """Return every condition an access encoding depends on."""
        return tuple(self._premises)

    def take_jump(self) -> int | None:
        """Return and clear the target of the last jump that stayed inside the region."""
        target, self._jump = self._jump, None
        return target

    def take_branch(self, taken: bool) -> None:
        """Continue the path along one edge of the conditional exit it stopped at."""
        if self._branch is None:
            raise ValueError("the path did not stop at a conditional exit")
        edge = self._branch.condition if taken else z3.Not(self._branch.condition)
        self._guard = edge if self._guard is None else z3.And(self._guard, edge)
        self._branch = None

    def _on_path_8616(self, term: z3.BitVecRef) -> z3.BitVecRef:
        """Return the value one state term takes on the path.

        A write under the guard keeps the earlier value for the edge the path
        did not take: its term is a selected pair, and a later write nests
        that pair inside its arithmetic. Wherever the path guard implies a
        selection, the path sees the selected value alone, whatever encloses
        it; the storage identity of an access is judged on that value.
        """
        selected = z3.simplify(term)
        if self._guard is None:
            return selected
        if selected.decl().kind() == z3.Z3_OP_ITE and z3.is_true(z3.simplify(z3.Implies(self._guard, selected.arg(0)))):
            return self._on_path_8616(typing.cast(z3.BitVecRef, selected.arg(1)))
        if not z3.is_app(selected):
            return selected
        children = [self._on_path_8616(typing.cast(z3.BitVecRef, child)) for child in selected.children()]
        if children == list(selected.children()):
            return selected
        return z3.simplify(typing.cast(z3.BitVecRef, selected.decl()(*children)))

    def written_registers(self) -> tuple[tuple[str, int], ...]:
        """Return every architectural register view the region wrote, with its width."""
        return tuple(sorted(self._written.items()))

    def read_register(self, view: str, bits: int | None = None) -> SymbolicLane8616 | None:
        """Return one register view at the current program point.

        ``bits`` is required only for an opaque guest slot that the region
        has not accessed yet; laid-out views carry their own width.
        """
        parent = symbolic_storage_parent_8616(view)
        if parent is None and bits is None:
            storage = self._registers.storage(view.lower())
            if storage is None:
                return None
            bits = storage.value.size()
        return None if bits == 0 else self._registers.read(view.lower(), bits)

    def encode(self, instructions: Sequence[IRInstr], *, live_out: Collection[int] = ()) -> SymbolicRegionResult8616:
        """Encode instructions in order and stop at the first typed refusal or at the exit of the path.

        A side-effect-free scalar definition of a temporary that nothing
        later in this sequence reads, and which ``live_out`` does not name as
        read after the sequence, is dead here. No observation depends on it: a
        missing definition it reads is left to its first live reader, and when
        its own operands cannot be bound it is left unbound and reported by
        index instead of refusing the whole path. A later read of an unbound
        temporary is a missing live-input premise, never a guessed value. A
        refused memory access, call or exit stops the path whatever reads its
        result.
        """
        if self._branch is not None:
            raise ValueError("the path stopped at a conditional exit: take one edge before encoding further")
        readers = _later_readers_8616(instructions, frozenset(live_out))
        dead: list[int] = []
        for index, instruction in enumerate(instructions):
            if instruction.addr != self._machine_address:
                self._machine_address = instruction.addr
                self._machine += 1
            if self._exit.kind is not SymbolicExitKind8616.NONE:
                return SymbolicRegionResult8616(
                    index,
                    self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_EFFECT, "instruction follows the exit of the path"),
                    tuple(self._gaps.values()), tuple(self._premises), tuple(dead),
                )
            refusal = self._observe(index, instruction)
            if _is_unread_scalar_8616(instruction, readers[index]):
                self._forget_gaps_read_at(index)
                if refusal is not None:
                    dead.append(index)
                    refusal = None
            if refusal is not None:
                return SymbolicRegionResult8616(index, refusal, tuple(self._gaps.values()), tuple(self._premises), tuple(dead))
            if self._branch is not None or self._exit.kind is not SymbolicExitKind8616.NONE:
                return SymbolicRegionResult8616(index + 1, None, tuple(self._gaps.values()), tuple(self._premises), tuple(dead))
        return SymbolicRegionResult8616(len(instructions), None, tuple(self._gaps.values()), tuple(self._premises), tuple(dead))

    def _forget_gaps_read_at(self, index: int) -> None:
        """Drop the premise gaps one dead reader was the first to record, so a live reader names itself."""
        for source, gap in tuple(self._gaps.items()):
            if gap.reader_index == index:
                del self._gaps[source]

    def _observe(self, index: int, instruction: IRInstr) -> SymbolicEncodingRefusal8616 | None:
        """Read operands from the pre-instruction state, then commit the destination."""
        self._reading = (index, instruction.addr)
        operation = str(instruction.op)
        if operation in _MEMORY_OPERATIONS_8616:
            return self._access(index, instruction, operation)
        if operation == "CALL":
            return self._call(index, instruction)
        if operation == "CJMP":
            return self._conditional(index, instruction)
        if operation in _EXIT_OPERATIONS_8616:
            return self._leave(index, instruction, operation)
        if operation in _UNBOUND_OPERATIONS_8616:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_EFFECT,
                "annotation has no exact encoding in a path region",
            )
        destination = instruction.dst
        if destination is None or destination.space not in {MemSpace.TMP, MemSpace.REG}:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_EFFECT,
                "instruction has no scalar temporary or register destination",
            )
        result = self._result(instruction, index, destination.size * 8)
        if isinstance(result, SymbolicEncodingRefusal8616):
            return self._located(index, instruction, result)
        return self._commit(index, instruction, destination, result)

    def _refuse(
        self, index: int, instruction: IRInstr, kind: SymbolicEncodingRefusalKind8616, detail: str,
    ) -> SymbolicEncodingRefusal8616:
        """Build the typed refusal of one instruction with its source identity."""
        return symbolic_unsupported_8616(kind, str(instruction.op), detail, index, instruction.addr)

    @staticmethod
    def _located(index: int, instruction: IRInstr, refusal: SymbolicEncodingRefusal8616) -> SymbolicEncodingRefusal8616:
        """Attach the refusing instruction's identity to an operand-level refusal."""
        if refusal.instruction_index >= 0:
            return refusal
        return symbolic_unsupported_8616(
            refusal.kind, refusal.op, refusal.detail, index, instruction.addr,
        )

    def _result(self, instruction: IRInstr, index: int, storage_bits: int) -> Bound8616:
        """Evaluate one typed producer into its destination storage width."""
        op = str(instruction.op)
        arguments = instruction.args
        if op == "MOV" and len(arguments) == 1:
            return self._move(instruction, index, storage_bits)
        if op.startswith("SELECT"):
            return self._select(instruction, index, storage_bits)
        comparison = symbolic_comparison_8616(op)
        if len(arguments) != 2 or (comparison is None and scalar_binary_operation_8616(op) is None):
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION,
                "scalar producer has no exact two-operand encoding",
            )
        width = storage_bits if comparison is None else comparison[2]
        left = self._read_at_width(arguments[0], width, index, instruction)
        right = self._read(arguments[1])
        refused = _first_refusal_8616((left, right))
        if refused is not None:
            return refused
        assert isinstance(left, SymbolicDefinition8616) and isinstance(right, SymbolicDefinition8616)
        produced = _earned_decoration_8616(instruction)
        if comparison is not None:
            return self._compare(index, instruction, comparison, left, right, storage_bits, produced)
        return self._binary(instruction, index, op, left, right, storage_bits, produced)

    def _move(self, instruction: IRInstr, index: int, storage_bits: int) -> Bound8616:
        """Bind one move at the destination width, retaining the source decoration."""
        bound = self._read(instruction.args[0])
        if isinstance(bound, SymbolicEncodingRefusal8616):
            return bound
        if bound.value.size() == storage_bits:
            return SymbolicDefinition8616(
                bound.value, bound.known, bound.semantic_bits, _owned_decoration_8616(instruction),
            )
        return self._refuse(
            index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
            f"move of a {bound.value.size()}-bit value into {storage_bits} bits of storage",
        )

    def _compare(
        self, index: int, instruction: IRInstr, comparison: tuple[str, bool, int],
        left: SymbolicDefinition8616, right: SymbolicDefinition8616,
        storage_bits: int, produced: tuple[str, ...],
    ) -> Bound8616:
        """Bind one comparison to a one-bit predicate stored in one byte."""
        if storage_bits != 8 or right.value.size() != left.value.size():
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
                "comparison operands or predicate storage differ from the authored width",
            )
        predicate = symbolic_predicate_8616(comparison, left.value, right.value)
        defined = symbolic_defined_arithmetic_8616(left, right)
        return symbolic_store_result_8616(
            z3.If(predicate, _ONE_8616, z3.BitVecVal(0, 1)), z3.Extract(0, 0, defined), 1, 8, produced,
        )

    def _binary(
        self, instruction: IRInstr, index: int, op: str, left: SymbolicDefinition8616,
        right: SymbolicDefinition8616, storage_bits: int, produced: tuple[str, ...],
    ) -> Bound8616:
        """Apply one typed binary producer at exact width."""
        operation = scalar_binary_operation_8616(op)
        if operation is None or operation.bits != storage_bits:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION,
                "binary producer has no exact-width encoding",
            )
        if operation.kind in _SHIFT_KINDS_8616:
            return self._shift(instruction, index, operation.kind, left, right, storage_bits, produced)
        if right.value.size() != storage_bits:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
                "binary producer operand differs from the operation width",
            )
        if operation.kind in _BOOLEAN_KINDS_8616:
            result = symbolic_boolean_8616(operation.kind, left, right)
        else:
            result = symbolic_arithmetic_8616(operation.kind, left, right)
        return SymbolicDefinition8616(result.value, result.known, storage_bits, produced)

    def _shift(
        self, instruction: IRInstr, index: int, kind: ScalarBinaryKind8616,
        left: SymbolicDefinition8616, right: SymbolicDefinition8616,
        storage_bits: int, produced: tuple[str, ...],
    ) -> Bound8616:
        """Apply a shift proven by a constant in-range count; anything else refuses."""
        if not (symbolic_is_fully_known_8616(right.known) and isinstance(right.value, z3.BitVecNumRef)):
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION,
                "shift count is not a proven constant",
            )
        count = right.value.as_long()
        if count >= storage_bits:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.OUT_OF_RANGE_SHIFT,
                f"shift count {count} exceeds the {storage_bits}-bit operand",
            )
        result = symbolic_shift_8616(kind, left, count)
        return SymbolicDefinition8616(result.value, result.known, storage_bits, produced)

    def _select(self, instruction: IRInstr, index: int, storage_bits: int) -> Bound8616:
        """Apply one typed three-input selection with its one-bit guard."""
        result_bits = scalar_select_result_bits_8616(instruction)
        # The authored result fills whole storage bytes: one bit sits in one byte.
        if result_bits is None or result_bits < 1 or len(instruction.args) != 3 or -(-result_bits // 8) * 8 != storage_bits:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
                "selection is not one validated scalar result width",
            )
        guard_argument, *arms = instruction.args
        guard = self._read_at_width(guard_argument, _PREDICATE_STORAGE_BITS_8616, index, instruction)
        operands = (guard, *(self._read_at_width(arm, storage_bits, index, instruction) for arm in arms))
        refused = _first_refusal_8616(operands)
        if refused is not None:
            return refused
        assert isinstance(guard, SymbolicDefinition8616)
        taken, skipped = typing.cast(tuple[SymbolicDefinition8616, SymbolicDefinition8616], operands[1:])
        if guard.semantic_bits != 1:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
                "selection guard is not an authored one-bit predicate",
            )
        choice = symbolic_bit_8616(guard, 0)
        known = z3.If(choice.defined, z3.If(choice.value, taken.known, skipped.known), taken.known & skipped.known)
        return symbolic_store_result_8616(z3.If(choice.value, taken.value, skipped.value), known, result_bits, storage_bits)

    def _commit(
        self, index: int, instruction: IRInstr, destination: IRValue, result: SymbolicDefinition8616,
    ) -> SymbolicEncodingRefusal8616 | None:
        """Publish one definition after every operand has been read."""
        if destination.space is MemSpace.TMP:
            if destination.source_tmp is None:
                return self._refuse(
                    index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE,
                    "temporary destination is not pinned to its definition",
                )
            self._temporaries[destination.source_tmp] = result
            return None
        name = None if destination.name is None else destination.name.lower()
        if name is None:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH, "register destination has no name")
        return self._write_register(name, result.value, result.known, index, instruction)

    def _write_register(
        self, name: str, value: z3.BitVecRef, known: z3.BitVecRef, index: int, instruction: IRInstr,
    ) -> SymbolicEncodingRefusal8616 | None:
        """Publish one register write, keeping the earlier state where the path guard does not hold."""
        if self._guard is not None:
            previous = self._registers.read(name, value.size())
            if previous is None:
                return self._refuse(
                    index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE,
                    f"guarded write of {name} has no earlier register state to keep",
                )
            value, known = z3.If(self._guard, value, previous.value), z3.If(self._guard, known, previous.known)
        if not self._registers.write(name, value, known):
            return self._refuse(
                index, instruction, self._registers.write_refusal(name, value.size()),
                f"register {name} cannot be written as a {value.size()}-bit view of its authoritative layout",
            )
        self._written[name] = value.size()
        return None

    def _read_at_width(self, value: object, bits: int, index: int, instruction: IRInstr) -> Bound8616:
        """Read one operand and require the width its operation consumes."""
        bound = self._read(value)
        if isinstance(bound, SymbolicEncodingRefusal8616) or bound.value.size() == bits:
            return bound
        return self._refuse(
            index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
            f"operand width {bound.value.size()} does not match operation width {bits}",
        )

    def _read(self, value: object) -> Bound8616:
        """Bind one typed IR value exactly, following the IR read contract."""
        shape = _shape_refusal_8616(value)
        if shape is not None:
            return shape
        assert isinstance(value, IRValue)
        unary = value.active_unary
        if unary is not None:
            if value.source_tmp is not None:
                return symbolic_unsupported_8616(
                    SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "operand",
                    "pinned temporary read carries a pending operation",
                )
            operand = self._read(unary.operand)
            if isinstance(operand, SymbolicEncodingRefusal8616):
                return operand
            return self._apply_unary(unary, operand, value.size * 8)
        if value.source_tmp is not None:
            return self._read_temporary(value)
        if value.space is MemSpace.CONST and value.const is not None:
            bits = value.size * 8
            return SymbolicDefinition8616(
                z3.BitVecVal(value.const & ((1 << bits) - 1), bits), symbolic_full_mask_8616(bits), bits,
            )
        if value.space is MemSpace.REG and value.name is not None:
            name = value.name.lower()
            lane = self._registers.read(name, value.size * 8)
            if lane is None:
                return symbolic_unsupported_8616(
                    self._registers.refusal(name, value.size * 8), "operand",
                    f"register {name} cannot be read as a {value.size}-byte view",
                )
            if lane.bits != value.size * 8:
                return symbolic_unsupported_8616(
                    SymbolicEncodingRefusalKind8616.BAD_WIDTH, "operand",
                    f"register {name} is a {lane.bits}-bit lane, read as {value.size} bytes",
                )
            return SymbolicDefinition8616(lane.value, lane.known, lane.bits)
        return symbolic_unsupported_8616(
            SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "operand",
            f"{value.space.value} storage is not a scalar input",
        )

    def _read_temporary(self, value: IRValue) -> Bound8616:
        """Read a pinned temporary, consuming at most one earned or exact conversion."""
        source = value.source_tmp
        read_bits = value.size * 8
        bound = self._temporaries.get(source) if source is not None else None
        if bound is None:
            return self._gap(value, source if source is not None else -1, read_bits)
        if (value.expr or ()) == bound.produced:
            return bound
        decision = scalar_read_projection_8616(
            read_expr=value.expr, read_bits=read_bits, produced=(), produced_bits=bound.semantic_bits,
        )
        if decision is None or decision.kind is not ScalarProjectionKind8616.CONVERSION:
            return symbolic_unsupported_8616(
                SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "operand",
                f"temporary t{source} decoration {value.expr} is neither earned nor one exact conversion",
            )
        authored_value, authored_known = symbolic_authored_8616(bound)
        return symbolic_conversion_8616(
            decision.signed, SymbolicDefinition8616(authored_value, authored_known, bound.semantic_bits),
            decision.target_bits, read_bits,
        )

    def _gap(self, value: IRValue, source: int, read_bits: int) -> Bound8616:
        """Bind a read of an undefined temporary as a missing live-input premise.

        The temporary gets one unconstrained term per source with no proven
        bits. The gap is recorded with its first reader; a later read at a
        different width is a width defect, not another gap.
        """
        reader_index, reader_addr = self._reading
        gap = self._gaps.get(source)
        if gap is None:
            gap = SymbolicPremiseGap8616(source, z3.BitVec(f"gap_t{source}_{read_bits}", read_bits), reader_index, reader_addr)
            self._gaps[source] = gap
        if gap.value.size() != read_bits:
            return symbolic_unsupported_8616(
                SymbolicEncodingRefusalKind8616.BAD_WIDTH, "operand",
                f"temporary t{source} is first read as {gap.value.size()} bits and then as {read_bits} bits",
            )
        return SymbolicDefinition8616(gap.value, z3.BitVecVal(0, read_bits), read_bits)

    def _apply_unary(
        self, unary: IRActiveUnary8616, operand: SymbolicDefinition8616, storage_bits: int,
    ) -> Bound8616:
        """Apply one pending unary operation to its retained operand."""
        authored_value, authored_known = symbolic_authored_8616(operand)
        exact = SymbolicDefinition8616(authored_value, authored_known, operand.semantic_bits)
        decision = scalar_read_projection_8616(
            read_expr=(unary.op,), read_bits=unary.result_bits, produced=(),
            produced_bits=operand.semantic_bits,
        )
        if decision is None and isinstance(authored_value, z3.BitVecNumRef):
            decision = _numeral_conversion_8616(str(unary.op), unary.result_bits)
            if decision is not None:
                width = decision.source_bits
                exact = SymbolicDefinition8616(
                    authored_value if authored_value.size() == width else z3.Extract(width - 1, 0, authored_value), symbolic_full_mask_8616(width), width,
                )
        if decision is not None and decision.kind is ScalarProjectionKind8616.CONVERSION:
            return symbolic_conversion_8616(decision.signed, exact, decision.target_bits, storage_bits)
        if str(unary.op) == f"Iop_Not{unary.result_bits}" and operand.semantic_bits == unary.result_bits:
            return symbolic_store_result_8616(~authored_value, authored_known, unary.result_bits, storage_bits)
        return symbolic_unsupported_8616(
            SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION, str(unary.op),
            "pending unary operation has no exact encoding",
        )

    def _address(self, operand: object, index: int, instruction: IRInstr) -> tuple[MemSpace, SymbolicDefinition8616] | SymbolicEncodingRefusal8616:
        """Resolve one typed segmented address to its logical space and its 16-bit offset."""
        if not isinstance(operand, IRAddress):
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "memory operand is not a typed segmented address")
        if operand.space not in _MEMORY_SPACES_8616:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING, f"{operand.space.value} is not a segmented memory space")
        if operand.size != instruction.size or not 1 <= operand.size <= _MAX_ACCESS_BYTES_8616:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
                f"access of {instruction.size} bytes does not match the typed address width {operand.size}",
            )
        if len(operand.base) != len(operand.base_values):
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "typed address names bases without their values")
        parts: list[SymbolicDefinition8616] = []
        for base in operand.base_values:
            bound = self._read(base)
            if isinstance(bound, SymbolicEncodingRefusal8616):
                return self._located(index, instruction, bound)
            if bound.value.size() != _OFFSET_BITS_8616:
                return self._refuse(
                    index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
                    f"address base is a {bound.value.size()}-bit value, not a 16-bit offset",
                )
            parts.append(bound)
        return operand.space, self._offset(operand, parts, index, instruction)

    def _offset(self, operand: IRAddress, parts: Sequence[SymbolicDefinition8616], index: int, instruction: IRInstr) -> SymbolicDefinition8616:
        """Return the 16-bit offset of one typed address, refusing a wrap and recording the no-wrap premise."""
        values = [_constant_8616(part) for part in parts]
        if all(value is not None for value in values):
            raw = sum(typing.cast(list[int], values)) + operand.offset
            if not 0 <= raw <= 0x10000 - operand.size:
                raise _AccessRefused8616(
                    SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING,
                    f"address {raw:#x} of a {operand.size}-byte access wraps the 16-bit offset of {operand.space.value}",
                )
            return SymbolicDefinition8616(z3.BitVecVal(raw, _OFFSET_BITS_8616), symbolic_full_mask_8616(_OFFSET_BITS_8616), _OFFSET_BITS_8616)
        # A sum keeps a bit only when every addend proves it and every lower bit.
        unknown = z3.BitVecVal(0, _OFFSET_BITS_8616)
        for part in parts:
            unknown = unknown | ~part.known
        for shift in range(1, _OFFSET_BITS_8616):
            unknown = unknown | z3.LShR(unknown, shift)
        wide = z3.SignExt(_OFFSET_BITS_8616, z3.BitVecVal(operand.offset & 0xFFFF, _OFFSET_BITS_8616))
        for part in parts:
            wide = wide + z3.ZeroExt(_OFFSET_BITS_8616, part.value)
        self._premises.append(
            SymbolicRegionPremise8616(
                SymbolicPremiseKind8616.NO_WRAP, z3.And(wide >= 0, wide <= 0xFFFF), operand.space, index, instruction.addr,
            )
        )
        return SymbolicDefinition8616(z3.Extract(15, 0, wide), ~unknown, _OFFSET_BITS_8616)

    @staticmethod
    def _shifted(offset: SymbolicDefinition8616, position: int) -> SymbolicDefinition8616:
        """Return the simplified offset of the ``position``-th following byte of one access."""
        if isinstance(offset.value, z3.BitVecNumRef):
            return SymbolicDefinition8616(z3.BitVecVal(offset.value.as_long() + position, _OFFSET_BITS_8616), offset.known, _OFFSET_BITS_8616)
        return SymbolicDefinition8616(z3.simplify(offset.value + z3.BitVecVal(position, _OFFSET_BITS_8616)), offset.known, _OFFSET_BITS_8616)

    def _access(self, index: int, instruction: IRInstr, operation: str) -> SymbolicEncodingRefusal8616 | None:
        """Bind one typed memory access as ordered byte events of its logical space."""
        arguments = instruction.args
        if (operation == "LOAD") != (instruction.dst is not None) or len(arguments) != (1 if operation == "LOAD" else 2):
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE,
                f"{operation} does not carry one typed address, its data and one destination",
            )
        try:
            resolved = self._address(arguments[0], index, instruction)
        except _AccessRefused8616 as refused:
            return self._refuse(index, instruction, refused.kind, refused.detail)
        if isinstance(resolved, SymbolicEncodingRefusal8616):
            return resolved
        space, offset = resolved
        count = instruction.size
        frame = None
        if _constant_8616(offset) is None:
            # One simplified term per unresolved offset, judged on the path: two accesses to one byte then carry the same term.
            offset = SymbolicDefinition8616(self._on_path_8616(offset.value), offset.known, _OFFSET_BITS_8616)
            # A byte behind an unresolved offset is a frame slot when the offset is the value of a frame register plus a constant.
            frame = self._frame_slot_8616(space, offset)
        try:
            if operation == "LOAD":
                return self._load_bytes_8616(index, instruction, space, offset, frame, count)
            return self._store_bytes_8616(index, instruction, space, offset, frame, count)
        except _AccessRefused8616 as refused:
            return self._refuse(index, instruction, refused.kind, refused.detail)

    def _load_bytes_8616(
        self, index: int, instruction: IRInstr, space: MemSpace, offset: SymbolicDefinition8616, frame: SymbolicFrameSlot8616 | None, count: int,
    ) -> SymbolicEncodingRefusal8616 | None:
        """Bind one typed load as the ordered byte events of its address and commit their little-endian value."""
        destination = instruction.dst
        if destination is None:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "load has no destination")
        parts: list[SymbolicDefinition8616] = []
        for position in range(count):
            byte = self._shifted(offset, position)
            parts.append(self._memory.load(space, byte, self._guard, self._machine, self._byte_slot_8616(frame, byte, position)))
        value = parts[0].value if count == 1 else z3.Concat(*[part.value for part in reversed(parts)])
        known = parts[0].known if count == 1 else z3.Concat(*[part.known for part in reversed(parts)])
        return self._commit(index, instruction, destination, SymbolicDefinition8616(value, known, 8 * count, _owned_decoration_8616(instruction)))

    def _store_bytes_8616(
        self, index: int, instruction: IRInstr, space: MemSpace, offset: SymbolicDefinition8616, frame: SymbolicFrameSlot8616 | None, count: int,
    ) -> SymbolicEncodingRefusal8616 | None:
        """Bind one typed store as the ordered byte events of its address, one per byte, least significant first."""
        data = self._read(instruction.args[1])
        if isinstance(data, SymbolicEncodingRefusal8616):
            return self._located(index, instruction, data)
        if data.value.size() != 8 * count:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
                f"stored data is {data.value.size()} bits for a {count}-byte access",
            )
        for position in range(count):
            piece = (data.value, data.known) if count == 1 else (z3.Extract(8 * position + 7, 8 * position, data.value), z3.Extract(8 * position + 7, 8 * position, data.known))
            byte = self._shifted(offset, position)
            self._memory.store(space, byte, SymbolicDefinition8616(piece[0], piece[1], 8), self._guard, self._machine, self._byte_slot_8616(frame, byte, position))
        return None

    def _byte_slot_8616(self, frame: SymbolicFrameSlot8616 | None, offset: SymbolicDefinition8616, position: int) -> SymbolicFrameSlot8616 | None:
        """Return the frame slot of the ``position``-th byte of one frame access.

        ``offset`` is the simplified offset of that byte; a byte an earlier
        access named keeps its slot, whatever register this access reaches it through.
        """
        if frame is None:
            return None
        displacement = _signed_offset_8616((frame.displacement + position) & 0xFFFF)
        key = (frame.byte & ~0xFFFF) | (displacement & 0xFFFF)
        return self._named_slot_8616(key, offset.value, frame.base, displacement, frame.generation)

    def _frame_slot_8616(self, space: MemSpace, offset: SymbolicDefinition8616) -> SymbolicFrameSlot8616 | None:
        """Return the frame slot of the byte one unresolved access addresses, or ``None`` when none is proven.

        The access must go through the stack space, or through a segment
        register whose value is proven equal to the value of ``ss`` at the
        access, and its offset must be exactly the value of ``bp`` or of
        ``sp`` at the access plus a constant; ``bp`` is named first. A frame
        register the path replaced since the last slot named through it
        opens the next generation.
        """
        if space is not MemSpace.SS and not self._segment_is_stack_8616(space):
            return None
        for base in SymbolicFrameBase8616:
            lane = self._registers.read(base.value, _OFFSET_BITS_8616)
            if lane is None:
                continue
            value = self._on_path_8616(lane.value)
            delta = z3.simplify(offset.value - value)
            if not isinstance(delta, z3.BitVecNumRef):
                continue
            displacement = _signed_offset_8616(delta.as_long())
            identity = value.get_id()
            previous = self._frame_generations.get(base)
            generation = 0 if previous is None or previous[0] == identity else previous[1] + 1
            self._frame_generations[base] = (identity, generation)
            key = (identity << 16) | (displacement & 0xFFFF)
            return self._named_slot_8616(key, offset.value, base, displacement, generation)
        return None

    def _named_slot_8616(self, key: int, offset: z3.BitVecRef, base: SymbolicFrameBase8616, displacement: int, generation: int) -> SymbolicFrameSlot8616:
        """Return the slot of one frame byte, creating it when no earlier access reached that byte.

        ``key`` combines the identity of the frame register's lane term with
        the displacement. A byte first reached under another frame register
        or displacement is recognized by the simplified equality of its
        offset terms, so one byte keeps one slot and one name.
        """
        known = self._frame_slots.get(key)
        if known is not None:
            return known
        for slot, term in self._frame_terms.items():
            if z3.is_true(z3.simplify(term == offset)):
                self._frame_slots[key] = slot
                return slot
        slot = SymbolicFrameSlot8616(key, base, displacement, generation)
        self._frame_slots[key] = slot
        self._frame_terms[slot] = offset
        return slot

    def _segment_is_stack_8616(self, space: MemSpace) -> bool:
        """Return whether the segment register of one space is proven to hold the value of ``ss``.

        Both lanes must be fully defined and their simplified equality must
        be proven: a segment register the path loaded from a stored ``ss``
        reaches the stack, a free or partly unknown one does not.
        """
        segment = self._registers.read(space.value, _OFFSET_BITS_8616)
        stack = self._registers.read("ss", _OFFSET_BITS_8616)
        if segment is None or stack is None:
            return False
        # A lane mask is a term: a concatenation of stored byte masks is judged after simplification.
        if not (
            symbolic_is_fully_known_8616(z3.simplify(segment.known)) and symbolic_is_fully_known_8616(z3.simplify(stack.known))
        ):
            return False
        return z3.is_true(z3.simplify(segment.value == stack.value))

    def _constant_target(self, operand: object, index: int, instruction: IRInstr, what: str) -> int | SymbolicEncodingRefusal8616:
        """Read one control target and require a proven constant."""
        bound = self._read(operand)
        if isinstance(bound, SymbolicEncodingRefusal8616):
            return self._located(index, instruction, bound)
        value = _constant_8616(bound)
        if value is None:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING,
                f"{what} is not a proven constant",
            )
        return value

    def _call(self, index: int, instruction: IRInstr) -> SymbolicEncodingRefusal8616 | None:
        """Bind one call to a target outside the path as an ordered event under its external contract."""
        if len(instruction.args) != 1:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "call does not carry one typed target")
        target = self._constant_target(instruction.args[0], index, instruction, "call target")
        if isinstance(target, SymbolicEncodingRefusal8616):
            return target
        contract = self._contracts.get(target)
        if contract is None:
            return self._refuse(
                index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_EFFECT,
                f"call target {target:#x} has no external contract",
            )
        arguments = self._call_arguments(contract, index, instruction)
        if isinstance(arguments, SymbolicEncodingRefusal8616):
            return arguments
        stack = self._registers.read("sp", _OFFSET_BITS_8616)
        if stack is None:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "stack pointer is not readable at the call")
        responses = tuple((view, z3.BitVec(f"call{len(self._calls)}_{view}", _OFFSET_BITS_8616)) for view in contract.responses)
        self._calls.append(
            SymbolicCallEvent8616(
                len(self._calls), target, arguments, SymbolicLane8616(stack.value, stack.known, _OFFSET_BITS_8616), self._machine, responses, self._guard,
            )
        )
        # The callee returns: its return address and its own cleanup leave the stack.
        released = contract.return_bytes + contract.stack_release
        after = SymbolicDefinition8616(stack.value + z3.BitVecVal(released, _OFFSET_BITS_8616), stack.known, _OFFSET_BITS_8616)
        if contract.stack_release_view is not None:
            view = self._registers.read(contract.stack_release_view.lower(), _OFFSET_BITS_8616)
            if view is None or view.bits != _OFFSET_BITS_8616:
                return self._refuse(
                    index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE,
                    f"contract {contract.name} names stack release view {contract.stack_release_view} that is not readable as 16 bits",
                )
            after = symbolic_arithmetic_8616(
                ScalarBinaryKind8616.SUB, after, SymbolicDefinition8616(view.value, view.known, _OFFSET_BITS_8616),
            )
        refusal = self._write_register(
            "sp", after.value, after.known, index, instruction,
        ) if released or contract.stack_release_view is not None else None
        for view, term in responses:
            if refusal is None:
                refusal = self._write_register(view.lower(), term, symbolic_full_mask_8616(_OFFSET_BITS_8616), index, instruction)
        return refusal

    def _call_arguments(self, contract: SymbolicCallContract8616, index: int, instruction: IRInstr) -> tuple[SymbolicCallArgumentEvent8616, ...] | SymbolicEncodingRefusal8616:
        """Observe every argument the contract names: the register view and, for a pointer, the bytes it addresses."""
        observed: list[SymbolicCallArgumentEvent8616] = []
        try:
            for argument in contract.arguments:
                lane = self._registers.read(argument.view.lower(), _OFFSET_BITS_8616)
                if lane is None:
                    return self._refuse(
                        index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH,
                        f"call argument {argument.view} is not a 16-bit register view",
                    )
                pointee: tuple[SymbolicDefinition8616, ...] = ()
                if argument.kind is SymbolicArgumentClass8616.POINTER:
                    if argument.space is None:
                        return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, f"pointer argument {argument.view} names no segmented space")
                    pointer = SymbolicDefinition8616(lane.value, lane.known, _OFFSET_BITS_8616)
                    pointee = tuple(
                        self._memory.load(argument.space, self._shifted(pointer, position), self._guard, self._machine) for position in range(argument.width)
                    )
                observed.append(SymbolicCallArgumentEvent8616(argument.view, argument.kind, lane.value, lane.known, pointee))
        except _AccessRefused8616 as refused:
            return self._refuse(index, instruction, refused.kind, refused.detail)
        return tuple(observed)

    def _condition(self, operand: object, index: int, instruction: IRInstr) -> tuple[z3.BoolRef, z3.BoolRef] | SymbolicEncodingRefusal8616:
        """Bind one typed branch condition to its predicate and whether every bit it reads is proven."""
        if not isinstance(operand, IRCondition):
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "branch condition is not a typed condition")
        operation = normalize_condition_op_8616(str(operand.op))
        arguments = list(operand.args)
        if operation in {"zero", "nonzero"} and len(arguments) == 1:
            bound = self._read(arguments[0])
            if isinstance(bound, SymbolicEncodingRefusal8616):
                return self._located(index, instruction, bound)
            proven = bound.known == symbolic_full_mask_8616(bound.value.size())
            return z3.simplify(bound.value != 0 if operation == "nonzero" else bound.value == 0), z3.simplify(proven)
        if len(arguments) != 2:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION, f"branch condition {operation} has no exact encoding")
        left, right = self._read(arguments[0]), self._read(arguments[1])
        refused = _first_refusal_8616((left, right))
        if refused is not None:
            return self._located(index, instruction, refused)
        assert isinstance(left, SymbolicDefinition8616) and isinstance(right, SymbolicDefinition8616)
        if left.value.size() != right.value.size():
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.BAD_WIDTH, "branch condition compares two different widths")
        predicate = symbolic_condition_predicate_8616(operation, left.value, right.value)
        if predicate is None:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION, f"branch condition {operation} has no exact encoding")
        full = symbolic_full_mask_8616(left.value.size())
        return z3.simplify(predicate), z3.simplify(z3.And(left.known == full, right.known == full))

    def _conditional(self, index: int, instruction: IRInstr) -> SymbolicEncodingRefusal8616 | None:
        """Stop the path at one conditional exit and keep its predicate, its target and its guard."""
        if len(instruction.args) != 2:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "conditional exit does not carry one condition and one target")
        condition = self._condition(instruction.args[0], index, instruction)
        if isinstance(condition, SymbolicEncodingRefusal8616):
            return condition
        target = self._constant_target(instruction.args[1], index, instruction, "branch target")
        if isinstance(target, SymbolicEncodingRefusal8616):
            return target
        self._branch = SymbolicBranch8616(condition[0], condition[1], target, self._guard)
        return None

    def _leave(self, index: int, instruction: IRInstr, operation: str) -> SymbolicEncodingRefusal8616 | None:
        """Record how the path leaves its region; a jump to an inner block entry goes on."""
        if operation == "RET":
            if instruction.args:
                return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "return carries typed operands this encoder cannot bind")
            self._exit = SymbolicExit8616(SymbolicExitKind8616.RETURN, None, self._guard)
            return None
        if len(instruction.args) != 1:
            return self._refuse(index, instruction, SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE, "jump does not carry one typed target")
        target = self._constant_target(instruction.args[0], index, instruction, "jump target")
        if isinstance(target, SymbolicEncodingRefusal8616):
            return target
        if target not in self._entries:
            self._exit = SymbolicExit8616(SymbolicExitKind8616.JUMP, target, self._guard)
        else:
            self._jump = target
        return None
