# cython: language_level=3, infer_types=True
"""Classify the memory a near-call callee reaches through a pointer argument.

Layer: Semantics.
Responsibility: decode the entry-reachable instructions of one direct near-call
target and interpret their effects on the callee's registers and frame slots.
A value that is exactly an argument word plus a constant is a carrier; a value
that may descend from an argument word without a tracked constant offset is
derived. Every memory operand based on a carrier yields one byte span relative
to that argument slot. An operand that may reach an argument-derived address
without an exact constant offset refuses the whole result: an unknown extent
must stay unknown, never read as a small one. A value loaded through a carrier
is derived, because the pointed object may hold a pointer into itself, and so
is the value a call leaves in AX. A second evidence keeps only what such a refusal still proves for a caller
that asks a narrower question: which argument words the callee stores through
at all, whatever the extent — an access whose base is exactly an argument word
still names that word when its index is unknown. The module does not create
Alias identities, choose C types, mutate codegen, or render C, and it names no
callee by symbol.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import dataclasses
import functools
from collections.abc import Callable
from enum import StrEnum

import cython
from angr.errors import SimEngineError
from capstone import CS_AC_READ, CS_AC_WRITE
from capstone.x86_const import (
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AH,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_BH,
    X86_REG_BL,
    X86_REG_BP,
    X86_REG_BX,
    X86_REG_CH,
    X86_REG_CL,
    X86_REG_CX,
    X86_REG_DH,
    X86_REG_DI,
    X86_REG_DL,
    X86_REG_DX,
    X86_REG_INVALID,
    X86_REG_SI,
    X86_REG_SP,
)

from inertia.frontend.x86_16.frontend_block_inventory import decoded_block_instructions_8616

__all__ = [
    "PointerParameterAccessSpan8616",
    "PointerParameterAccessSpanEvidence8616",
    "PointerParameterAccessSpanFailure8616",
    "PointerParameterAccessSpanStats8616",
    "PointerParameterStore8616",
    "PointerParameterStoreEvidence8616",
    "collect_pointer_parameter_access_spans_8616",
    "collect_pointer_parameter_stores_8616",
    "pointer_parameter_access_spans_by_offset_8616",
    "pointer_parameter_store_slots_8616",
]

_AX8616: int = 0
_CX8616: int = 1
_DX8616: int = 2
_BX8616: int = 3
_SP8616: int = 4
_BP8616: int = 5
_SI8616: int = 6
_DI8616: int = 7

#: Capstone register identifiers mapped to the owning 16-bit register and width.
_PARENTS_8616: dict[int, tuple[int, int]] = {
    X86_REG_AX: (_AX8616, 16), X86_REG_AL: (_AX8616, 8), X86_REG_AH: (_AX8616, 8),
    X86_REG_CX: (_CX8616, 16), X86_REG_CL: (_CX8616, 8), X86_REG_CH: (_CX8616, 8),
    X86_REG_DX: (_DX8616, 16), X86_REG_DL: (_DX8616, 8), X86_REG_DH: (_DX8616, 8),
    X86_REG_BX: (_BX8616, 16), X86_REG_BL: (_BX8616, 8), X86_REG_BH: (_BX8616, 8),
    X86_REG_SP: (_SP8616, 16),
    X86_REG_BP: (_BP8616, 16),
    X86_REG_SI: (_SI8616, 16),
    X86_REG_DI: (_DI8616, 16),
}

#: The callee's BP displacement of the first near-call argument word.
_FIRST_ARGUMENT_OFFSET_8616: cython.longlong = 4
_WORD_BYTES_8616: cython.longlong = 2
_WINDOW_BYTES_8616: cython.longlong = 4096
_WORK_LIMIT_8616: cython.longlong = 20000

# A register or slot value is one of: ``None`` (bears no argument word), a
# carrier ``(1, slot, delta)`` (exactly the word at BP+slot plus ``delta``), or
# ``_DERIVED`` (may descend from an argument word with no tracked offset).
_CARRIER_8616: int = 1
_DERIVED: tuple = (2,)

# Control kinds of one decoded instruction.
_STRAIGHT: int = 0
_BRANCH: int = 1
_JUMP: int = 2
_CALL: int = 3
_TERMINAL: int = 4

_EXACT_BINARY_8616 = frozenset({"add", "sub"})
_UNION_BINARY_8616 = frozenset({"adc", "sbb", "and", "or", "xor", "imul", "shld", "shrd"})
_SHIFT_8616 = frozenset({"shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr"})
_BINARY_8616 = _EXACT_BINARY_8616 | _UNION_BINARY_8616 | _SHIFT_8616
_COMPARE_8616 = frozenset({"cmp", "test"})
_UNARY_DERIVED_8616 = frozenset({"neg", "not"})
_NO_EFFECT_8616 = frozenset({
    "cld", "std", "clc", "stc", "cmc", "nop", "wait", "pushf", "popf", "pushfd", "popfd", "sahf",
})
_TERMINALS_8616 = frozenset({
    "ret", "retf", "retw", "iret", "iretw", "iretd", "hlt", "ud2", "int3", "int1", "syscall",
    "sysenter", "sysexit", "sysret",
})
_CALLS_8616 = frozenset({"call", "callf", "lcall", "int", "into"})
_JUMPS_8616 = frozenset({"jmp", "jmpf", "ljmp"})
_STRINGS_8616 = frozenset({
    "movsb", "movsw", "movsd", "stosb", "stosw", "stosd", "lodsb", "lodsw", "lodsd",
    "scasb", "scasw", "scasd", "cmpsb", "cmpsw", "cmpsd", "insb", "insw", "outsb", "outsw",
})
_REPEAT_PREFIXES_8616 = frozenset({"rep", "repe", "repne", "repnz", "repz"})
_KNOWN_8616 = (
    _BINARY_8616 | _COMPARE_8616 | _UNARY_DERIVED_8616
    | _NO_EFFECT_8616 | _TERMINALS_8616 | _CALLS_8616 | _JUMPS_8616 | _STRINGS_8616
    | frozenset({
        "mov", "xchg", "lea", "inc", "dec", "push", "pop", "mul", "div", "idiv", "xlat",
        "enter", "leave", "lahf", "cbw", "cwde", "cwd", "cdq", "lds", "les",
    })
)


class PointerParameterAccessSpanFailure8616(StrEnum):
    """Stable reasons a callee's pointer-argument extent cannot close."""

    ENTRY_UNDECODABLE = "entry_undecodable"
    BLOCK_UNDECODABLE = "block_undecodable"
    INDIRECT_CONTROL = "indirect_control"
    TARGET_OUT_OF_WINDOW = "target_out_of_window"
    WORK_BUDGET = "work_budget"
    UNSUPPORTED_WIDTH = "unsupported_width"
    UNKNOWN_BASE_REGISTER = "unknown_base_register"
    BP_WITHOUT_FRAME = "bp_without_frame"
    INDEXED_ACCESS = "indexed_access"
    DERIVED_BASE = "derived_base"
    NEGATIVE_ACCESS = "negative_access"
    STRING_ACCESS = "string_access"
    UNKNOWN_INSTRUCTION = "unknown_instruction"


@dataclasses.dataclass(frozen=True, )
class PointerParameterAccessSpan8616:
    """One argument word's byte extent a callee reaches through a pointer."""

    parameter_offset: cython.longlong
    start: cython.longlong
    end: cython.longlong
    loads: cython.longlong
    stores: cython.longlong

    @property
    def width(self) -> cython.longlong:
        """Return the number of bytes the extent covers."""
        return self.end - self.start


@dataclasses.dataclass(frozen=True, )
class PointerParameterAccessSpanStats8616:
    """Closed accounting for one callee's pointer-argument access sites."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0

    @property
    def complete(self) -> cython.bint:
        """Return whether every access site has a retained outcome."""
        return bool(
            self.raw_fact_count >= self.normalized_fact_count
            and self.normalized_fact_count == self.classified_fact_count
            and self.materialized_count <= self.classified_fact_count
            and self.failure_count == 0
        )


@dataclasses.dataclass(frozen=True, )
class PointerParameterAccessSpanEvidence8616:
    """Every argument span of one callee, or one atomic typed refusal."""

    function_addr: cython.longlong
    spans: tuple[PointerParameterAccessSpan8616, ...] = ()
    failure: PointerParameterAccessSpanFailure8616 | None = None
    stats: PointerParameterAccessSpanStats8616 = PointerParameterAccessSpanStats8616()
    instruction_count: cython.longlong = 0

    @property
    def complete(self) -> cython.bint:
        """Return whether the walk covered the callee and every site closed."""
        return bool(
            self.failure is None
            and self.instruction_count > 0
            and self.stats.complete
            and self.stats.materialized_count == len(self.spans)
        )


@dataclasses.dataclass(frozen=True, )
class PointerParameterStore8616:
    """One argument word a callee stores through, at an extent the walk cannot bound."""

    parameter_offset: cython.longlong
    stores: cython.longlong


@dataclasses.dataclass(frozen=True, )
class PointerParameterStoreEvidence8616:
    """Which argument words a callee stores through, bounding no extent.

    ``stores`` names each argument word whose exact carrier is the base of a
    store; ``derived_stores`` counts stores through a base or index that may
    descend from an argument word without a tracked one. The ledger is closed
    over store sites only: a site that only loads proves nothing for a caller
    asking what a call may write. A separate census retains the exact argument
    words used by indexed loads. They require physical backing at the caller
    without establishing a byte extent or contributing to the store ledger.
    """

    function_addr: cython.longlong
    stores: tuple[PointerParameterStore8616, ...] = ()
    derived_stores: cython.longlong = 0
    failure: PointerParameterAccessSpanFailure8616 | None = None
    stats: PointerParameterAccessSpanStats8616 = PointerParameterAccessSpanStats8616()
    instruction_count: cython.longlong = 0
    indexed_read_slots: tuple[int, ...] = ()
    read_stats: PointerParameterAccessSpanStats8616 = PointerParameterAccessSpanStats8616()

    @property
    def complete(self) -> cython.bint:
        """Return whether the walk covered the callee and both ledgers closed."""
        return bool(
            self.failure is None
            and self.instruction_count > 0
            and self.stats.complete
            and self.read_stats.complete
            and self.read_stats.classified_fact_count == self.read_stats.materialized_count
            and self.read_stats.materialized_count == len(self.indexed_read_slots)
            and self.stats.materialized_count == len(self.stores) + (1 if self.derived_stores else 0)
        )


class _Operand8616:
    """One decoded operand in the interpreter's own terms."""

    __slots__ = ("access", "base", "disp", "imm", "index", "kind", "reg", "size")

    def __init__(self, operand: object) -> None:
        self.kind: int = int(operand.type)
        self.access: int = int(operand.access)
        self.reg: int = X86_REG_INVALID
        self.imm: int = 0
        self.size: int = int(operand.size)
        self.base: int = X86_REG_INVALID
        self.index: int = X86_REG_INVALID
        self.disp: int = 0
        if self.kind == X86_OP_REG:
            self.reg = int(operand.reg)
        elif self.kind == X86_OP_IMM:
            self.imm = int(operand.imm)
        elif self.kind == X86_OP_MEM:
            memory = operand.mem
            self.base = int(memory.base)
            self.index = int(memory.index)
            self.disp = int(memory.disp)


class _Instruction8616:
    """One decoded instruction in the interpreter's own terms."""

    __slots__ = ("address", "control", "mnemonic", "operands", "size")

    def __init__(self, address: int, size: int, mnemonic: str, operands: tuple[_Operand8616, ...]) -> None:
        self.address = address
        self.size = size
        self.mnemonic = mnemonic
        self.operands = operands
        self.control = _control_kind_8616(mnemonic)


class _FlowState8616:
    """Registers and frame slots at one instruction's entry, on every path."""

    __slots__ = ("frame", "registers", "slots", "slots_unknown")

    def __init__(self) -> None:
        self.registers: dict[int, tuple] = {}
        self.slots: dict[int, tuple] = {}
        self.frame: bool = False
        self.slots_unknown: bool = False

    def copy(self) -> _FlowState8616:
        """Return an independent copy for one successor path."""
        clone = _FlowState8616()
        clone.registers = dict(self.registers)
        clone.slots = dict(self.slots)
        clone.frame = self.frame
        clone.slots_unknown = self.slots_unknown
        return clone


class _AccessLog8616:
    """Every memory access through an argument word that one walk observed.

    ``sites`` holds the accesses at an exact constant offset, keyed by argument
    slot and site; ``unknown`` the accesses whose base is exactly an argument
    word but whose extent is not a constant, keyed by slot; ``derived`` the
    accesses whose address may descend from an argument word without naming
    one. Each record is ``[reads, writes]`` as 0 or 1. ``tolerant`` walks record
    the unknown and derived accesses and continue; a strict walk refuses.
    """

    __slots__ = ("derived", "failure", "indexed_reads", "instruction_count", "sites", "tolerant", "unknown")

    def __init__(self, tolerant: cython.bint = False) -> None:
        self.sites: dict[tuple[int, tuple], list[int]] = {}
        self.unknown: dict[int, list[int]] = {}
        self.indexed_reads: set[int] = set()
        self.derived: list[int] = [0, 0]
        self.tolerant: cython.bint = tolerant
        self.failure: PointerParameterAccessSpanFailure8616 | None = None
        self.instruction_count: int = 0


class _Refusal8616(Exception):
    """One typed reason the walk cannot prove the extent; never caught as success."""

    def __init__(self, failure: PointerParameterAccessSpanFailure8616) -> None:
        super().__init__(failure.value)
        self.failure = failure


def _refuse_8616(failure: PointerParameterAccessSpanFailure8616) -> None:
    """Stop the walk with one typed refusal."""
    raise _Refusal8616(failure)


def _control_kind_8616(mnemonic: str) -> int:
    """Return how one mnemonic transfers control."""
    if mnemonic in _TERMINALS_8616:
        return _TERMINAL
    if mnemonic in _CALLS_8616:
        return _CALL
    if mnemonic in _JUMPS_8616:
        return _JUMP
    if mnemonic.startswith(("j", "loop")):
        return _BRANCH
    return _STRAIGHT


def _default_slot_8616(offset: int, frame: bool) -> object:
    """Return a frame slot's value before any store: an argument word is a carrier."""
    if frame and offset >= _FIRST_ARGUMENT_OFFSET_8616 and offset % _WORD_BYTES_8616 == 0:
        return (_CARRIER_8616, offset, 0)
    return None


def _join_8616(left: object, right: object) -> object:
    """Return the least upper bound of two values under the carrier lattice."""
    if left == right:
        return left
    return _DERIVED


def _register_value_8616(state: _FlowState8616, register: int, size: int) -> object:
    """Return the value read from one register operand; a byte of a non-clean word is derived."""
    parent = _PARENTS_8616.get(register)
    if parent is None:
        return None
    if size not in (1, 2):
        _refuse_8616(PointerParameterAccessSpanFailure8616.UNSUPPORTED_WIDTH)
    current = state.registers.get(parent[0])
    if parent[1] == 16:
        return current
    return _DERIVED if current is not None else None


def _set_register_8616(state: _FlowState8616, register: int, size: int, value: object) -> None:
    """Write one register operand; a byte write into a non-clean word makes it derived."""
    parent = _PARENTS_8616.get(register)
    if parent is None:
        return
    if size not in (1, 2):
        _refuse_8616(PointerParameterAccessSpanFailure8616.UNSUPPORTED_WIDTH)
    if parent[1] == 16:
        if value is None:
            state.registers.pop(parent[0], None)
        else:
            state.registers[parent[0]] = value
        return
    if state.registers.get(parent[0]) is not None or value is not None:
        state.registers[parent[0]] = _DERIVED


def _indexed_8616(state: _FlowState8616, operand: _Operand8616, sites: _AccessLog8616) -> tuple[cython.bint, cython.bint]:
    """Return whether an index register is present and whether it may descend from an argument.

    A strict walk refuses such an index outright; a tolerant walk keeps it as a
    derived access, because the store still goes through some argument word.
    """
    if operand.index == X86_REG_INVALID:
        return False, False
    index_parent = _PARENTS_8616.get(operand.index)
    if index_parent is None or state.registers.get(index_parent[0]) is not None:
        if not sites.tolerant:
            _refuse_8616(PointerParameterAccessSpanFailure8616.INDEXED_ACCESS)
        return True, True
    return True, False


def _clean_base_site_8616(
    state: _FlowState8616, operand: _Operand8616, indexed: bool, base_parent: tuple | None,
) -> int:
    """Classify a memory operand whose base is absent, a plain frame pointer, or a plain stack pointer."""
    if base_parent is None:
        return 2 if indexed else 3
    if base_parent[0] == _BP8616:
        if not state.frame:
            _refuse_8616(PointerParameterAccessSpanFailure8616.BP_WITHOUT_FRAME)
        return 4 if indexed else 1
    if base_parent[0] == _SP8616:
        if not indexed and operand.disp < _WORD_BYTES_8616:
            return 3
        return 2
    return 2 if indexed else 3


def _record_site_8616(sites: object, slot: int, site: tuple, offset: int, size: int, access: int) -> None:
    """Fold one carrier-based access into its record for the argument slot and the site."""
    reads = 1 if access & CS_AC_READ else 0
    writes = 1 if access & CS_AC_WRITE else 0
    if not reads and not writes:
        reads = writes = 1
    entry = sites.sites.get((slot, site))
    if entry is None:
        sites.sites[(slot, site)] = [offset, offset + size, reads, writes]
        return
    entry[0] = min(entry[0], offset)
    entry[1] = max(entry[1], offset + size)
    entry[2] |= reads
    entry[3] |= writes


def _memory_site_8616(state: _FlowState8616, operand: _Operand8616, sites: object, site: tuple) -> int:
    """Classify one memory operand's address and record a carrier-based site.

    The site kinds are ``0`` for an access through a carrier (recorded), ``1``
    for a frame slot, ``2`` for memory whose loaded value is not a tracked
    frame slot (a stack read above the return address, or any indexed
    address), ``3`` for memory no argument word can address, ``4`` for a
    frame slot an index selects, whose stores hide the other slots, and ``5``
    for an access through an argument word whose extent is no constant — a
    tolerant walk records it by argument word and continues.
    """
    if operand.size not in (1, 2):
        _refuse_8616(PointerParameterAccessSpanFailure8616.UNSUPPORTED_WIDTH)
    indexed, index_derived = _indexed_8616(state, operand, sites)
    base_parent = _PARENTS_8616.get(operand.base) if operand.base != X86_REG_INVALID else None
    base_value = None
    if base_parent is not None:
        base_value = state.registers.get(base_parent[0])
    elif operand.base != X86_REG_INVALID:
        _refuse_8616(PointerParameterAccessSpanFailure8616.UNKNOWN_BASE_REGISTER)
    index_value = None
    if indexed and operand.index in _PARENTS_8616:
        index_value = state.registers.get(_PARENTS_8616[operand.index][0])
    if base_value is None:
        if index_derived:
            # The address descends from an argument through the index register.
            return _unknown_site_8616(
                sites, PointerParameterAccessSpanFailure8616.INDEXED_ACCESS,
                _carrier_of_8616(index_value), operand.access,
            )
        return _clean_base_site_8616(state, operand, indexed, base_parent)
    if indexed:
        # Either register may be the argument word the access goes through.
        return _unknown_site_8616(
            sites, PointerParameterAccessSpanFailure8616.INDEXED_ACCESS,
            _carrier_of_8616(base_value) or _carrier_of_8616(index_value), operand.access,
        )
    if base_value[0] != _CARRIER_8616:
        return _unknown_site_8616(sites, PointerParameterAccessSpanFailure8616.DERIVED_BASE, base_value, operand.access)
    offset = base_value[2] + operand.disp
    if offset < 0:
        return _unknown_site_8616(sites, PointerParameterAccessSpanFailure8616.NEGATIVE_ACCESS, base_value, operand.access)
    _record_site_8616(sites, base_value[1], site, offset, operand.size, operand.access)
    return 0


@cython.ccall
def _carrier_of_8616(value: object) -> object:
    """Return ``value`` when it is exactly an argument word plus a constant, else ``None``."""
    if value is not None and value[0] == _CARRIER_8616:
        return value
    return None


def _unknown_site_8616(
    sites: _AccessLog8616, failure: PointerParameterAccessSpanFailure8616,
    base_value: object, access: int,
) -> int:
    """Refuse an access without a constant extent, or record it for a tolerant walk.

    A base that is exactly an argument word names that word whatever the index
    or displacement; any other argument-derived address is recorded without a
    word. The kind ``5`` tells the caller the loaded value is derived and a
    store touches no tracked frame slot.
    """
    entry: object
    reads = 1 if access & CS_AC_READ else 0
    writes = 1 if access & CS_AC_WRITE else 0
    if not sites.tolerant:
        _refuse_8616(failure)
    if isinstance(base_value, tuple) and base_value[0] == _CARRIER_8616:
        if reads and failure is PointerParameterAccessSpanFailure8616.INDEXED_ACCESS:
            sites.indexed_reads.add(base_value[1])
        entry = sites.unknown.get(base_value[1])
        if entry is None:
            sites.unknown[base_value[1]] = entry = [0, 0]
    else:
        entry = sites.derived
    entry[0] |= reads
    entry[1] |= writes
    return 5


def _slot_value_8616(state: _FlowState8616, offset: int) -> object:
    """Return a frame slot's tracked value, or derived once an indexed store hid the slots."""
    if offset in state.slots:
        return state.slots[offset]
    if state.slots_unknown:
        return _DERIVED
    return _default_slot_8616(offset, state.frame)


def _load_memory_8616(state: _FlowState8616, operand: _Operand8616, sites: object, site: tuple) -> object:
    """Return the value loaded through one memory operand."""
    kind = _memory_site_8616(state, operand, sites, site)
    if kind in (0, 2, 4, 5):
        return _DERIVED
    if kind == 1:
        current = _slot_value_8616(state, operand.disp)
        if operand.size == _WORD_BYTES_8616 and operand.disp % _WORD_BYTES_8616 == 0:
            return current
        return _DERIVED if current is not None else None
    return None


def _store_memory_8616(
    state: _FlowState8616, operand: _Operand8616, sites: object, site: tuple, value: object,
) -> None:
    """Store one value through a memory operand; only a frame slot retains it."""
    kind = _memory_site_8616(state, operand, sites, site)
    if kind == 4:
        state.slots_unknown = True
        return
    if kind != 1:
        return
    if operand.size == _WORD_BYTES_8616 and operand.disp % _WORD_BYTES_8616 == 0:
        if value is None and not state.slots_unknown:
            state.slots.pop(operand.disp, None)
        else:
            # A clean store still records the slot once an indexed store hid the slots.
            state.slots[operand.disp] = value
        return
    current = _slot_value_8616(state, operand.disp)
    if current is not None or value is not None:
        state.slots[operand.disp] = _DERIVED
    elif operand.disp in state.slots:
        del state.slots[operand.disp]


def _value_8616(state: _FlowState8616, operand: _Operand8616, sites: object, site: tuple) -> object:
    """Return the value one read operand supplies, recording any carrier access."""
    if operand.kind == X86_OP_REG:
        return _register_value_8616(state, operand.reg, operand.size)
    if operand.kind == X86_OP_IMM:
        return None
    if operand.kind == X86_OP_MEM:
        return _load_memory_8616(state, operand, sites, site)
    return None


def _destination_value_8616(state: _FlowState8616, operand: _Operand8616, sites: object, site: tuple) -> object:
    """Return the value a destination operand holds before the instruction."""
    if operand.kind == X86_OP_REG:
        return _register_value_8616(state, operand.reg, operand.size)
    if operand.kind == X86_OP_MEM:
        return _load_memory_8616(state, operand, sites, site)
    return None


def _write_result_8616(
    state: _FlowState8616, destination: _Operand8616, result: object, sites: object, site: tuple,
) -> None:
    """Write an operation result to a register or memory destination."""
    if destination.kind == X86_OP_REG:
        _set_register_8616(state, destination.reg, destination.size, result)
    elif destination.kind == X86_OP_MEM:
        _store_memory_8616(state, destination, sites, site, result)


def _union_8616(left: object, right: object) -> object:
    """Return the value of an operation that combines two operands without exact tracking."""
    if left is None and right is None:
        return None
    return _DERIVED


def _apply_call_8616(state: _FlowState8616) -> None:
    """Apply a near call's register effects under the cdecl contract.

    AX may return an argument-derived pointer. CX and DX are not preserved and
    carry no result; BX, SI, DI, BP and SP are callee-saved and keep their values.
    """
    state.registers[_AX8616] = _DERIVED
    state.registers.pop(_CX8616, None)
    state.registers.pop(_DX8616, None)


def _apply_string_8616(state: _FlowState8616, mnemonic: str, sites: object) -> None:
    """Refuse string transfers through argument-derived SI or DI; LODS loads a clean value.

    A tolerant walk records the store of ``stos``/``movs`` through DI and the
    load of ``lods``/``movs``/``scas``/``cmps`` through SI or DI by argument word.
    """
    reads_si = mnemonic.startswith(("lods", "movs", "cmps"))
    reads_di = mnemonic.startswith(("scas", "cmps"))
    writes_di = mnemonic.startswith(("stos", "movs"))
    failure = PointerParameterAccessSpanFailure8616.STRING_ACCESS
    access_si = CS_AC_READ if reads_si else 0
    access_di = (CS_AC_READ if reads_di else 0) | (CS_AC_WRITE if writes_di else 0)
    for register, access in ((_SI8616, access_si), (_DI8616, access_di)):
        value = state.registers.get(register)
        if value is None:
            continue
        if not sites.tolerant:
            _refuse_8616(failure)
        if access:
            _unknown_site_8616(sites, failure, value, access)
    if mnemonic.startswith("lods"):
        if mnemonic == "lodsb":
            _set_register_8616(state, X86_REG_AL, 1, None)
        else:
            state.registers.pop(_AX8616, None)


def _apply_mov_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``mov``: a BP frame is established only by ``mov bp, sp``."""
    destination = instruction.operands[0]
    source = instruction.operands[1]
    value = _value_8616(state, source, sites, (instruction.address, 1))
    if destination.kind == X86_OP_REG:
        _set_register_8616(state, destination.reg, destination.size, value)
        if destination.reg == X86_REG_BP and destination.size == 2:
            state.frame = (
                value is None
                and source.kind == X86_OP_REG
                and source.reg == X86_REG_SP
                and source.size == 2
            )
        return
    _store_memory_8616(state, destination, sites, (instruction.address, 0), value)


def _apply_lea_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``lea``: an argument carrier keeps its exact offset, anything else is derived."""
    del sites
    destination = instruction.operands[0]
    source = instruction.operands[1]
    if destination.kind != X86_OP_REG or source.kind != X86_OP_MEM or destination.size != 2:
        _refuse_8616(PointerParameterAccessSpanFailure8616.UNKNOWN_INSTRUCTION)
    base_value = None
    if source.base != X86_REG_INVALID:
        base_parent = _PARENTS_8616.get(source.base)
        if base_parent is None:
            _refuse_8616(PointerParameterAccessSpanFailure8616.UNKNOWN_BASE_REGISTER)
        base_value = state.registers.get(base_parent[0])
        if base_value is None and base_parent[0] == _BP8616:
            # The address of a callee frame slot aliases slots this walk does
            # not track through pointers, so it may not be dereferenced later.
            base_value = _DERIVED
    if source.index != X86_REG_INVALID:
        index_parent = _PARENTS_8616.get(source.index)
        index_value = _DERIVED if index_parent is None else state.registers.get(index_parent[0])
    else:
        index_value = None
    if (
        base_value is not None
        and base_value[0] == _CARRIER_8616
        and index_value is None
    ):
        _set_register_8616(state, destination.reg, 2, (_CARRIER_8616, base_value[1], base_value[2] + source.disp))
        return
    _set_register_8616(state, destination.reg, 2, _union_8616(base_value, index_value))


def _apply_reads_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Record the memory operands of an instruction that only reads them."""
    for index in range(len(instruction.operands)):
        operand = instruction.operands[index]
        if operand.kind == X86_OP_MEM:
            _load_memory_8616(state, operand, sites, (instruction.address, index))


def _apply_pop_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``pop``: a popped word may be a saved pointer, and BP loses the frame."""
    del sites
    operand = instruction.operands[0]
    _set_register_8616(state, operand.reg, operand.size, _DERIVED)
    if operand.reg == X86_REG_BP and operand.size == 2:
        state.frame = False


def _apply_enter_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``enter``: BP becomes the frame pointer."""
    del instruction, sites
    state.registers.pop(_BP8616, None)
    state.frame = True


def _apply_leave_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``leave``: BP is popped from the stack and no longer frames the slots."""
    del instruction, sites
    state.registers[_BP8616] = _DERIVED
    state.frame = False


def _apply_lahf_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``lahf``: a byte of AX is overwritten with flags."""
    del instruction, sites
    _set_register_8616(state, X86_REG_AH, 1, None)


def _apply_xlat_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``xlat``: the table is addressed by BX and AL."""
    del instruction
    if state.registers.get(_BX8616) is not None and not sites.tolerant:
        _refuse_8616(PointerParameterAccessSpanFailure8616.INDEXED_ACCESS)
    _set_register_8616(state, X86_REG_AL, 1, None)


def _apply_xchg_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``xchg``: each operand takes the other's value."""
    first = instruction.operands[0]
    second = instruction.operands[1]
    first_site = (instruction.address, 0)
    second_site = (instruction.address, 1)
    first_value = _value_8616(state, first, sites, first_site)
    second_value = _value_8616(state, second, sites, second_site)
    _write_result_8616(state, first, second_value, sites, first_site)
    _write_result_8616(state, second, first_value, sites, second_site)


def _apply_load_far_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``lds``/``les``: the offset word is a loaded value."""
    value = _load_memory_8616(state, instruction.operands[1], sites, (instruction.address, 1))
    _set_register_8616(state, instruction.operands[0].reg, instruction.operands[0].size, value)


def _apply_cbw_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``cbw`` (``cwde`` in the decoder's spelling): AX is extended from its own low byte."""
    del instruction, sites
    if state.registers.get(_AX8616) is not None:
        state.registers[_AX8616] = _DERIVED


def _apply_cwd_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``cwd`` (``cdq`` in the decoder's spelling): DX is the sign extension of AX."""
    del instruction, sites
    if state.registers.get(_AX8616) is not None:
        state.registers[_DX8616] = _DERIVED
    else:
        state.registers.pop(_DX8616, None)


def _apply_class_effects_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret an instruction that belongs to a class rather than having its own handler."""
    mnemonic = instruction.mnemonic
    control = instruction.control
    if control == _CALL:
        _apply_call_8616(state)
    elif control in (_TERMINAL, _BRANCH, _JUMP) or mnemonic in _NO_EFFECT_8616:
        return
    elif mnemonic in _STRINGS_8616:
        _apply_string_8616(state, mnemonic, sites)
    elif mnemonic in _COMPARE_8616 or mnemonic == "push":
        _apply_reads_8616(state, instruction, sites)
    elif mnemonic in _BINARY_8616:
        _apply_binary_8616(state, mnemonic, instruction, sites)
    elif mnemonic in ("inc", "dec") or mnemonic in _UNARY_DERIVED_8616:
        _apply_unary_8616(state, mnemonic, instruction, sites)
    else:
        _refuse_8616(PointerParameterAccessSpanFailure8616.UNKNOWN_INSTRUCTION)


def _apply_effects_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret one instruction's data effects on registers and frame slots."""
    handler = _HANDLERS_8616.get(instruction.mnemonic)
    if handler is not None:
        handler(state, instruction, sites)
        return
    _apply_class_effects_8616(state, instruction, sites)


def _apply_binary_8616(state: _FlowState8616, mnemonic: str, instruction: _Instruction8616, sites: object) -> None:
    """Interpret one two-operand arithmetic or logical instruction."""
    if len(instruction.operands) < 2:
        _refuse_8616(PointerParameterAccessSpanFailure8616.UNKNOWN_INSTRUCTION)
    destination = instruction.operands[0]
    source = instruction.operands[1]
    destination_site = (instruction.address, 0)
    source_site = (instruction.address, 1)
    if mnemonic in _SHIFT_8616:
        old = _destination_value_8616(state, destination, sites, destination_site)
        _write_result_8616(state, destination, _DERIVED if old is not None else None, sites, destination_site)
        return
    source_value = _value_8616(state, source, sites, source_site)
    old = _destination_value_8616(state, destination, sites, destination_site)
    shifted = _constant_update_8616(old, source, destination, mnemonic)
    if shifted is not None:
        _write_result_8616(state, destination, shifted, sites, destination_site)
        return
    _write_result_8616(state, destination, _union_8616(old, source_value), sites, destination_site)


def _constant_update_8616(
    old: object, source: _Operand8616, destination: _Operand8616, mnemonic: str,
) -> object:
    """Return the carrier moved by a constant, or ``None`` when the update is not exact."""
    if mnemonic not in _EXACT_BINARY_8616 or old is None or old[0] != _CARRIER_8616:
        return None
    if source.kind != X86_OP_IMM or destination.kind != X86_OP_REG or destination.size != 2:
        return None
    delta = old[2] + source.imm if mnemonic == "add" else old[2] - source.imm
    return (_CARRIER_8616, old[1], delta)


def _apply_unary_8616(state: _FlowState8616, mnemonic: str, instruction: _Instruction8616, sites: object) -> None:
    """Interpret ``inc``, ``dec``, ``neg`` and ``not`` on one destination."""
    destination = instruction.operands[0]
    destination_site = (instruction.address, 0)
    old = _destination_value_8616(state, destination, sites, destination_site)
    if (
        mnemonic in ("inc", "dec")
        and old is not None
        and old[0] == _CARRIER_8616
        and destination.kind == X86_OP_REG
        and destination.size == 2
    ):
        delta = old[2] + 1 if mnemonic == "inc" else old[2] - 1
        _write_result_8616(state, destination, (_CARRIER_8616, old[1], delta), sites, destination_site)
        return
    _write_result_8616(state, destination, _DERIVED if old is not None else None, sites, destination_site)


def _apply_multiply_8616(state: _FlowState8616, instruction: _Instruction8616, sites: object) -> None:
    """Interpret the multiply and divide forms; no result keeps an exact offset."""
    operands = instruction.operands
    if instruction.mnemonic == "imul" and len(operands) >= 2:
        source_value = _value_8616(state, operands[1], sites, (instruction.address, 1))
        old = _register_value_8616(state, operands[0].reg, operands[0].size) if len(operands) == 2 else None
        _set_register_8616(state, operands[0].reg, operands[0].size, _union_8616(old, source_value))
        return
    source_value = _value_8616(state, operands[0], sites, (instruction.address, 0))
    word = operands[0].size == 2
    result = _union_8616(state.registers.get(_AX8616), source_value)
    if word:
        result = _union_8616(result, state.registers.get(_DX8616))
        state.registers[_DX8616] = result
    else:
        state.registers.pop(_DX8616, None)
    _set_register_8616(state, X86_REG_AX if word else X86_REG_AL, 2 if word else 1, result)


#: Mnemonics with an exact handler; every other known mnemonic belongs to a class.
_HANDLER_8616 = Callable[[_FlowState8616, _Instruction8616, object], None]
# Every handler reads one flow state and one decoded instruction; the table is typed as they are.
_HANDLERS_8616: dict[str, _HANDLER_8616] = {
    "mov": _apply_mov_8616, "lea": _apply_lea_8616, "xchg": _apply_xchg_8616,
    "pop": _apply_pop_8616, "enter": _apply_enter_8616, "leave": _apply_leave_8616,
    "lahf": _apply_lahf_8616, "xlat": _apply_xlat_8616, "lds": _apply_load_far_8616,
    "les": _apply_load_far_8616, "cbw": _apply_cbw_8616, "cwde": _apply_cbw_8616,
    "cwd": _apply_cwd_8616, "cdq": _apply_cwd_8616,
    "mul": _apply_multiply_8616, "imul": _apply_multiply_8616,
    "div": _apply_multiply_8616, "idiv": _apply_multiply_8616,
}


def _instruction_8616(decoded: object) -> _Instruction8616:
    """Convert one decoded instruction at the third-party Capstone boundary."""
    # Dynamic third-party capstone boundary: the frontend wraps or exposes the decoded instruction.
    insn = decoded.insn if hasattr(decoded, "insn") else decoded
    mnemonic = str(insn.mnemonic).lower()
    if mnemonic in _REPEAT_PREFIXES_8616:
        mnemonic = str(insn.op_str).split()[0].lower() if str(insn.op_str).strip() else mnemonic
    operands = tuple(_Operand8616(operand) for operand in insn.operands)
    return _Instruction8616(int(insn.address), int(insn.size), mnemonic, operands)


def _decode_block_8616(project: object, address: int) -> tuple[object, ...] | None:
    """Decode one contiguous block at the frontend boundary; ``None`` when bytes do not decode."""
    try:
        decoded = decoded_block_instructions_8616(project, address, opt_level=0)
    except (SimEngineError, ValueError, KeyError, TypeError, AttributeError):
        return None
    if not decoded:
        return None
    return tuple(decoded)


def _meet_into_8616(states: dict[int, _FlowState8616], address: int, state: _FlowState8616) -> bool:
    """Meet one path's exit state into a successor's entry; return whether the entry changed."""
    current = states.get(address)
    if current is None:
        states[address] = state.copy()
        return True
    changed = False
    for key in set(current.registers) | set(state.registers):
        merged = _join_8616(current.registers.get(key), state.registers.get(key))
        if merged != current.registers.get(key):
            if merged is None:
                current.registers.pop(key, None)
            else:
                current.registers[key] = merged
            changed = True
    for key in set(current.slots) | set(state.slots):
        merged = _join_8616(current.slots.get(key), state.slots.get(key))
        if merged != current.slots.get(key):
            if merged is None:
                current.slots.pop(key, None)
            else:
                current.slots[key] = merged
            changed = True
    if current.frame and not state.frame:
        current.frame = False
        changed = True
    if state.slots_unknown and not current.slots_unknown:
        current.slots_unknown = True
        changed = True
    return changed


def _undecodable_log_8616() -> _AccessLog8616:
    """Return the empty walk log of a request that names no decodable entry."""
    log = _AccessLog8616()
    log.failure = PointerParameterAccessSpanFailure8616.ENTRY_UNDECODABLE
    return log


def _refused_8616(function_addr: int, log: _AccessLog8616) -> PointerParameterAccessSpanEvidence8616:
    """Return one atomic refusal without publishing a partial extent."""
    return PointerParameterAccessSpanEvidence8616(
        function_addr=function_addr,
        spans=(),
        failure=log.failure,
        stats=PointerParameterAccessSpanStats8616(
            raw_fact_count=len(log.sites),
            normalized_fact_count=len(log.sites),
            failure_count=1,
        ),
        instruction_count=log.instruction_count,
    )


def _merge_sites_8616(log: _AccessLog8616) -> tuple[PointerParameterAccessSpan8616, ...]:
    """Fold per-site records into one span per argument slot."""
    merged: dict[int, list[int]] = {}
    for (slot, _site), entry in sorted(log.sites.items(), key=lambda item: item[0]):
        span = merged.get(slot)
        if span is None:
            merged[slot] = [entry[0], entry[1], entry[2], entry[3]]
            continue
        span[0] = min(span[0], entry[0])
        span[1] = max(span[1], entry[1])
        span[2] += entry[2]
        span[3] += entry[3]
    return tuple(
        PointerParameterAccessSpan8616(slot, span[0], span[1], span[2], span[3])
        for slot, span in sorted(merged.items())
    )


def _admit_address_8616(address: int, entry: int, window: int) -> None:
    """Refuse an instruction or target outside the callee's decode window."""
    if not entry <= address < entry + window:
        _refuse_8616(PointerParameterAccessSpanFailure8616.TARGET_OUT_OF_WINDOW)


def _successors_8616(instruction: _Instruction8616) -> list[int] | None:
    """Return where control continues after one instruction.

    ``None`` means the instruction falls through to the next one in its block.
    """
    control = instruction.control
    next_address = instruction.address + instruction.size
    if control == _TERMINAL:
        return []
    if control == _CALL:
        return [next_address]
    if control not in (_JUMP, _BRANCH):
        return None
    if len(instruction.operands) != 1 or instruction.operands[0].kind != X86_OP_IMM:
        _refuse_8616(PointerParameterAccessSpanFailure8616.INDIRECT_CONTROL)
    target = instruction.operands[0].imm
    return [target] if control == _JUMP else [target, next_address]


def _decode_block_once_8616(
    blocks: dict[int, tuple[_Instruction8616, ...]],
    decode: Callable[[int], tuple[object, ...] | None],
    address: int,
    entry: int,
) -> tuple[_Instruction8616, ...]:
    """Return one block's instructions, decoding and converting them on first use."""
    block = blocks.get(address)
    if block is not None:
        return block
    decoded = decode(address)
    if not decoded:
        if address == entry:
            _refuse_8616(PointerParameterAccessSpanFailure8616.ENTRY_UNDECODABLE)
        _refuse_8616(PointerParameterAccessSpanFailure8616.BLOCK_UNDECODABLE)
    block = tuple(_instruction_8616(item) for item in decoded)
    if not block:
        _refuse_8616(PointerParameterAccessSpanFailure8616.BLOCK_UNDECODABLE)
    blocks[address] = block
    return block


def _closed_8616(entry: int, log: _AccessLog8616) -> PointerParameterAccessSpanEvidence8616:
    """Return the complete evidence of a walk that reached every path's end."""
    spans = _merge_sites_8616(log)
    return PointerParameterAccessSpanEvidence8616(
        function_addr=entry,
        spans=spans,
        stats=PointerParameterAccessSpanStats8616(
            raw_fact_count=len(log.sites),
            normalized_fact_count=len(log.sites),
            classified_fact_count=len(log.sites),
            materialized_count=len(spans),
        ),
        instruction_count=log.instruction_count,
    )


def _stores_evidence_8616(function_addr: int, log: _AccessLog8616) -> PointerParameterStoreEvidence8616:
    """Return the store evidence of one tolerant walk: its closed result, or its typed refusal."""
    if log.failure is not None:
        return PointerParameterStoreEvidence8616(
            function_addr=function_addr, failure=log.failure,
            stats=PointerParameterAccessSpanStats8616(failure_count=1),
            read_stats=PointerParameterAccessSpanStats8616(failure_count=1),
            instruction_count=log.instruction_count,
        )
    return _closed_stores_8616(function_addr, log)


def _closed_stores_8616(entry: int, log: _AccessLog8616) -> PointerParameterStoreEvidence8616:
    """Return the store evidence of a tolerant walk that reached every path's end."""
    stores: dict[int, int] = {}
    raw = 0
    for (slot, _site), record in sorted(log.sites.items()):
        if record[3]:
            stores[slot] = stores.get(slot, 0) + 1
            raw += 1
    for slot, record in sorted(log.unknown.items()):
        if record[1]:
            stores[slot] = stores.get(slot, 0) + 1
            raw += 1
    materialized = len(stores) + (1 if log.derived[1] else 0)
    read_slots = tuple(sorted(log.indexed_reads))
    read_count = len(read_slots)
    return PointerParameterStoreEvidence8616(
        function_addr=entry,
        stores=tuple(
            PointerParameterStore8616(slot, count) for slot, count in sorted(stores.items())
        ),
        derived_stores=1 if log.derived[1] else 0,
        indexed_read_slots=read_slots,
        read_stats=PointerParameterAccessSpanStats8616(
            raw_fact_count=read_count,
            normalized_fact_count=read_count,
            classified_fact_count=read_count,
            materialized_count=read_count,
        ),
        stats=PointerParameterAccessSpanStats8616(
            raw_fact_count=raw + log.derived[1],
            normalized_fact_count=raw + log.derived[1],
            classified_fact_count=raw + log.derived[1],
            materialized_count=materialized,
        ),
        instruction_count=log.instruction_count,
    )


def _walk_log_8616(
    entry: int,
    decode: Callable[[int], tuple[object, ...] | None],
    window: int,
    work_limit: int,
    tolerant: cython.bint = False,
) -> _AccessLog8616:
    """Interpret every entry-reachable instruction once per state change and return the access log."""
    sites = _AccessLog8616(tolerant)
    states: dict[int, _FlowState8616] = {entry: _FlowState8616()}
    blocks: dict[int, tuple[_Instruction8616, ...]] = {}
    pending: list[int] = [entry]
    count = 0
    try:
        while pending:
            address = pending.pop()
            state = states[address].copy()
            successors: list[int] | None = None
            fallthrough: int | None = None
            for instruction in _decode_block_once_8616(blocks, decode, address, entry):
                _admit_address_8616(instruction.address, entry, window)
                count += 1
                if count > work_limit:
                    _refuse_8616(PointerParameterAccessSpanFailure8616.WORK_BUDGET)
                _apply_effects_8616(state, instruction, sites)
                successors = _successors_8616(instruction)
                if successors is not None:
                    break
                fallthrough = instruction.address + instruction.size
            if successors is None:
                successors = [fallthrough] if fallthrough is not None else []
            for target in successors:
                _admit_address_8616(target, entry, window)
                if _meet_into_8616(states, target, state):
                    pending.append(target)
    except _Refusal8616 as refusal:
        sites.failure = refusal.failure
    sites.instruction_count = count
    return sites


def _walk_8616(
    entry: int,
    decode: Callable[[int], tuple[object, ...] | None],
    window: int,
    work_limit: int,
) -> PointerParameterAccessSpanEvidence8616:
    """Interpret every entry-reachable instruction once per state change; refuse any unknown extent."""
    log = _walk_log_8616(entry, decode, window, work_limit)
    if log.failure is not None:
        return _refused_8616(entry, log)
    return _closed_8616(entry, log)


def collect_pointer_parameter_access_spans_8616(
    project: object,
    function_addr: cython.longlong,
    *,
    window: cython.longlong = _WINDOW_BYTES_8616,
    work_limit: cython.longlong = _WORK_LIMIT_8616,
) -> PointerParameterAccessSpanEvidence8616:
    """Return the byte extents a near-call callee reaches through each pointer argument."""
    if function_addr < 0 or window <= 0 or work_limit <= 0:
        return _refused_8616(int(function_addr), _undecodable_log_8616())
    return _walk_8616(int(function_addr), functools.partial(_decode_block_8616, project), int(window), int(work_limit))


def collect_pointer_parameter_stores_8616(
    project: object,
    function_addr: cython.longlong,
    *,
    window: cython.longlong = _WINDOW_BYTES_8616,
    work_limit: cython.longlong = _WORK_LIMIT_8616,
) -> PointerParameterStoreEvidence8616:
    """Return which argument words a near-call callee stores through, bounding no extent.

    The walk tolerates every access whose extent is not a constant — it asks
    only which argument words a call may write through — and refuses on any
    other reason, keeping the whole result unknown then.
    """
    refused = PointerParameterStoreEvidence8616(
        function_addr=int(function_addr), failure=PointerParameterAccessSpanFailure8616.ENTRY_UNDECODABLE,
        stats=PointerParameterAccessSpanStats8616(failure_count=1),
    )
    if function_addr < 0 or window <= 0 or work_limit <= 0:
        return refused
    log = _walk_log_8616(
        int(function_addr), functools.partial(_decode_block_8616, project), int(window), int(work_limit),
        tolerant=True,
    )
    return _stores_evidence_8616(int(function_addr), log)


@cython.ccall
def pointer_parameter_access_spans_by_offset_8616(
    evidence: PointerParameterAccessSpanEvidence8616,
) -> object:
    """Return ``{callee BP offset of the argument word: span}`` for a complete evidence."""
    if not evidence.complete:
        return None
    return {span.parameter_offset: span for span in evidence.spans}


@cython.ccall
def pointer_parameter_store_slots_8616(
    evidence: PointerParameterStoreEvidence8616,
) -> dict[int | None, int] | None:
    """Return ``{callee BP offset of the argument word: store count}``, or ``None`` when incomplete.

    A callee that stores through an argument-derived address without a tracked
    word may write through any pointer argument: the result then carries the
    sentinel ``None`` key beside the named words.
    """
    if not evidence.complete:
        return None
    slots: dict[int | None, int] = {store.parameter_offset: store.stores for store in evidence.stores}
    if evidence.derived_stores:
        slots[None] = evidence.derived_stores
    return slots
