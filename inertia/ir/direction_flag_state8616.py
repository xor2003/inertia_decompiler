# cython: language_level=3, infer_types=True
"""Prove the direction flag before one instruction from the rows of its block.

Layer: IR.
Responsibility: walk the typed IR rows before one instruction in its own
block and return the proven value of the direction flag there, or a typed
verdict naming what the rows do not prove.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import dataclasses
import typing
from enum import StrEnum

import cython

from .core import IRBlock, IRInstr, IRValue, MemSpace

__all__ = ["DirectionFlagState8616", "DirectionFlagVerdict8616", "direction_flag_before_8616"]

#: Bit ten of the flags register. Every write of the register keeps it or replaces it.
_DIRECTION_BIT_8616 = 1 << 10
_FLAGS_REGISTER_8616 = "flags"


class DirectionFlagVerdict8616(StrEnum):
    """Typed outcome of proving the direction flag before an instruction."""

    CLEAR = "clear"
    SET = "set"
    ENTRY_VALUE = "entry_value"
    REWRITTEN = "rewritten"
    NOT_IN_BLOCK = "not_in_block"


@dataclasses.dataclass(frozen=True, )
class DirectionFlagState8616:
    """The direction flag at the first row of one instruction.

    ``value`` is set only for ``CLEAR`` (0) and ``SET`` (1). ``ENTRY_VALUE``
    names a flag no row of the block replaced: it still holds the block's
    incoming value. ``REWRITTEN`` names a flag a row of the block replaced
    with a value these rows do not prove.
    """

    instruction_addr: cython.longlong
    verdict: DirectionFlagVerdict8616
    value: int | None = None

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-friendly representation."""
        return {
            "instruction_addr": self.instruction_addr,
            "verdict": self.verdict.value,
            "value": self.value,
        }


@cython.ccall
def _writes_flags_8616(instruction: IRInstr) -> cython.bint:
    """Return whether one row defines the flags register."""
    dst = instruction.dst
    return isinstance(dst, IRValue) and dst.space is MemSpace.REG and dst.name == _FLAGS_REGISTER_8616


@cython.ccall
def _reads_flags_8616(value: IRValue) -> cython.bint:
    """Return whether one operand is a read of the flags register."""
    return value.space is MemSpace.REG and value.name == _FLAGS_REGISTER_8616


def _producer_8616(rows: typing.Sequence[IRInstr], value: IRValue, limit: int) -> IRInstr | None:
    """Return the last row before ``limit`` that defines a pinned temporary."""
    source = value.source_tmp
    if value.space is not MemSpace.TMP or source is None:
        return None
    for index in range(limit - 1, -1, -1):
        row = rows[index]
        dst = row.dst
        if isinstance(dst, IRValue) and dst.space is MemSpace.TMP and dst.source_tmp == source:
            return row
    return None


def _masked_term_8616(
    rows: typing.Sequence[IRInstr], term: IRValue, limit: int,
) -> tuple[IRValue, int] | None:
    """Split ``(source & mask)`` into its source and mask; ``None`` for any other shape."""
    source: object
    row = _producer_8616(rows, term, limit)
    if row is None or row.op != "Iop_And16" or len(row.args) != 2:
        return None
    left, right = row.args
    if not (isinstance(left, IRValue) and isinstance(right, IRValue)):
        return None
    if right.const is not None:
        source = left
    elif left.const is not None:
        source, right = right, left
    else:
        return None
    if not isinstance(source, IRValue):
        return None
    return source, typing.cast(int, right.const)


def _flags_write_terms_8616(
    rows: typing.Sequence[IRInstr], row: IRInstr, limit: int,
) -> tuple[IRValue, int, IRValue, int] | None:
    """Return ``(flags & keep) | (computed & bits)`` of one flags write, or ``None``."""
    kept: object
    computed: object
    if row.op != "MOV" or len(row.args) != 1:
        return None
    written = row.args[0]
    if not isinstance(written, IRValue):
        return None
    combination = _producer_8616(rows, written, limit)
    if combination is None or combination.op != "Iop_Or16" or len(combination.args) != 2:
        return None
    left, right = combination.args
    if not (isinstance(left, IRValue) and isinstance(right, IRValue)):
        return None
    kept = _masked_term_8616(rows, left, limit)
    computed = _masked_term_8616(rows, right, limit)
    # Either operand order: the kept term is the one that reads the register.
    if kept is not None and not _reads_flags_8616(kept[0]) and computed is not None:
        kept, computed = computed, kept
    if kept is None or computed is None or not _reads_flags_8616(kept[0]):
        return None
    return kept[0], kept[1], computed[0], computed[1]


def _replaced_direction_8616(
    rows: typing.Sequence[IRInstr], computed: IRValue, limit: int,
) -> tuple[cython.bint, int | None]:
    """Read the direction bit a write supplies; ``(False, None)`` unless it is a constant."""
    shifted = _producer_8616(rows, computed, limit)
    if shifted is None or shifted.op != "Iop_Shl16" or len(shifted.args) != 2:
        return False, None
    value, shift = shifted.args
    if not (isinstance(value, IRValue) and isinstance(shift, IRValue)):
        return False, None
    if shift.const != 10 or (value.const != 0 and value.const != 1):
        return False, None
    return True, value.const


def _written_direction_8616(
    rows: typing.Sequence[IRInstr], row: IRInstr, limit: int,
) -> tuple[cython.bint, int | None]:
    """Classify one flags write; return whether it is known and the direction bit afterwards.

    The bit survives when ``keep`` has it and ``bits`` does not: the returned
    value is then ``None`` and the caller keeps its own. ``bits`` having it
    while ``keep`` does not replaces it, by a constant only in a direction
    instruction. Any other write, or shape, is unclassified.
    """
    terms = _flags_write_terms_8616(rows, row, limit)
    if terms is None:
        return False, None
    keeps = terms[1] & _DIRECTION_BIT_8616
    supplies = terms[3] & _DIRECTION_BIT_8616
    if keeps and not supplies:
        return True, None
    if supplies and not keeps:
        return _replaced_direction_8616(rows, terms[2], limit)
    return False, None


def direction_flag_before_8616(block: IRBlock, instruction_addr: int) -> DirectionFlagState8616:
    """Prove the direction flag at the first row of one instruction.

    The proof reads only the rows of ``block`` before the instruction. It
    starts without a value, because no row shows the block's incoming flag,
    and follows every write of the flags register: ``cld`` and ``std``
    replace the bit by a constant, the status-flag writes of arithmetic keep
    it, and any other write, such as a pop into the flags, leaves it unproven.
    A bit that survives every write is still the incoming value and is not
    proven here. A value that enters through another block needs a dataflow
    this does not run.
    """
    rows = block.instrs
    start = -1
    for index, row in enumerate(rows):
        if row.addr == instruction_addr:
            start = index
            break
    if start < 0:
        return DirectionFlagState8616(instruction_addr, DirectionFlagVerdict8616.NOT_IN_BLOCK)
    value: int | None = None
    rewritten = False
    for index in range(start):
        row = rows[index]
        if not _writes_flags_8616(row):
            continue
        classified, written = _written_direction_8616(rows, row, index)
        if not classified:
            value, rewritten = None, True
        elif written is not None:
            value = written
    if value == 1:
        verdict = DirectionFlagVerdict8616.SET
    elif value == 0:
        verdict = DirectionFlagVerdict8616.CLEAR
    else:
        verdict = DirectionFlagVerdict8616.REWRITTEN if rewritten else DirectionFlagVerdict8616.ENTRY_VALUE
    return DirectionFlagState8616(instruction_addr, verdict, value)
