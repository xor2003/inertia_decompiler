# cython: language_level=3, infer_types=True
"""Relate a register to the frame base register inside one IR block.

Layer: IR.
Responsibility: walk the typed IR rows before one instruction in its own
block and return the constant displacement of a register from ``bp`` there,
or a typed verdict naming what the rows do not prove.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import dataclasses
import typing
from enum import StrEnum

import cython

from .constant_flow import IRConstantFlow8616
from .core import IRBlock, IRInstr, IRValue, MemSpace

__all__ = [
    "FrameOffsetVerdict8616",
    "RegisterFrameOffset8616",
    "register_frame_offset_8616",
]

#: A defining chain longer than this is not a frame displacement a compiler emits.
_FRAME_OFFSET_CHAIN_LIMIT_8616 = 64
_WORD_MASK_8616 = 0xFFFF
_WORD_SIGN_8616 = 0x8000


class FrameOffsetVerdict8616(StrEnum):
    """Typed outcome of relating one register to the frame base."""

    PROVEN = "proven"
    NOT_IN_BLOCK = "not_in_block"
    ENTRY_VALUE = "entry_value"
    NOT_FRAME_RELATIVE = "not_frame_relative"
    FRAME_BASE_REWRITTEN = "frame_base_rewritten"


@dataclasses.dataclass(frozen=True, )
class RegisterFrameOffset8616:
    """Displacement of one register from the frame base at one instruction.

    ``offset`` is the signed 16-bit displacement and is set only for
    ``PROVEN``: the register then equals ``bp + offset`` modulo 16 bits at the
    first row of the instruction. ``ENTRY_VALUE`` names a register the block
    does not write before the instruction, ``NOT_FRAME_RELATIVE`` a defining
    chain that leaves ``bp`` plus a constant, and ``FRAME_BASE_REWRITTEN`` a
    write of the frame base between the row the relation reads and the
    instruction.
    """

    register: object
    instruction_addr: cython.longlong
    verdict: FrameOffsetVerdict8616
    offset: int | None = None

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-friendly representation."""
        return {
            "register": self.register,
            "instruction_addr": self.instruction_addr,
            "verdict": self.verdict.value,
            "offset": self.offset,
        }


@cython.ccall
def _signed_word_8616(value: cython.longlong) -> cython.longlong:
    """Fold a 16-bit displacement into its signed form."""
    value &= _WORD_MASK_8616
    return value - (_WORD_MASK_8616 + 1) if value >= _WORD_SIGN_8616 else value


@cython.ccall
def _writes_register_8616(instruction: IRInstr, register: object) -> cython.bint:
    """Return whether one row defines the named register."""
    dst = instruction.dst
    return isinstance(dst, IRValue) and dst.space is MemSpace.REG and dst.name == register


@cython.ccall
def _defines_temporary_8616(instruction: IRInstr, source_tmp: cython.longlong) -> cython.bint:
    """Return whether one row is the producer of a pinned temporary."""
    dst = instruction.dst
    return (
        isinstance(dst, IRValue)
        and dst.space is MemSpace.TMP
        and dst.source_tmp is not None
        and dst.source_tmp == source_tmp
    )


def _offset_of_definition_8616(
    rows: typing.Sequence[IRInstr], position: int, start: int, frame_base: str, refusal: list, depth: int,
) -> int | None:
    """Return the 16-bit displacement the row at ``position`` defines, or ``None`` and a refusal."""
    row = rows[position]
    defined = row.dst
    if (
        not isinstance(defined, IRValue)
        or defined.size != 2
        or defined.offset != 0
        or defined.space not in (MemSpace.REG, MemSpace.TMP)
    ):
        # A partial or wider definition does not carry a 16-bit displacement.
        refusal[0] = refusal[0] or FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
        return None
    if row.op == "MOV" and len(row.args) == 1:
        return _offset_of_value_8616(rows, row.args[0], position, start, frame_base, refusal, depth)
    return _offset_of_sum_8616(rows, position, start, frame_base, refusal, depth)


def _offset_of_sum_8616(
    rows: typing.Sequence[IRInstr], position: int, start: int, frame_base: str, refusal: list, depth: int,
) -> int | None:
    """Return the displacement of a 16-bit sum or difference of a base and a constant."""
    row = rows[position]
    if row.op not in ("Iop_Add16", "Iop_Sub16") or len(row.args) != 2:
        refusal[0] = refusal[0] or FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
        return None
    left, right = row.args
    flow = IRConstantFlow8616()
    for earlier in rows[:position]:
        flow.observe(earlier)
    left_constant = flow.constant(left) if isinstance(left, IRValue) else None
    right_constant = flow.constant(right) if isinstance(right, IRValue) else None
    if left_constant is not None:
        # Only ``constant + register`` names a frame slot; a sum of two constants is none.
        if row.op != "Iop_Add16" or right_constant is not None:
            refusal[0] = refusal[0] or FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
            return None
        term, base = left_constant, right
    elif right_constant is not None:
        term, base = -right_constant if row.op == "Iop_Sub16" else right_constant, left
    else:
        refusal[0] = refusal[0] or FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
        return None
    found = _offset_of_value_8616(rows, base, position, start, frame_base, refusal, depth)
    return None if found is None else (found + term) & _WORD_MASK_8616


def _offset_of_register_8616(
    rows: typing.Sequence[IRInstr], name: object, position: int, start: int, frame_base: str, refusal: list,
    depth: int,
) -> int | None:
    """Return the displacement of a register read at ``position``; ``None`` with a refusal otherwise."""
    index: int
    if name == frame_base:
        for index in range(position, start):
            if _writes_register_8616(rows[index], frame_base):
                refusal[0] = refusal[0] or FrameOffsetVerdict8616.FRAME_BASE_REWRITTEN
                return None
        return 0
    for index in range(position - 1, -1, -1):
        if _writes_register_8616(rows[index], name):
            return _offset_of_definition_8616(rows, index, start, frame_base, refusal, depth + 1)
    refusal[0] = refusal[0] or FrameOffsetVerdict8616.ENTRY_VALUE
    return None


def _offset_of_temporary_8616(
    rows: typing.Sequence[IRInstr], value: IRValue, position: int, start: int, frame_base: str, refusal: list,
    depth: int,
) -> int | None:
    """Return the displacement of a temporary read at ``position``; ``None`` with a refusal otherwise."""
    index: int
    if value.source_tmp is not None:
        for index in range(position - 1, -1, -1):
            if _defines_temporary_8616(rows[index], value.source_tmp):
                return _offset_of_definition_8616(rows, index, start, frame_base, refusal, depth + 1)
    refusal[0] = refusal[0] or FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
    return None


def _offset_of_value_8616(
    rows: typing.Sequence[IRInstr], value: object, position: int, start: int, frame_base: str, refusal: list,
    depth: int,
) -> int | None:
    """Return the displacement of a value read at ``position``; ``None`` with a refusal otherwise."""
    if depth > _FRAME_OFFSET_CHAIN_LIMIT_8616 or not isinstance(value, IRValue):
        refusal[0] = refusal[0] or FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
        return None
    if value.space is MemSpace.REG:
        return _offset_of_register_8616(rows, value.name, position, start, frame_base, refusal, depth)
    if value.space is MemSpace.TMP:
        return _offset_of_temporary_8616(rows, value, position, start, frame_base, refusal, depth)
    refusal[0] = refusal[0] or FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
    return None


def register_frame_offset_8616(
    block: IRBlock,
    instruction_addr: int,
    register: str,
    *,
    frame_base: str = "bp",
) -> RegisterFrameOffset8616:
    """Relate ``register`` to ``frame_base`` at the first row of one instruction.

    The proof reads only the rows of ``block`` before the instruction: the last
    write of the register, then its defining chain through moves and 16-bit
    additions and subtractions of a constant, back to a read of the frame base
    that no later row of the block rewrites. A value that enters the block, a
    write across blocks, or any other operation is a typed refusal. The index
    advance of a string instruction reads the direction flag, so a register an
    earlier string instruction moved is not proven here.
    """
    rows = block.instrs
    start = -1
    for index, row in enumerate(rows):
        if row.addr == instruction_addr:
            start = index
            break
    if start < 0:
        return RegisterFrameOffset8616(register, instruction_addr, FrameOffsetVerdict8616.NOT_IN_BLOCK)
    refusal: list = [None]
    offset = _offset_of_register_8616(rows, register, start, start, frame_base, refusal, 0)
    if offset is None:
        verdict = refusal[0] or FrameOffsetVerdict8616.NOT_FRAME_RELATIVE
        return RegisterFrameOffset8616(register, instruction_addr, verdict)
    return RegisterFrameOffset8616(
        register, instruction_addr, FrameOffsetVerdict8616.PROVEN, _signed_word_8616(offset),
    )
