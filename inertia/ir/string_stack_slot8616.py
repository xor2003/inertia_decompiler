# cython: language_level=3, infer_types=True
"""Name the stack slot that a string instruction's element addresses.

Layer: IR.
Responsibility: for every typed string effect with a destination, decide
whether the element the instruction stores is a frame slot: the segment
states must prove that the destination segment register holds the stack
segment's identity at the instruction, the rows of the instruction's own
block must prove the index register equal to the frame base plus a constant,
and they must prove the direction flag there. Return that typed stack
address, or a typed verdict naming what is not proven.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import dataclasses
from enum import StrEnum

import cython

from .core import AddressStatus, IRAddress, IRBlock, IRFunctionArtifact, MemSpace, SegmentOrigin
from .direction_flag_state8616 import DirectionFlagState8616, direction_flag_before_8616
from .register_frame_offset8616 import (
    FrameOffsetVerdict8616,
    RegisterFrameOffset8616,
    register_frame_offset_8616,
)
from .string_effects import IRStringEffectArtifact, IRStringEffectRecord

__all__ = [
    "StringStackSlot8616",
    "StringStackSlotArtifact8616",
    "StringStackSlotVerdict8616",
    "build_x86_16_string_stack_slot_artifact",
]

#: The segment register a typed destination names, by address space.
_SEGMENT_FOR_SPACE_8616 = {MemSpace.ES: "es", MemSpace.SS: "ss", MemSpace.DS: "ds"}
_PLAIN_STRING_INSTRUCTION_8616 = "none"
#: The direction flag value that makes a string instruction walk downwards.
_BACKWARD_DIRECTION_8616 = 1


class StringStackSlotVerdict8616(StrEnum):
    """Typed outcome of locating a string destination on the frame."""

    PROVEN = "proven"
    DESTINATION_NOT_STACK = "destination_not_stack"
    REPEATED_INSTRUCTION = "repeated_instruction"
    NO_INSTRUCTION_ADDRESS = "no_instruction_address"
    NOT_IN_BLOCK = "not_in_block"
    INDEX_NOT_FRAME_RELATIVE = "index_not_frame_relative"
    DIRECTION_NOT_PROVEN = "direction_not_proven"


@dataclasses.dataclass(frozen=True, )
class StringStackSlot8616:
    """The frame slot of the element one string instruction stores.

    ``slot`` is set only for ``PROVEN``: a stack address relative to the frame
    base whose size is the element width. A repeated instruction moves its
    index inside the instruction, so only its first element could be named
    and the verdict refuses the whole instruction. ``frame_offset`` and
    ``direction`` carry the two proofs whenever they were attempted.
    """

    index: cython.longlong
    instruction_addr: int | None
    segment_register: object
    index_register: object
    width: cython.longlong
    verdict: StringStackSlotVerdict8616
    frame_offset: RegisterFrameOffset8616 | None = None
    direction: DirectionFlagState8616 | None = None
    slot: IRAddress | None = None

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-friendly representation."""
        return {
            "index": self.index,
            "instruction_addr": self.instruction_addr,
            "segment_register": self.segment_register,
            "index_register": self.index_register,
            "width": self.width,
            "verdict": self.verdict.value,
            "frame_offset": None if self.frame_offset is None else self.frame_offset.to_dict(),
            "direction": None if self.direction is None else self.direction.to_dict(),
            "slot": None if self.slot is None else self.slot.to_dict(),
        }


@dataclasses.dataclass(frozen=True, )
class StringStackSlotArtifact8616:
    """Frame slots of the string destinations of one function."""

    function_addr: cython.longlong
    slots: tuple[StringStackSlot8616, ...] = ()
    summary: dict[str, object] = dataclasses.field(default_factory=dict)

    def slot_for(self, instruction_addr: cython.longlong, segment_register: object) -> IRAddress | None:
        """Return the proven slot of one instruction through one segment register.

        A refusal at that instruction, a slot proven for another segment
        register, or no record at all returns ``None``.
        """
        for item in self.slots:
            if (
                item.verdict is StringStackSlotVerdict8616.PROVEN
                and item.instruction_addr == instruction_addr
                and item.segment_register == segment_register
            ):
                return item.slot
        return None

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-friendly representation."""
        return {
            "function_addr": self.function_addr,
            "slots": [item.to_dict() for item in self.slots],
            "summary": dict(self.summary),
        }


def _block_of_instruction_8616(
    artifact: IRFunctionArtifact,
    instruction_addr: cython.longlong,
) -> IRBlock | None:
    """Return the block whose rows include the instruction, or ``None``."""
    for block in artifact.blocks:
        for row in block.instrs:
            if row.addr == instruction_addr:
                return block
    return None


def _proven_slot_8616(
    frame: RegisterFrameOffset8616,
    record: IRStringEffectRecord,
    frame_base: str,
    direction: DirectionFlagState8616,
) -> IRAddress:
    """Return the typed stack address of the element the instruction stores.

    A clear direction flag stores the element at the index. A set one walks
    downwards, so a string instruction ends its element at the index.
    """
    assert frame.offset is not None and direction.value is not None
    offset = frame.offset - (record.width - 1) if direction.value == _BACKWARD_DIRECTION_8616 else frame.offset
    return IRAddress(
        space=MemSpace.SS,
        base=(frame_base,),
        offset=offset,
        size=record.width,
        status=AddressStatus.STABLE,
        segment_origin=SegmentOrigin.PROVEN,
        expr=(f"{record.family}_stack_slot",),
    )


def _decide_slot_8616(
    artifact: IRFunctionArtifact,
    record: IRStringEffectRecord,
    instruction_addr: cython.longlong,
    index_register: object,
    frame_base: str,
) -> StringStackSlot8616:
    """Relate a stack-bound destination to the frame in the rows of its block."""
    assert record.destination is not None
    segment = _SEGMENT_FOR_SPACE_8616.get(record.destination.space)

    def refused(
        verdict: StringStackSlotVerdict8616,
        frame: RegisterFrameOffset8616 | None = None,
        direction: DirectionFlagState8616 | None = None,
    ) -> StringStackSlot8616:
        """Return this instruction's record with one refusal and the proofs attempted."""
        return StringStackSlot8616(
            record.index, instruction_addr, segment, index_register, record.width, verdict, frame, direction,
        )

    block = _block_of_instruction_8616(artifact, instruction_addr)
    if block is None:
        return refused(StringStackSlotVerdict8616.NOT_IN_BLOCK)
    frame = register_frame_offset_8616(block, instruction_addr, index_register, frame_base=frame_base)
    if frame.verdict is not FrameOffsetVerdict8616.PROVEN or frame.offset is None:
        return refused(StringStackSlotVerdict8616.INDEX_NOT_FRAME_RELATIVE, frame)
    direction = direction_flag_before_8616(block, instruction_addr)
    if direction.value is None:
        return refused(StringStackSlotVerdict8616.DIRECTION_NOT_PROVEN, frame, direction)
    return StringStackSlot8616(
        record.index, instruction_addr, segment, index_register, record.width,
        StringStackSlotVerdict8616.PROVEN, frame, direction,
        _proven_slot_8616(frame, record, frame_base, direction),
    )


def _stack_slot_8616(
    artifact: IRFunctionArtifact,
    record: IRStringEffectRecord,
    frame_base: str,
) -> StringStackSlot8616:
    """Return the slot decision of one typed string destination."""
    assert record.destination is not None
    address = record.instruction_addr
    base = record.destination.base
    index_register = base[0] if isinstance(base, tuple) and len(base) == 1 else None
    segment = _SEGMENT_FOR_SPACE_8616.get(record.destination.space)
    verdict = StringStackSlotVerdict8616.DESTINATION_NOT_STACK
    if record.destination_on_stack:
        if record.repeat_kind != _PLAIN_STRING_INSTRUCTION_8616:
            verdict = StringStackSlotVerdict8616.REPEATED_INSTRUCTION
        elif address is None:
            verdict = StringStackSlotVerdict8616.NO_INSTRUCTION_ADDRESS
        elif index_register is None:
            verdict = StringStackSlotVerdict8616.INDEX_NOT_FRAME_RELATIVE
        else:
            return _decide_slot_8616(artifact, record, address, index_register, frame_base)
    return StringStackSlot8616(record.index, address, segment, index_register, record.width, verdict)


def build_x86_16_string_stack_slot_artifact(
    artifact: IRFunctionArtifact,
    effects: IRStringEffectArtifact,
    *,
    frame_base: str = "bp",
) -> StringStackSlotArtifact8616:
    """Locate the element of every typed string destination on the frame.

    Each typed effect with a destination yields one record. The record is
    proven only when the destination segment addresses the stack at the
    instruction, the instruction is not repeated, and the rows of its own
    block prove both the index register equal to ``frame_base`` plus a
    constant and the direction flag at the instruction. Everything else is a
    typed refusal; nothing is inferred from the register names or from a
    neighboring instruction. An index an earlier string instruction moved is
    refused, because that advance reads the direction flag.
    """
    slots = tuple(
        _stack_slot_8616(artifact, record, frame_base)
        for record in effects.records
        if record.destination is not None
    )
    proven = sum(item.verdict is StringStackSlotVerdict8616.PROVEN for item in slots)
    return StringStackSlotArtifact8616(
        function_addr=artifact.function_addr,
        slots=slots,
        summary={
            "raw_fact_count": len(slots),
            "normalized_fact_count": len(slots),
            "classified_fact_count": proven,
            "materialized_count": proven,
            "failure_count": len(slots) - proven,
        },
    )
