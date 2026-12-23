"""The stack slot a string instruction stores into, proven from typed IR facts."""

from __future__ import annotations

import io

import angr
import pytest

from inertia.alias.segment_stack_restore import build_x86_16_segment_stack_restore_artifact
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.lift_86_16 import (
    Lifter86_16,  # noqa: F401 -- register the native lifter for standalone tests
)
from inertia.ir import build_x86_16_function_ssa
from inertia.ir.core import AddressStatus, IRAddress, MemSpace, SegmentOrigin
from inertia.ir.direction_flag_state8616 import DirectionFlagVerdict8616
from inertia.ir.register_frame_offset8616 import FrameOffsetVerdict8616
from inertia.ir.segment_state import build_x86_16_segment_state_artifact
from inertia.ir.string_effects import build_x86_16_typed_string_effect_artifact
from inertia.ir.string_stack_slot8616 import (
    StringStackSlotArtifact8616,
    StringStackSlotVerdict8616,
    build_x86_16_string_stack_slot_artifact,
)
from inertia.ir.vex_import import build_x86_16_ir_function_artifact
from inertia.semantics.string_instruction_artifact import (
    StringInstructionArtifact,
    StringInstructionRecord,
)

pytestmark = pytest.mark.decompiler

_PROLOGUE = "55 8b ec"
#: ``push bp; mov bp,sp; cld; lea di,[bp-0x14]; push ss; pop es; movsw; mov bx,[bp-0x14]; pop bp; ret``.
#: The copy that MS C 5.1 emits into the stack, with the direction flag cleared first. The ``movsw``
#: sits at 0x1009.
_COPY_AFTER_CLD = bytes.fromhex(_PROLOGUE + " fc 8d 7e ec 16 07 a5 8b 5e ec 5d c3")
_COPY_AFTER_STD = bytes.fromhex(_PROLOGUE + " fd 8d 7e ec 16 07 a5 8b 5e ec 5d c3")
#: The same copy without any direction instruction: the ``movsw`` sits at 0x1008.
_COPY_WITHOUT_DIRECTION = bytes.fromhex(_PROLOGUE + " 8d 7e ec 16 07 a5 8b 5e ec 5d c3")
#: Two unrolled words: the second ``movsw`` sits at 0x100A with an index the first one advanced.
_TWO_WORDS_AFTER_CLD = bytes.fromhex(_PROLOGUE + " fc 8d 7e ec 16 07 a5 a5 c3")


def _movs_record(instruction_addr: int | None, *, destination_segment: str = "es", repeat_kind: str = "none"):
    """Return one typed ``movsw`` fact for a manually built string artifact."""
    return StringInstructionRecord(
        index=0,
        family="movs",
        mnemonic="movsw",
        repeat_kind=repeat_kind,
        width=2,
        source_segment="ds",
        destination_segment=destination_segment,
        direction_mode="unknown",
        zero_seeded_accumulator=None,
        zf_sensitive=False,
        instruction_addr=instruction_addr,
    )


def _slots(code: bytes, record: StringInstructionRecord) -> StringStackSlotArtifact8616:
    """Lift ``code`` and decide the slot of ``record`` from the facts the decompiler proves."""
    apply_x86_16_bootstrap()
    project = angr.Project(
        io.BytesIO(code),
        main_opts={
            "backend": "blob",
            "arch": Arch86_16(),
            "base_addr": 0x1000,
            "entry_point": 0x1000,
        },
    )
    cfg = project.analyses.CFGFast(normalize=True)
    artifact = build_x86_16_ir_function_artifact(project, cfg.functions[0x1000])
    restoration = build_x86_16_segment_stack_restore_artifact(artifact)
    state = build_x86_16_segment_state_artifact(
        artifact,
        function_ssa=build_x86_16_function_ssa(artifact),
        restore_sources=restoration.restore_sources,
    )
    typed = build_x86_16_typed_string_effect_artifact(
        StringInstructionArtifact(records=(record,)), segment_state_artifact=state,
    )
    assert typed.records[0].instruction_addr == record.instruction_addr
    return build_x86_16_string_stack_slot_artifact(artifact, typed)


def _proven_slot(offset: int) -> IRAddress:
    return IRAddress(
        space=MemSpace.SS,
        base=("bp",),
        offset=offset,
        size=2,
        status=AddressStatus.STABLE,
        segment_origin=SegmentOrigin.PROVEN,
        expr=("movs_stack_slot",),
    )


def test_a_clear_direction_names_the_frame_slot_the_string_instruction_stores_into() -> None:
    artifact = _slots(_COPY_AFTER_CLD, _movs_record(0x1009))

    assert len(artifact.slots) == 1
    slot = artifact.slots[0]
    assert slot.verdict is StringStackSlotVerdict8616.PROVEN
    assert (slot.segment_register, slot.index_register, slot.width) == ("es", "di", 2)
    assert slot.frame_offset is not None and slot.frame_offset.offset == -0x14
    assert slot.direction is not None and slot.direction.value == 0
    assert slot.slot == _proven_slot(-0x14)
    assert artifact.slot_for(0x1009, "es") is slot.slot
    # The proof belongs to the instruction and to the register it was proven for.
    assert artifact.slot_for(0x1009, "ds") is None
    assert artifact.slot_for(0x1008, "es") is None
    assert slot.to_dict()["slot"] == _proven_slot(-0x14).to_dict()
    assert artifact.summary == {
        "raw_fact_count": 1, "normalized_fact_count": 1, "classified_fact_count": 1,
        "materialized_count": 1, "failure_count": 0,
    }


def test_a_set_direction_ends_the_element_at_the_index() -> None:
    """With the flag set a string instruction walks downwards: its word ends at ``di``."""
    artifact = _slots(_COPY_AFTER_STD, _movs_record(0x1009))

    slot = artifact.slots[0]
    assert slot.verdict is StringStackSlotVerdict8616.PROVEN
    assert slot.direction is not None and slot.direction.value == 1
    assert slot.slot == _proven_slot(-0x15)


def test_without_a_proven_direction_the_slot_is_refused() -> None:
    """The control: the same copy with the incoming direction flag names no slot."""
    artifact = _slots(_COPY_WITHOUT_DIRECTION, _movs_record(0x1008))

    slot = artifact.slots[0]
    assert slot.verdict is StringStackSlotVerdict8616.DIRECTION_NOT_PROVEN
    assert slot.frame_offset is not None and slot.frame_offset.offset == -0x14
    assert slot.direction is not None and slot.direction.verdict is DirectionFlagVerdict8616.ENTRY_VALUE
    assert slot.slot is None
    assert artifact.slot_for(0x1008, "es") is None
    assert artifact.summary["failure_count"] == 1 and artifact.summary["materialized_count"] == 0


def test_a_repeated_instruction_is_refused() -> None:
    artifact = _slots(_COPY_AFTER_CLD, _movs_record(0x1009, repeat_kind="rep"))

    assert artifact.slots[0].verdict is StringStackSlotVerdict8616.REPEATED_INSTRUCTION
    assert artifact.slots[0].slot is None


def test_a_destination_segment_that_is_not_the_stack_is_refused() -> None:
    artifact = _slots(_COPY_AFTER_CLD, _movs_record(0x1009, destination_segment="ds"))

    slot = artifact.slots[0]
    assert slot.verdict is StringStackSlotVerdict8616.DESTINATION_NOT_STACK
    assert slot.segment_register == "ds" and slot.slot is None


def test_an_index_an_earlier_string_instruction_advanced_is_refused() -> None:
    artifact = _slots(_TWO_WORDS_AFTER_CLD, _movs_record(0x100A))

    slot = artifact.slots[0]
    assert slot.verdict is StringStackSlotVerdict8616.INDEX_NOT_FRAME_RELATIVE
    assert slot.frame_offset is not None
    assert slot.frame_offset.verdict is FrameOffsetVerdict8616.NOT_FRAME_RELATIVE


def test_an_instruction_the_block_does_not_hold_is_refused() -> None:
    """The stack register addresses the stack without a state, so the block is the first unmet proof."""
    assert _slots(_COPY_AFTER_CLD, _movs_record(0x2000, destination_segment="ss")).slots[0].verdict is (
        StringStackSlotVerdict8616.NOT_IN_BLOCK
    )
    assert _slots(_COPY_AFTER_CLD, _movs_record(None, destination_segment="ss")).slots[0].verdict is (
        StringStackSlotVerdict8616.NO_INSTRUCTION_ADDRESS
    )
