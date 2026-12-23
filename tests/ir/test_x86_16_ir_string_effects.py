from __future__ import annotations

import io

import angr

from inertia.alias.segment_stack_restore import build_x86_16_segment_stack_restore_artifact
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.lift_86_16 import (
    Lifter86_16,  # noqa: F401 -- register the native lifter for standalone tests
)
from inertia.ir import (
    AddressStatus,
    IRAddress,
    MemSpace,
    SegmentOrigin,
    SegmentStateArtifact,
    build_x86_16_function_ssa,
    build_x86_16_segment_state_artifact,
    build_x86_16_typed_string_effect_artifact,
)
from inertia.ir.vex_import import build_x86_16_ir_function_artifact
from inertia.semantics.string_instruction_artifact import (
    StringInstructionArtifact,
    StringInstructionRecord,
    StringInstructionRefusal,
)

#: ``push bp; mov bp,sp; push ss; pop es; movsw; ret``: the frame MS C 5.1 builds
#: before a structure copy into the stack. The ``movs`` sits at 0x1005.
_FRAME_COPY_THROUGH_ES = bytes.fromhex("55 8b ec 16 07 a5 c3")


def _segment_state(code: bytes) -> SegmentStateArtifact:
    """Lift ``code`` and build the segment states the decompiler proves for it."""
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
    return build_x86_16_segment_state_artifact(
        artifact,
        function_ssa=build_x86_16_function_ssa(artifact),
        restore_sources=restoration.restore_sources,
    )


def _movs_record(instruction_addr: int | None, destination_segment: str = "es") -> StringInstructionRecord:
    return StringInstructionRecord(
        index=0,
        family="movs",
        mnemonic="movsw",
        repeat_kind="none",
        width=2,
        source_segment="ds",
        destination_segment=destination_segment,
        direction_mode="forward",
        zero_seeded_accumulator=None,
        zf_sensitive=False,
        instruction_addr=instruction_addr,
    )


def _typed(record: StringInstructionRecord, state: SegmentStateArtifact | None):
    return build_x86_16_typed_string_effect_artifact(
        StringInstructionArtifact(records=(record,)),
        segment_state_artifact=state,
    ).records[0]


def test_typed_string_effect_artifact_maps_movs_to_typed_addresses():
    raw_artifact = StringInstructionArtifact(
        records=(
            StringInstructionRecord(
                index=0,
                family="movs",
                mnemonic="movsw",
                repeat_kind="rep",
                width=2,
                source_segment="ds",
                destination_segment="es",
                direction_mode="forward",
                zero_seeded_accumulator=None,
                zf_sensitive=False,
            ),
        )
    )

    artifact = build_x86_16_typed_string_effect_artifact(raw_artifact)

    record = artifact.records[0]
    assert record.source == IRAddress(
        space=MemSpace.DS,
        base=("si",),
        size=2,
        status=AddressStatus.PROVISIONAL,
        segment_origin=SegmentOrigin.PROVEN,
        expr=("movs_source",),
    )
    assert record.destination == IRAddress(
        space=MemSpace.ES,
        base=("di",),
        size=2,
        status=AddressStatus.PROVISIONAL,
        segment_origin=SegmentOrigin.PROVEN,
        expr=("movs_destination",),
    )


def test_typed_string_effect_artifact_preserves_refusal_kinds():
    raw_artifact = StringInstructionArtifact(
        refusals=(
            StringInstructionRefusal("mixed_direction_signal", "mixed"),
            StringInstructionRefusal("other", "detail"),
        )
    )

    artifact = build_x86_16_typed_string_effect_artifact(raw_artifact)

    assert artifact.refusal_kinds == ("mixed_direction_signal", "other")


def test_destination_on_stack_follows_the_segment_identity_at_the_instruction() -> None:
    """After ``push ss; pop es`` a ``movs`` through ES stores into the stack."""
    state = _segment_state(_FRAME_COPY_THROUGH_ES)

    record = _typed(_movs_record(0x1005), state)
    assert record.destination_on_stack is True
    assert record.destination == IRAddress(
        space=MemSpace.ES,
        base=("di",),
        size=2,
        status=AddressStatus.STABLE,
        segment_origin=SegmentOrigin.PROVEN,
        expr=("movs_destination",),
    )
    # The stack segment register addresses the stack whatever a state artifact says.
    assert _typed(_movs_record(0x1005, "ss"), state).destination_on_stack is True
    assert record.to_dict()["destination_on_stack"] is True


def test_destination_on_stack_stays_off_without_the_stack_identity() -> None:
    """A data segment, an unproved ES, the entry ES and a missing artifact keep the fact off."""
    state = _segment_state(_FRAME_COPY_THROUGH_ES)

    assert _typed(_movs_record(0x1005, "ds"), state).destination_on_stack is False
    # Before ``pop es`` the register still holds its entry identity.
    assert _typed(_movs_record(0x1003, "es"), state).destination_on_stack is False
    # ``pop es`` of an unproved stack word leaves ES unknown.
    assert _typed(
        _movs_record(0x1003, "es"), _segment_state(bytes.fromhex("55 8b ec 07 c3"))
    ).destination_on_stack is False
    assert _typed(_movs_record(0x1005), None).destination_on_stack is False
    assert _typed(_movs_record(None), state).destination_on_stack is False
