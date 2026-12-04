"""Local coordinate bindings cannot establish a function-wide frame delta."""

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimStackVariable

import inertia.lowering.real_mode_linear as real_mode_linear
import inertia.lowering.stack_address_coordinates as stack_address_coordinates
from inertia.ir.analysis.stack_frame_ir import (
    BPFrameCoordinateEvidence8616,
    FrameAccessArtifact,
    FrameCoordinateStats8616,
    FrameCoordinateStatus8616,
)
from inertia.ir.native_stack_anchor import NATIVE_ENTRY_SP_ANCHOR_TAG8616
from inertia.lowering.stack_address_coordinates import machine_bp_offset_for_native_anchor_8616
from inertia.lowering.stack_frame_projection import entry_sp_offset_for_machine_bp_range_8616
from inertia.lowering.stack_lowering_from_facts import materialize_stack_cvar_at_offset_from_facts_8616
from inertia.lowering.stack_variable_coordinates import (
    machine_bp_offset_for_stack_variable_8616,
    machine_bp_offset_for_stack_variable_storage_8616,
    record_stack_variable_coordinate_projection_8616,
    stack_variable_coordinate_registry_8616,
)
from tests.lowering.test_x86_16_stack_word_load_materialization import _Codegen


def _standard_frame() -> FrameAccessArtifact:
    return FrameAccessArtifact(
        bp_coordinate=BPFrameCoordinateEvidence8616(
            status=FrameCoordinateStatus8616.PROVEN,
            bp_entry_sp_delta=-2,
            stats=FrameCoordinateStats8616(1, 1, 1, 1, 0),
        ),
    )


def _native_anchor_reference(codegen: object, offset: int) -> tuple[SimStackVariable, structured_c.CUnaryOp]:
    """Build the reference angr publishes for a native ``StackBaseOffset`` anchor."""
    variable = SimStackVariable(offset, 1, base="bp")
    reference = structured_c.CUnaryOp(
        "Reference", structured_c.CVariable(variable, codegen=codegen), codegen=codegen,
        tags={NATIVE_ENTRY_SP_ANCHOR_TAG8616: offset},
    )
    return variable, reference


@pytest.mark.parametrize("frame_delta", [None, -2])
@pytest.mark.parametrize("requested_offset", [0, -6, -8])
def test_stack_coordinate_binding_does_not_extrapolate_frame(frame_delta, requested_offset):
    codegen = SimpleNamespace()
    if frame_delta is not None:
        codegen._inertia_vex_ir_frame = FrameAccessArtifact(
            bp_coordinate=BPFrameCoordinateEvidence8616(
                status=FrameCoordinateStatus8616.PROVEN,
                bp_entry_sp_delta=frame_delta,
                stats=FrameCoordinateStats8616(1, 1, 1, 1, 0),
            ),
        )
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=SimStackVariable(0, 1, base="bp"), cvar=object(),
        bp_offset=0, entry_sp_offset=0, size=1,
    )

    result = entry_sp_offset_for_machine_bp_range_8616(codegen, requested_offset, 1)

    expected = (0 if requested_offset == 0 else
                requested_offset + frame_delta if frame_delta is not None else None)
    assert result == expected


@pytest.mark.parametrize("tagged", [False, True])
def test_native_stack_anchor_does_not_need_a_machine_bp_frame(tagged):
    codegen = _Codegen(None)
    variable = structured_c.CVariable(SimStackVariable(42, 1, base="bp"), codegen=codegen)
    reference = structured_c.CUnaryOp(
        "Reference", variable, codegen=codegen,
        tags={NATIVE_ENTRY_SP_ANCHOR_TAG8616: -6} if tagged else {},
    )
    offset = stack_address_coordinates.native_entry_sp_offset_for_anchor_8616(reference)
    assert offset == (-6 if tagged else None)


def test_native_stack_materialization_does_not_publish_a_bp_relation():
    codegen = _Codegen(None)
    codegen.cfunc = SimpleNamespace(addr=0x1000, variables_in_use={}, unified_local_vars={}, arg_list=())
    result = materialize_stack_cvar_at_offset_from_facts_8616(
        codegen, -5, 1, publish_machine_bp=False,
    )
    assert isinstance(result, structured_c.CVariable)
    assert result.variable.offset == -5
    assert stack_variable_coordinate_registry_8616(codegen).projections == ()


@pytest.mark.parametrize("frame_delta", [-2, None])
def test_native_anchor_variable_keeps_its_entry_sp_origin(frame_delta):
    """An angr anchor variable is translated only once its reference proved a frame.

    angr publishes the one-byte SSAILification anchor at its entry-SP offset. In a
    ``push bp; mov bp, sp`` frame that offset is not a machine-BP displacement: the
    anchor at entry-SP -0x16 is the byte at BP-0x14. Without a frame proof nothing
    may reinterpret the variable, so the offset fallback stays.
    """
    codegen = _Codegen(None)
    if frame_delta is not None:
        codegen._inertia_vex_ir_frame = _standard_frame()
    variable, reference = _native_anchor_reference(codegen, -0x16)
    unrelated = SimStackVariable(-0x18, 1, base="bp")
    expected = -0x14 if frame_delta is not None else -0x16

    assert machine_bp_offset_for_stack_variable_storage_8616(codegen, variable) == -0x16
    assert stack_address_coordinates.machine_bp_offset_for_native_anchor_8616(codegen, reference) == (
        -0x14 if frame_delta is not None else None
    )

    # Storage identity agrees with the translated reference, clones included.
    assert machine_bp_offset_for_stack_variable_storage_8616(codegen, variable) == expected
    assert machine_bp_offset_for_stack_variable_storage_8616(codegen, variable.copy()) == expected
    # Variables that are not recorded anchors keep the offset fallback.
    assert machine_bp_offset_for_stack_variable_storage_8616(codegen, unrelated) == -0x18


def test_recorded_anchor_leaves_the_general_coordinate_query_alone():
    """The record reaches storage identity only.

    The general query feeds heuristic consumers: the stack-carrier delta inference
    picks the offset that lands observed accesses on known BP offsets, and it is
    calibrated to the query's offset fallback. Shifting every recorded anchor by
    the frame delta inside that query made it stop inferring the carrier of the
    callee-saved ``push di; push si`` after ``__chkstk`` (msc51), which the
    callee-save prune then could no longer recognize.
    """
    codegen = _Codegen(None)
    codegen._inertia_vex_ir_frame = _standard_frame()
    variable, reference = _native_anchor_reference(codegen, -0x16)
    cvar = structured_c.CVariable(variable, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=0x1000, variables_in_use={variable: cvar}, unified_local_vars={}, arg_list=(),
    )

    assert machine_bp_offset_for_native_anchor_8616(codegen, reference) == -0x14

    assert machine_bp_offset_for_stack_variable_8616(codegen, variable) == -0x16
    assert machine_bp_offset_for_stack_variable_8616(codegen, variable.copy()) == -0x16
    known_offsets = real_mode_linear._known_bp_stack_offsets_8616(codegen)
    assert -0x16 in known_offsets
    assert -0x14 not in known_offsets
    # The reuse decision still resolves the anchor's storage through the frame.
    reused = real_mode_linear._existing_variables_in_use_stack_cvar_8616(
        codegen, -0x14, 1, True, None, {variable: cvar},
    )
    assert reused is cvar
    assert real_mode_linear._existing_variables_in_use_stack_cvar_8616(
        codegen, -0x16, 1, True, None, {variable: cvar},
    ) is None


def test_unvisited_native_anchor_reference_records_its_variable():
    """A tree walk records anchors that no address match translated."""
    codegen = _Codegen(None)
    codegen._inertia_vex_ir_frame = _standard_frame()
    variable, reference = _native_anchor_reference(codegen, -0x16)

    assert stack_address_coordinates.record_native_stack_anchor_reference_8616(codegen, reference) is True
    assert machine_bp_offset_for_stack_variable_storage_8616(codegen, variable) == -0x14

    untagged = structured_c.CUnaryOp("Reference", reference.operand, codegen=codegen)
    assert stack_address_coordinates.record_native_stack_anchor_reference_8616(codegen, untagged) is False


def test_native_anchor_record_refuses_a_foreign_or_unproven_variable():
    """The record keeps the exact identity the native replacement published."""
    codegen = _Codegen(None)
    codegen._inertia_vex_ir_frame = _standard_frame()
    variable, reference = _native_anchor_reference(codegen, -0x16)
    foreign_variable = SimStackVariable(-0x10, 1, base="bp")
    foreign = structured_c.CUnaryOp(
        "Reference", structured_c.CVariable(foreign_variable, codegen=codegen),
        codegen=codegen, tags={NATIVE_ENTRY_SP_ANCHOR_TAG8616: -0x16},
    )

    assert stack_address_coordinates.record_native_stack_anchor_reference_8616(codegen, foreign) is False
    assert machine_bp_offset_for_stack_variable_storage_8616(codegen, foreign_variable) == -0x10
    codegen._inertia_vex_ir_frame = FrameAccessArtifact(
        bp_coordinate=BPFrameCoordinateEvidence8616(
            status=FrameCoordinateStatus8616.UNKNOWN,
            bp_entry_sp_delta=None,
            stats=FrameCoordinateStats8616(1, 1, 1, 0, 1),
        ),
    )
    assert stack_address_coordinates.record_native_stack_anchor_reference_8616(codegen, reference) is False
    assert machine_bp_offset_for_stack_variable_storage_8616(codegen, variable) == -0x16


def test_promoted_native_anchor_storage_keeps_its_width_in_the_variable_manager():
    """angr types a native anchor by its one-byte SSA value.

    ``CFunction.refresh()`` rebuilds ``unified_local_vars`` from the variable manager,
    so a two-byte storage materialized over the anchor must be recorded there too;
    otherwise the next text regeneration shrinks the declared variable back to
    ``char``.
    """
    from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal
    from angr.sim_type import SimTypeChar

    codegen = _Codegen(None)
    manager = VariableManagerInternal(SimpleNamespace(_kb=SimpleNamespace(_project=codegen.project)))
    anchor = SimStackVariable(-0x16, 1, base="bp")
    cvar = structured_c.CVariable(anchor, variable_type=SimTypeChar(False), codegen=codegen)
    manager.set_variable_type(anchor, SimTypeChar(False))
    codegen.cfunc = SimpleNamespace(
        addr=0x1000, variables_in_use={anchor: cvar}, unified_local_vars={}, arg_list=(),
        variable_manager=manager,
    )

    result = materialize_stack_cvar_at_offset_from_facts_8616(codegen, -0x16, 2, machine_bp_offset=-0x14)

    assert result is cvar
    assert (anchor.size, cvar.variable_type.size) == (2, 16)
    assert manager.get_variable_type(anchor).size == 16
