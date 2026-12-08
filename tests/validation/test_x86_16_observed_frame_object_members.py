"""A frame-object member read observes its own stack slot.

Layer: Tests.
Responsibility: keep the observed storage domain of the compared validation when a scalar
local becomes a member of a local frame object: the member read must observe the member
exactly as the scalar read observed the scalar.
"""
import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CIfElse,
    CStatements,
    CStructField,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimStruct, SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.lowering.stack_variable_coordinates import record_stack_variable_coordinate_projection_8616
from inertia.validation import tail_validation as owner
from tests.validation.test_x86_16_tail_validation_micro_slices import (
    _codegen,
    _const,
    _DummyCodegen,
    _project,
    _stack,
)

pytestmark = pytest.mark.decompiler

_OBJECT_MACHINE_OFFSET = -4
_OBJECT_ENTRY_SP_OFFSET = -6


def _frame_object(codegen: object) -> tuple[SimStruct, CVariable]:
    """Return the type and the variable of a frame object declared at machine BP-4."""
    word = SimTypeShort(False)
    struct_type = SimStruct({"field_0": word}, name="inertia_stack_object_4_0w2", pack=True)
    base_variable = SimStackVariable(_OBJECT_ENTRY_SP_OFFSET, 4, base="bp", name="local_4")
    base = CVariable(base_variable, variable_type=struct_type, codegen=codegen)
    record_stack_variable_coordinate_projection_8616(
        codegen,
        variable=base_variable,
        cvar=base,
        bp_offset=_OBJECT_MACHINE_OFFSET,
        entry_sp_offset=_OBJECT_ENTRY_SP_OFFSET,
        size=4,
    )
    return struct_type, base


def _member_slot(codegen: object) -> CVariableField:
    """Return the two-byte member at offset 0 of the frame object (machine BP-4)."""
    struct_type, base = _frame_object(codegen)
    return CVariableField(
        base,
        CStructField(struct_type, 0, "field_0", codegen=codegen),
        var_is_ptr=False,
        codegen=codegen,
    )


def _slot_use_tree(slot: object, codegen: object) -> list:
    """Return a store to one slot and a branch that reads the same slot."""
    write = CAssignment(slot, _const(564, codegen), codegen=codegen)
    condition = CBinaryOp("CmpEQ", slot, _const(564, codegen), codegen=codegen)
    branch = CIfElse([(condition, CStatements([], codegen=codegen))], None, codegen=codegen)
    return [write, branch]


def _summary(codegen: object) -> object:
    return owner.collect_x86_16_tail_validation_summary(_project(), codegen)


def test_frame_object_member_read_keeps_the_member_write_observed() -> None:
    """A store whose member is read by a control condition is an observable stack write."""
    codegen = _DummyCodegen()
    _codegen(_slot_use_tree(_member_slot(codegen), codegen), codegen)

    summary = _summary(codegen)

    assert summary.stack_writes == ("stack_slot:SS:BP-0x4:size2",)


def test_frame_object_member_tree_matches_the_scalar_tree_of_the_same_slot() -> None:
    """The compared validation must not report a machine write as lost when scalars become members."""
    scalar_codegen = _DummyCodegen()
    _codegen(_slot_use_tree(_stack(_OBJECT_MACHINE_OFFSET, scalar_codegen, name="local_4"), scalar_codegen), scalar_codegen)
    member_codegen = _DummyCodegen()
    _codegen(_slot_use_tree(_member_slot(member_codegen), member_codegen), member_codegen)

    scalar = _summary(scalar_codegen)
    member = _summary(member_codegen)

    assert member.stack_writes == scalar.stack_writes == ("stack_slot:SS:BP-0x4:size2",)
    assert member.conditions == scalar.conditions
    delta = owner.compare_x86_16_tail_validation_summaries(scalar, member)
    assert delta["changed"] is False


def test_pointer_member_read_observes_no_local_object_slot() -> None:
    """``p->field`` reads the pointer: it never observes a member of a local frame object."""
    codegen = _DummyCodegen()
    _struct_type, _base = _frame_object(codegen)
    pointee = SimStruct({"field_0": SimTypeChar(False)})
    pointer_type = SimTypePointer(pointee).with_arch(codegen.project.arch)
    pointer = CVariable(SimStackVariable(4, 2, base="bp", name="arg_4"), variable_type=pointer_type, codegen=codegen)
    through_pointer = CVariableField(
        pointer,
        CStructField(pointee, 0, "field_0", codegen=codegen),
        var_is_ptr=True,
        codegen=codegen,
    )
    condition = CBinaryOp("CmpEQ", through_pointer, _const(1, codegen), codegen=codegen)
    branch = CIfElse([(condition, CStatements([], codegen=codegen))], None, codegen=codegen)
    root = CStatements([branch], codegen=codegen)

    observed = owner._collect_observed_locations(root, _project(), "live_out")

    assert "stack_slot:SS:BP-0x4:size2" not in observed
    assert not any(token.startswith("stack_slot:SS:BP-") for token in iter(observed))
    assert not observed.address_exposed_locations
