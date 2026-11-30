"""Regressions for exact-width direct stack-access projection."""

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimStruct, SimTypeChar, SimTypeFunction, SimTypeLong, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.alias.stack_memory_ssa_contracts import StackMemoryAliasFactKind8616
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.call_output_stack_objects import CallOutputStackObjectFact8616
from inertia.lowering.instruction_bp_stack_access import (
    InstructionBpStackAccess8616,
    InstructionBpStackAccessEvidence8616,
)
from inertia.lowering.real_mode_linear import (
    DirectStackMoveExpressionOp8616,
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    RealModeLinearStackAccess8616,
    _direct_stack_move_destination_expr_8616,
    _direct_stack_move_source_expr_8616,
    _is_same_stack_move_assignment_8616,
    _resolve_direct_stack_update_cvar_8616,
    stack_cvar_for_stable_ss_linear_access_8616,
)
from inertia.lowering.stack_variable_coordinates import (
    machine_bp_offset_for_stack_variable_8616,
    record_stack_variable_coordinate_projection_8616,
    stack_variable_coordinate_registry_8616,
)


@pytest.mark.parametrize("width", [1, 2])
@pytest.mark.parametrize("listed", [False, True], ids=["ast-only", "inventory-and-ast"])
@pytest.mark.parametrize("stale_context", [False, True], ids=["current-context", "snapshot-context"])
def test_direct_stack_update_rejects_raw_offset_collision_in_ast(width, listed, stale_context):
    """Entry-SP -2 mapped to BP+0 must not become the BP-2 local."""
    arch = Arch86_16()
    codegen = SimpleNamespace(
        project=SimpleNamespace(arch=arch),
        cfunc=SimpleNamespace(addr=0x1000, variables_in_use={}, unified_local_vars={}, arg_list=()),
        next_idx=lambda _name: 1, next_node_idx=lambda: 1, next_ident=lambda name: name,
    )
    variable = SimStackVariable(-2, width, base="bp", name="saved_frame")
    type_ = (SimTypeChar(False) if width == 1 else SimTypeShort(False)).with_arch(arch)
    old_codegen = SimpleNamespace(project=codegen.project, next_ident=lambda name: name, next_node_idx=lambda: 1)
    saved = structured_c.CVariable(variable, variable_type=type_, codegen=old_codegen if stale_context else codegen)
    codegen.cfunc.statements = structured_c.CStatements([
        structured_c.CAssignment(saved, structured_c.CConstant(7, type_, codegen=codegen), codegen=codegen),
    ], codegen=codegen)
    if listed:
        codegen.cfunc.variables_in_use[variable] = saved
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=variable, cvar=saved, bp_offset=0, entry_sp_offset=-2, size=width,
    )

    selected = _resolve_direct_stack_update_cvar_8616(codegen, -2, width)

    assert selected is not saved
    assert machine_bp_offset_for_stack_variable_8616(codegen, variable) == 0
    assert variable.name == "saved_frame"
    assert isinstance(selected, structured_c.CVariable)
    assert machine_bp_offset_for_stack_variable_8616(codegen, selected.variable) == -2


def test_byte_update_keeps_containing_word_as_allocation_only() -> None:
    """Materialize a byte lvalue without turning its word owner into a byte."""
    project = SimpleNamespace(arch=Arch86_16())
    codegen = SimpleNamespace(
        project=project,
        cfunc=SimpleNamespace(
            addr=0x1000,
            variables_in_use={},
            unified_local_vars={},
            arg_list=(),
            statements=None,
        ),
        next_idx=lambda _name: 1,
        next_node_idx=lambda: 1,
        next_ident=lambda name: name,
    )
    owner_variable = SimStackVariable(-4, 2, base="bp", name="local_6")
    owner_cvar = structured_c.CVariable(
        owner_variable,
        variable_type=SimTypeShort(False).with_arch(project.arch),
        codegen=codegen,
    )
    codegen.cfunc.variables_in_use[owner_variable] = owner_cvar
    record_stack_variable_coordinate_projection_8616(
        codegen,
        variable=owner_variable,
        cvar=owner_cvar,
        bp_offset=-6,
        entry_sp_offset=-4,
        size=2,
    )

    byte_cvar = _resolve_direct_stack_update_cvar_8616(codegen, -6, 1)

    assert isinstance(byte_cvar, structured_c.CVariable)
    assert byte_cvar is not owner_cvar
    assert isinstance(byte_cvar.variable, SimStackVariable)
    assert byte_cvar.variable.size == 1
    assert owner_variable.size == 2
    assert machine_bp_offset_for_stack_variable_8616(codegen, byte_cvar.variable) == -6
    registry = stack_variable_coordinate_registry_8616(codegen)
    assert registry.for_bp_range(-6, 1) is not None
    assert registry.for_bp_range(-6, 2) is not None


def test_instruction_proven_bp_access_materializes_without_frame_delta() -> None:
    """Keep exact Alias instruction evidence when frame coordinates are absent."""
    project = SimpleNamespace(arch=Arch86_16())
    codegen = SimpleNamespace(
        project=project,
        cfunc=SimpleNamespace(
            addr=0x1000,
            variables_in_use={},
            unified_local_vars={},
            arg_list=(),
            statements=None,
        ),
        next_idx=lambda _name: 1,
        next_node_idx=lambda: 1,
        next_ident=lambda name: name,
    )
    access = RealModeLinearStackAccess8616(-6, 1)
    instruction_access = InstructionBpStackAccess8616(
        -6,
        1,
        StackMemoryAliasFactKind8616.LOAD,
        InstructionBpStackAccessEvidence8616.LOGICAL_ACCESS,
    )

    cvar = stack_cvar_for_stable_ss_linear_access_8616(
        codegen,
        access,
        instruction_access=instruction_access,
    )

    assert isinstance(cvar, structured_c.CVariable)
    assert isinstance(cvar.variable, SimStackVariable)
    assert cvar.variable.size == 1


def test_logical_word_access_replaces_narrow_guessed_argument_type() -> None:
    """Keep exact Alias width authoritative over a stale byte prototype."""
    arch = Arch86_16()
    byte_type = SimTypeChar(False).with_arch(arch)
    word_type = SimTypeShort(False).with_arch(arch)
    stale_prototype = SimTypeFunction(
        [SimTypeLong(False).with_arch(arch), byte_type],
        word_type,
    ).with_arch(arch)
    stale_variable = SimStackVariable(8, 1, base="bp", name="arg_8")
    codegen = SimpleNamespace(
        project=SimpleNamespace(arch=arch),
        cfunc=SimpleNamespace(
            addr=0x1000,
            variables_in_use={},
            unified_local_vars={},
            arg_list=[],
            statements=None,
            functy=stale_prototype,
            prototype=stale_prototype,
        ),
        next_idx=lambda _name: 1,
        next_node_idx=lambda: 1,
        next_ident=lambda name: name,
    )
    stale_cvar = structured_c.CVariable(
        stale_variable,
        variable_type=byte_type,
        codegen=codegen,
    )
    codegen.cfunc.variables_in_use[stale_variable] = stale_cvar
    codegen.cfunc.arg_list = [stale_cvar]

    cvar = stack_cvar_for_stable_ss_linear_access_8616(
        codegen,
        RealModeLinearStackAccess8616(8, 2),
        instruction_access=InstructionBpStackAccess8616(
            8,
            2,
            StackMemoryAliasFactKind8616.LOAD,
            InstructionBpStackAccessEvidence8616.LOGICAL_ACCESS,
        ),
    )

    assert isinstance(cvar, structured_c.CVariable)
    assert isinstance(cvar.variable, SimStackVariable)
    assert cvar.variable.size == 2
    assert cvar.variable_type.size == 16
    assert codegen.cfunc.arg_list == [cvar]
    assert codegen.cfunc.functy.args[0].size == 16


def _frame_object_codegen():
    """A four-byte BP object of two word fields at machine BP-14, with no other storage."""
    arch = Arch86_16()
    codegen = SimpleNamespace(
        project=SimpleNamespace(arch=arch),
        cfunc=SimpleNamespace(
            addr=0x1000, variables_in_use={}, unified_local_vars={}, arg_list=(), statements=None,
        ),
        next_idx=lambda _name: 1, next_node_idx=lambda: 1, next_ident=lambda name: name,
        display_vvar_ids=False, cstyle_null_cmp=False, show_casts=False, const_formats={},
        stmt_comments={}, ins_comments={}, expr_comments={},
    )
    variable = SimStackVariable(-16, 4, base="bp", name="local_e")
    struct_type = SimStruct(
        {"field_0": SimTypeShort(False), "field_2": SimTypeShort(False)},
        name="inertia_stack_object_4_0w2_2w2", pack=True,
    ).with_arch(arch)
    owner = structured_c.CVariable(variable, variable_type=struct_type, codegen=codegen)
    codegen.cfunc.variables_in_use[variable] = owner
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=variable, cvar=owner, bp_offset=-14, entry_sp_offset=-16, size=4,
    )
    codegen._inertia_call_addressed_frame_object_facts_8616 = (
        CallOutputStackObjectFact8616(
            callsite_addr=0x1035, base_offset=-14, boundary_offset=-10,
            base_variable=variable, base_cvar=owner, fields=(),
        ),
    )
    return codegen, owner


@pytest.mark.parametrize("offset,width", [(-12, 2), (-13, 1), (-14, 2), (-14, 1)])
def test_direct_stack_update_resolves_a_frame_object_member_to_its_object(offset, width):
    """A member of a call-addressed frame object is written through its field, never through a scalar."""
    codegen, owner = _frame_object_codegen()

    resolved = _resolve_direct_stack_update_cvar_8616(codegen, offset, width)

    assert resolved is owner
    assert all(
        (projection.bp_offset, projection.size) != (offset, width)
        for projection in stack_variable_coordinate_registry_8616(codegen).projections
    )
    assert list(codegen.cfunc.variables_in_use.values()) == [owner]


def test_a_frame_object_member_wins_over_a_leftover_scalar_projection() -> None:
    """A stale scalar projection of one member range is not answered for a member store."""
    codegen, _owner = _frame_object_codegen()
    stale_variable = SimStackVariable(-14, 2, base="bp", name="local_c", region=0x1000)
    stale = structured_c.CVariable(
        stale_variable, variable_type=SimTypeShort(False).with_arch(codegen.project.arch), codegen=codegen,
    )
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=stale_variable, cvar=stale, bp_offset=-12, entry_sp_offset=-14, size=2,
    )

    assert _resolve_direct_stack_update_cvar_8616(codegen, -12, 2) is not stale
    assert stack_variable_coordinate_registry_8616(codegen).for_bp_range(-12, 2) is not None


def test_a_neighbour_outside_the_frame_object_still_resolves_to_its_own_scalar() -> None:
    codegen, _owner = _frame_object_codegen()

    neighbour = _resolve_direct_stack_update_cvar_8616(codegen, -10, 2)

    assert isinstance(neighbour, structured_c.CVariable)
    assert machine_bp_offset_for_stack_variable_8616(codegen, neighbour.variable) == -10


def _member_store(offset: int, width: int, **changes) -> DirectStackMoveFact8616:
    """A direct store of one stack slot's value into a BP-relative destination."""
    return DirectStackMoveFact8616(
        dst_offset=offset, width=width, source_kind=DirectStackMoveSourceKind8616.STACK_SLOT,
        ins_addr=0x2054, source_offset=-10, **changes,
    )


def _render(expression) -> str:
    return "".join(text for text, _node in expression.c_repr_chunks())


def test_a_direct_store_into_a_frame_object_member_targets_its_field() -> None:
    codegen, owner = _frame_object_codegen()

    destination = _direct_stack_move_destination_expr_8616(codegen, _member_store(-12, 2), owner)

    assert isinstance(destination, structured_c.CVariableField)
    assert _render(destination) == "local_e.field_2"


def test_a_direct_byte_store_into_a_frame_object_member_targets_the_field_bytes() -> None:
    codegen, owner = _frame_object_codegen()

    destination = _direct_stack_move_destination_expr_8616(codegen, _member_store(-13, 1), owner)

    assert isinstance(destination, structured_c.CIndexedVariable)
    assert _render(destination) == "((unsigned char *)&local_e.field_0)[1]"


def test_a_direct_store_across_two_fields_has_no_field_destination() -> None:
    codegen, owner = _frame_object_codegen()

    assert _direct_stack_move_destination_expr_8616(codegen, _member_store(-13, 2), owner) is None


def test_an_indexed_store_through_the_object_is_not_a_member_store() -> None:
    codegen, owner = _frame_object_codegen()

    assert _direct_stack_move_destination_expr_8616(
        codegen, _member_store(-12, 2, dst_index_immediate=2), owner,
    ) is None


def test_a_field_store_already_in_the_tree_is_the_materialized_form_of_the_fact() -> None:
    """The tagged replacer keeps an assignment that already stores into the member field."""
    codegen, owner = _frame_object_codegen()
    destination = _direct_stack_move_destination_expr_8616(codegen, _member_store(-12, 2), owner)
    source = structured_c.CVariable(
        SimStackVariable(-12, 2, base="bp", name="local_a", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(codegen.project.arch), codegen=codegen,
    )
    existing = structured_c.CAssignment(destination, source, codegen=codegen)
    rebuilt = _direct_stack_move_destination_expr_8616(codegen, _member_store(-12, 2), owner)

    assert rebuilt is not destination
    assert _is_same_stack_move_assignment_8616(existing, rebuilt, source) is True
    other_field = _direct_stack_move_destination_expr_8616(codegen, _member_store(-14, 2), owner)
    assert _is_same_stack_move_assignment_8616(existing, other_field, source) is False


def _slot_expr_codegen(width: int = 2):
    """A codegen with one word slot at BP-6, projected like the pipeline's frame."""
    arch = Arch86_16()
    codegen = SimpleNamespace(
        project=SimpleNamespace(arch=arch), cstyle_null_cmp=False, show_casts=False,
        cfunc=SimpleNamespace(addr=0x1000, variables_in_use={}, unified_local_vars={}, arg_list=()),
        next_idx=lambda _name: 1, next_node_idx=lambda: 1, next_ident=lambda name: name,
    )
    variable = SimStackVariable(-6, width, base="bp", name="index")
    # An angr-manager variable may carry an unbound type; the crash needs that shape.
    type_ = SimTypeChar(False) if width == 1 else SimTypeShort(False)
    saved = structured_c.CVariable(variable, variable_type=type_, codegen=codegen)
    codegen.cfunc.variables_in_use[variable] = saved
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=variable, cvar=saved, bp_offset=-6, entry_sp_offset=-4, size=width,
    )
    return codegen


def _slot_expr_fact(**changes) -> DirectStackMoveFact8616:
    """A direct store of ``(slot <op> immediate)`` from BP-6 into BP-4."""
    return DirectStackMoveFact8616(
        dst_offset=-4, width=2, source_kind=DirectStackMoveSourceKind8616.STACK_SLOT_EXPR,
        ins_addr=0x2054, source_offset=-6, source_immediate=2, **changes,
    )


@pytest.mark.parametrize(
    ("op", "label"),
    [
        (DirectStackMoveExpressionOp8616.SIGNED_DIV2, "div"),
        (DirectStackMoveExpressionOp8616.ADD, "add"),
        (DirectStackMoveExpressionOp8616.SHL, "shl"),
    ],
)
def test_a_stack_slot_expr_source_binds_every_type_to_the_arch(op, label) -> None:
    """``compute_common_type`` needs sizes, so an unbound operand type crashes the whole decompiler.

    sva-bc31 0x2212 died with ``ValueError: Can't tell my size without an arch!`` inside angr's
    CBinaryOp when the direct-stack source expression mixed an arch-less constant type with a cast.
    """
    codegen = _slot_expr_codegen()

    source = _direct_stack_move_source_expr_8616(codegen, _slot_expr_fact(source_op=op))

    assert isinstance(source, structured_c.CBinaryOp)
    assert source.lhs.type._arch is not None or label == "shl"
    for operand_type in (getattr(source.rhs, "type", None), getattr(source, "common_type", None)):
        if operand_type is not None:
            assert operand_type._arch is not None
