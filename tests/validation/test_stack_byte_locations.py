"""Preserve exact exposed byte writes through stack object projection."""

from itertools import count
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimStruct, SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.stack_variable_coordinates import record_stack_variable_coordinate_projection_8616
from inertia.validation.tail_validation import collect_x86_16_tail_validation_summary
from inertia.validation.tail_validation_fingerprint import _location_fingerprint


def _byte_stores(aggregate, values):
    """Use non-identical entry-SP and BP coordinates for the same two stores."""
    arch = Arch86_16()
    cg = SimpleNamespace(project=SimpleNamespace(arch=arch), next_node_idx=count().__next__,
                         next_ident=str, cstyle_null_cmp=False)
    word = SimTypeShort(False).with_arch(arch)
    byte = SimTypeChar(False).with_arch(arch)
    layout = SimStruct({"first": word, "second": word}, pack=True).with_arch(arch)
    assert isinstance(layout, SimStruct)
    off, size = (-10, 4) if aggregate else (-8, 2)
    variable = SimStackVariable(off, size, base="bp", name="obj")
    base = c.CVariable(variable, variable_type=layout if aggregate else word, codegen=cg)
    record_stack_variable_coordinate_projection_8616(
        cg, variable=variable, cvar=base, bp_offset=off + 2, entry_sp_offset=off, size=size,
    )
    local = c.CVariableField(base, c.CStructField(layout, 2, "second", codegen=cg), codegen=cg) if aggregate else base
    address = c.CUnaryOp("Reference", local, codegen=cg)
    ptr = c.CTypeCast(None, SimTypePointer(byte).with_arch(arch), address, codegen=cg)
    statements = []
    for i, value in enumerate(values):
        lane = c.CIndexedVariable(ptr, c.CConstant(i, word, codegen=cg), codegen=cg)
        statements.append(c.CAssignment(lane, c.CConstant(value, byte, codegen=cg), codegen=cg))
    statements.append(c.CFunctionCall("observe", None, [address], codegen=cg))
    cg.cfunc = SimpleNamespace(addr=0x4010, body=c.CStatements(statements, codegen=cg))
    return cg


@pytest.mark.parametrize("aggregate", [False, True])
def test_indexed_bytes_use_machine_bp_and_access_width(aggregate):
    cg = _byte_stores(aggregate, (1, 2))
    assert [_location_fingerprint(stmt.lhs, cg.project) for stmt in cg.cfunc.body.statements[:2]] == [
        "stack_slot:SS:BP-0x6:size1", "stack_slot:SS:BP-0x5:size1",
    ]


def _values(aggregate, values):
    cg = _byte_stores(aggregate, values)
    return collect_x86_16_tail_validation_summary(cg.project, cg).exposed_stack_values


@pytest.mark.parametrize("mutation", [(3, 2), (1, 4)])
def test_exposed_word_observes_both_projected_byte_values(mutation):
    before = _values(False, (1, 2))
    assert len(before) == 2
    assert before == _values(True, (1, 2))
    assert before != _values(True, mutation)
    assert before != _values(False, mutation)


def test_missing_high_byte_changes_observation():
    assert _values(False, (1, 2)) != _values(True, (1,))


@pytest.mark.parametrize("aggregate", [False, True])
def test_non_byte_index_does_not_reuse_byte_identity(aggregate):
    cg = _byte_stores(aggregate, (1, 2))
    lane = cg.cfunc.body.statements[0].lhs
    lane.variable = lane.variable.expr
    assert _location_fingerprint(lane, cg.project) != "stack_slot:SS:BP-0x6:size1"


def test_pointer_member_is_not_local_stack_storage():
    cg = _byte_stores(True, (1, 2))
    lane = cg.cfunc.body.statements[1].lhs
    lane.variable.expr.operand.var_is_ptr = True
    assert _location_fingerprint(lane, cg.project) != "stack_slot:SS:BP-0x5:size1"


def _captured_store(aggregate: bool, mask: int):
    """Capture a word before its first byte is overwritten, then use the saved high byte."""
    from angr.sim_variable import SimRegisterVariable

    cg = _byte_stores(aggregate, (0, 0))
    statements = cg.cfunc.body.statements
    source = statements[-1].args[0].operand
    word = SimTypeShort(False).with_arch(cg.project.arch)
    reg = SimRegisterVariable(cg.project.arch.registers["ax"][0], 2, name="saved")
    saved = c.CVariable(reg, variable_type=word, codegen=cg)
    value = c.CBinaryOp("And", source, c.CConstant(mask, word, codegen=cg), codegen=cg)
    statements[0].rhs = saved
    statements[1].rhs = c.CBinaryOp("Shr", saved, c.CConstant(8, word, codegen=cg), codegen=cg)
    statements.insert(0, c.CAssignment(saved, value, codegen=cg))
    cg.cfunc.statements = cg.cfunc.body
    return collect_x86_16_tail_validation_summary(cg.project, cg).exposed_stack_values


def test_register_capture_retains_stack_word_identity_in_byte_stores():
    before = _captured_store(False, 0xFFF8)
    assert len(before) == 2
    assert _captured_store(True, 0xFFF8) == before
    assert _captured_store(True, 0xFEF8) != before


@pytest.mark.parametrize("damage", ["indirect", "outside", "negative", "shifted", "pointer", "owner"])
def test_unproven_member_cannot_supply_register_value(damage: str):
    from inertia.validation.tail_validation_fingerprint import _acceptable_validation_expr_rhs_8616

    cg = _byte_stores(True, (0, 0))
    field = cg.cfunc.body.statements[-1].args[0].operand
    if damage == "indirect":
        field.var_is_ptr = True
    elif damage == "owner":
        field.variable.variable_type = SimStruct({"second": SimTypeShort(), "first": SimTypeShort()}, pack=True).with_arch(cg.project.arch)
    elif damage == "shifted":
        field.field.offset = 1
    elif damage == "pointer":
        field.field.struct_type.fields["second"] = SimTypePointer(SimTypeShort()).with_arch(cg.project.arch)
    else:
        field.field.offset = 4 if damage == "outside" else -1
    assert _acceptable_validation_expr_rhs_8616(field) is None


def test_member_rebound_to_target_preserves_word_copy():
    from inertia.validation.tail_validation_fingerprint import _acceptable_validation_expr_rhs_8616

    cg = _byte_stores(True, (0, 0))
    field = cg.cfunc.body.statements[-1].args[0].operand
    field.field.struct_type = SimStruct({"first": SimTypeShort(), "second": SimTypeShort()}, pack=True)
    assert _acceptable_validation_expr_rhs_8616(field) is field
