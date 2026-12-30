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
