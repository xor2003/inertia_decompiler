"""Exact byte writes to Alias-owned word storage, including uninitialized words."""

import shutil
import subprocess
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CIndexedVariable,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimStruct, SimTypeChar, SimTypePointer, SimTypeShort, TypeRef
from angr.sim_variable import SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.real_mode_linear import (
    RealModeLinearStackAccess8616,
    stack_cvar_for_stable_ss_linear_access_8616,
)
from inertia.lowering.semantic_cast import CSemanticCast8616
from inertia.lowering.stack_value_projection import (
    StackValueProjectionStatus8616,
    project_stack_value_range_8616,
)
from inertia.lowering.stack_variable_coordinates import (
    record_stack_variable_coordinate_projection_8616,
    stack_variable_coordinate_registry_8616,
)


def _word_owner(*, pointer=False, signed=False):
    arch = Arch86_16()
    codegen = SimpleNamespace(
        cstyle_null_cmp=False, display_vvar_ids=False, const_formats={},
        next_ident=lambda name: name, next_node_idx=lambda: 0,
        project=SimpleNamespace(arch=arch),
    )
    storage = SimStackVariable(-2, 2, base="bp", name="word")
    scalar_type = SimTypeShort(signed)
    type_ = SimTypePointer(scalar_type) if pointer else scalar_type
    value = CVariable(storage, variable_type=type_.with_arch(arch), codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=0x1000, arg_list=[], variables_in_use={storage: value}, unified_local_vars={},
    )
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=storage, cvar=value, bp_offset=-2, entry_sp_offset=-4, size=2,
    )
    return codegen


@pytest.mark.parametrize("offset,initial,expected", [(0, "0x1234", 0x12AB), (1, "0x1234", 0xAB34), (None, None, 0xCDAB)])
@pytest.mark.parametrize("signed", [False, True])
def test_stack_byte_write_compiles_without_reading_other_bytes(tmp_path, offset, initial, expected, signed):
    compiler = shutil.which("gcc")
    assert compiler is not None, "gcc is required for generated-C byte-write verification"
    codegen = _word_owner(signed=signed)
    writes = []
    for lane, byte in ([(0, 0xAB), (1, 0xCD)] if offset is None else [(offset, 0xAB)]):
        target = stack_cvar_for_stable_ss_linear_access_8616(
            codegen, RealModeLinearStackAccess8616(-2 + lane, 1), require_lvalue=True,
        )
        assert isinstance(target, CIndexedVariable)
        rendered = "".join(text for text, _node in target.c_repr_chunks())
        writes.append(f"{rendered} = {byte};")
    name = next(iter(codegen.cfunc.variables_in_use.values())).name
    type_name = "short" if signed else "unsigned short"
    declaration = f"{type_name} {name}" + (f" = {initial}" if initial else "") + ";"
    source = "int main(void) { " + declaration + " ".join(writes) + f" return (unsigned short){name} != {expected}; }}"
    executable = tmp_path / "write"
    compiled = subprocess.run(
        [compiler, "-std=c99", "-Wall", "-Werror", "-O2", "-x", "c", "-", "-o", str(executable)],
        input=source, text=True, capture_output=True, check=False,
    )
    assert compiled.returncode == 0, compiled.stderr + source
    assert subprocess.run([str(executable)], check=False).returncode == 0


def test_partial_stack_pointer_write_does_not_mutate_host_pointer_bytes():
    codegen = _word_owner(pointer=True)
    target = stack_cvar_for_stable_ss_linear_access_8616(
        codegen, RealModeLinearStackAccess8616(-1, 1), require_lvalue=True,
    )
    assert target is None


@pytest.mark.parametrize("offset", [-6, -4, -2])
def test_reused_native_byte_publishes_storage_coordinate(offset):
    """Reusing a native save slot must retain its identity for later consumers."""
    codegen = _word_owner()
    storage = SimStackVariable(offset, 1, base="bp", name=f"local_{-offset:x}")
    value = CVariable(
        storage, variable_type=SimTypeChar(False).with_arch(codegen.project.arch), codegen=codegen,
    )
    codegen.cfunc.variables_in_use = {storage: value}
    # Use an unregistered native surface, as produced before byte lowering.
    codegen._inertia_stack_variable_coordinate_registry_8616 = type(
        stack_variable_coordinate_registry_8616(codegen)
    )()
    target = stack_cvar_for_stable_ss_linear_access_8616(
        codegen, RealModeLinearStackAccess8616(offset, 1), require_lvalue=True,
    )
    assert target is value
    projection = stack_variable_coordinate_registry_8616(codegen).for_variable(storage)
    assert projection is not None
    assert (projection.bp_offset, projection.entry_sp_offset, projection.size) == (offset, offset, 1)


@pytest.mark.parametrize("offset,size", [(-3, 1), (0, 1), (-1, 2)])
def test_stack_write_outside_owner_refuses_without_an_expression(offset, size):
    result = project_stack_value_range_8616(
        _word_owner(), bp_offset=offset, size=size, require_lvalue=True,
    )
    assert result.status is StackValueProjectionStatus8616.NO_OWNER
    assert not result.materialized
    assert result.expression is None


def _object_owner(*, named_type=False):
    """A four-byte BP object of two word fields, registered at machine BP-14."""
    arch = Arch86_16()
    codegen = SimpleNamespace(
        cstyle_null_cmp=False, display_vvar_ids=False, const_formats={},
        next_ident=lambda name: name, next_node_idx=lambda: 0, next_idx=lambda _kind: 0,
        project=SimpleNamespace(arch=arch),
    )
    storage = SimStackVariable(-16, 4, base="bp", name="local_e")
    struct_type = SimStruct(
        {"field_0": SimTypeShort(False), "field_2": SimTypeShort(False)},
        name="inertia_stack_object_4_0w2_2w2", pack=True,
    ).with_arch(arch)
    declaration_type = TypeRef(struct_type.name, struct_type) if named_type else struct_type
    value = CVariable(storage, variable_type=declaration_type, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=0x1000, arg_list=[], variables_in_use={storage: value}, unified_local_vars={},
    )
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=storage, cvar=value, bp_offset=-14, entry_sp_offset=-16, size=4,
    )
    return codegen


@pytest.mark.parametrize("named_type", [False, True], ids=["struct", "type_ref"])
def test_aggregate_word_view_is_the_field_that_holds_it(named_type):
    result = project_stack_value_range_8616(_object_owner(named_type=named_type), bp_offset=-12, size=2)
    result = project_stack_value_range_8616(_object_owner(), bp_offset=-12, size=2)

    assert result.materialized
    assert result.status is StackValueProjectionStatus8616.EXACT_VALUE
    view = result.expression
    assert isinstance(view, CSemanticCast8616)
    assert view.src_type.size == view.dst_type.size == 16
    assert isinstance(view.expr, CVariableField)
    assert view.expr.field.offset == 2
    assert view.expr.var_is_ptr is False


def test_aggregate_byte_view_narrows_the_field_not_the_object():
    result = project_stack_value_range_8616(_object_owner(), bp_offset=-14, size=1)

    assert result.materialized
    assert result.status is StackValueProjectionStatus8616.CONTAINED_VALUE
    operand = getattr(result.expression, "expr", None)
    assert isinstance(operand, CVariableField)
    assert operand.field.offset == 0
    assert result.expression.src_type.size == 16
    assert result.expression.dst_type.size == 8


def test_aggregate_byte_write_targets_the_field_bytes():
    result = project_stack_value_range_8616(
        _object_owner(), bp_offset=-13, size=1, require_lvalue=True,
    )

    assert result.materialized
    assert result.status is StackValueProjectionStatus8616.CONTAINED_VALUE
    target = result.expression
    assert isinstance(target, CIndexedVariable)
    assert target.index.value == 1
    base = target.variable
    assert isinstance(base, CSemanticCast8616)
    reference = base.expr
    assert isinstance(reference, CUnaryOp) and reference.op == "Reference"
    assert isinstance(reference.operand, CVariableField)
    assert reference.operand.field.offset == 0
    rendered = "".join(text for text, _node in target.c_repr_chunks())
    assert rendered == "((unsigned char *)&local_e.field_0)[1]"


def test_aggregate_view_across_two_fields_refuses():
    result = project_stack_value_range_8616(_object_owner(), bp_offset=-13, size=2)

    assert not result.materialized
    assert result.status is StackValueProjectionStatus8616.NO_MEMBER_FIELD
    assert result.expression is None
    assert result.owner is not None
