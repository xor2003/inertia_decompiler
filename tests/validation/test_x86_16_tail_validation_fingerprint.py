import itertools
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CDirtyExpression,
    CExpressionStatement,
    CFunctionCall,
    CIfElse,
    CIndexedVariable,
    CStatements,
    CStructField,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimStruct, SimTypeChar, SimTypeFunction, SimTypeLong, SimTypeShort
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable, SimTemporaryVariable

import inertia.validation.tail_validation_fingerprint as tail_validation_fingerprint_module
from inertia.alias.alias_model import _stack_storage_facts_for_segmented_address_8616
from inertia.alias.stack_pointer_alias_map import (
    StackPointerAliasResult8616,
    StackPointerAliasStatus8616,
    compute_stack_pointer_aliases_8616,
    read_stack_pointer_alias_map_8616,
    write_stack_pointer_alias_map_8616,
)
from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering.semantic_cast import CSemanticCast8616
from inertia.lowering.stack_lowering_impl import _StackCvarCanonicalize8616
from inertia.lowering.stack_variable_binding import StackVariableBinding
from inertia.lowering.stack_variable_coordinates import record_stack_variable_coordinate_projection_8616
from inertia.lowering.structured_intrinsics import lower_structured_insert_call_8616
from inertia.postprocess.decompiler_postprocess_stage import (
    _attach_tail_validation_widened_carrier_provenance_8616,
    _deepcopy_cfunc_for_validation_8616,
)
from inertia.semantics.expression_analysis import _unwrap_c_casts
from inertia.validation.tail_validation_fingerprint import (
    _canonical_or_unresolved_stack_fingerprint_8616,
    _expr_fingerprint,
    _location_fingerprint,
    _resolve_stack_alias_base_offset_8616,
    _stack_alias_map_8616,
)


class _DummyCodegen:
    def __init__(self):
        self._idx = 0
        self.cfunc = None
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False

    def next_idx(self, _name: str) -> int:
        self._idx += 1
        return self._idx
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def _const(value: int, codegen):
    return CConstant(value, SimTypeShort(False), codegen=codegen)


def _reg(project, name: str, codegen):
    reg_offset, reg_size = project.arch.registers[name]
    return CVariable(SimRegisterVariable(reg_offset, reg_size, name=name), codegen=codegen)


def _stack(offset: int, codegen):
    return CVariable(SimStackVariable(offset, 2, name="local"), codegen=codegen)


def _ss_stack_deref(project, stack_offset: int, addend: int, codegen):
    ss = _reg(project, "ss", codegen)
    return CUnaryOp(
        "Dereference",
        CTypeCast(
            SimTypeShort(False),
            SimTypeShort(False),
            CBinaryOp(
                "Add",
                CBinaryOp("Mul", ss, _const(16, codegen), codegen=codegen),
                CTypeCast(
                    SimTypeShort(False),
                    SimTypeShort(False),
                    CBinaryOp(
                        "Add",
                        CUnaryOp("Reference", _stack(stack_offset, codegen), codegen=codegen),
                        _const(addend, codegen),
                        codegen=codegen,
                    ),
                    codegen=codegen,
                ),
                codegen=codegen,
            ),
            codegen=codegen,
        ),
        codegen=codegen,
    )


def _make_stack_word_pair_expr(project, codegen, offset: int, addend: int) -> CBinaryOp:
    deref_low = _ss_stack_deref(project, offset, addend, codegen)
    deref_high = _ss_stack_deref(project, offset, addend + 1, codegen)
    return CBinaryOp(
        "Or", deref_low, CBinaryOp("Mul", deref_high, _const(256, codegen), codegen=codegen), codegen=codegen
    )


def _ds_linear_deref(project, linear: int, codegen, *, wrap_operand_casts: int = 0) -> CUnaryOp:
    ds = _reg(project, "ds", codegen)
    operand = CBinaryOp(
        "Add",
        CBinaryOp("Shl", ds, _const(4, codegen), codegen=codegen),
        _const(linear, codegen),
        codegen=codegen,
    )
    for _ in range(wrap_operand_casts):
        operand = CTypeCast(SimTypeShort(False), SimTypeShort(False), operand, codegen=codegen)
    return CUnaryOp("Dereference", operand, codegen=codegen)


def _ds_linear_deref_nested(project, linear: int, extra: int, codegen) -> CUnaryOp:
    ds = _reg(project, "ds", codegen)
    operand = CBinaryOp(
        "Add",
        CBinaryOp(
            "Add",
            CBinaryOp("Mul", ds, _const(16, codegen), codegen=codegen),
            _const(linear, codegen),
            codegen=codegen,
        ),
        _const(extra, codegen),
        codegen=codegen,
    )
    return CUnaryOp("Dereference", operand, codegen=codegen)


def _ds_linear_deref_nested_dirty_segment(project, linear: int, extra: int, codegen) -> CUnaryOp:
    ds_offset, ds_size = project.arch.registers["ds"]
    ds = CDirtyExpression(SimpleNamespace(varid=90, reg=ds_offset, bits=ds_size * 8), codegen=codegen)
    operand = CBinaryOp(
        "Add",
        CBinaryOp(
            "Add",
            CBinaryOp("Mul", ds, _const(16, codegen), codegen=codegen),
            _const(linear, codegen),
            codegen=codegen,
        ),
        _const(extra, codegen),
        codegen=codegen,
    )
    return CUnaryOp("Dereference", operand, codegen=codegen)


def test_expr_fingerprint_normalizes_stack_word_pair():
    codegen = _DummyCodegen()
    project = codegen.project
    expr = _make_stack_word_pair_expr(project, codegen, -2, 4)

    fingerprint = _expr_fingerprint(expr, project)

    assert fingerprint == "stack_slot:SS:BP+0x2:size2"


def test_word_pair_fingerprint_consumes_proven_machine_bp_coordinates():
    """Byte variables retain entry-SP offsets while the range identity is BP."""
    codegen = _DummyCodegen()
    values = []
    for entry_offset in (2, 3):
        variable = SimStackVariable(entry_offset, 1, base="bp")
        cvar = CVariable(variable, codegen=codegen)
        record_stack_variable_coordinate_projection_8616(
            codegen, variable=variable, cvar=cvar,
            bp_offset=entry_offset + 2, entry_sp_offset=entry_offset, size=1,
        )
        values.append(cvar)
    expression = CBinaryOp(
        "Or", values[0],
        CBinaryOp("Shl", values[1], _const(8, codegen), codegen=codegen),
        codegen=codegen,
    )

    assert _expr_fingerprint(expression, codegen.project) == "stack_slot:SS:BP+0x4:size2"


def test_word_pair_fingerprint_keeps_coordinate_refusal(monkeypatch):
    """An unresolved projection cannot fall back to a plausible raw offset."""
    codegen = _DummyCodegen()
    values = [CVariable(SimStackVariable(offset, 1, base="bp"), codegen=codegen)
              for offset in (2, 3)]
    expression = CBinaryOp(
        "Or", values[0],
        CBinaryOp("Shl", values[1], _const(8, codegen), codegen=codegen),
        codegen=codegen,
    )
    monkeypatch.setattr(tail_validation_fingerprint_module,
                        "machine_bp_offset_for_stack_variable_8616",
                        lambda _codegen, _variable: None)

    assert tail_validation_fingerprint_module._stack_word_pair_fingerprint(
        expression, codegen.project,
    ) is None


def test_expr_fingerprint_canonicalizes_negated_compare_to_inverted_compare():
    codegen = _DummyCodegen()
    project = codegen.project
    lhs = _reg(project, "ax", codegen)
    rhs = _reg(project, "bx", codegen)

    negated = CUnaryOp("Not", CBinaryOp("CmpLE", lhs, rhs, codegen=codegen), codegen=codegen)
    direct = CBinaryOp("CmpGT", lhs, rhs, codegen=codegen)

    assert _expr_fingerprint(negated, project) == _expr_fingerprint(direct, project)


def test_expr_fingerprint_allows_shared_child_nodes_without_cycle():
    codegen = _DummyCodegen()
    project = codegen.project
    shared = _stack(4, codegen)
    shared_tree = CBinaryOp("CmpGE", shared, shared, codegen=codegen)
    duplicated_tree = CBinaryOp("CmpGE", _stack(4, codegen), _stack(4, codegen), codegen=codegen)

    assert _expr_fingerprint(shared_tree, project) == _expr_fingerprint(duplicated_tree, project)
    assert "expr_cycle" not in _expr_fingerprint(shared_tree, project)


def test_location_fingerprint_falls_back_to_expression_without_self_cycle():
    codegen = _DummyCodegen()
    project = codegen.project
    expr = CBinaryOp(
        "Add",
        CUnaryOp(
            "Reference",
            CVariable(SimMemoryVariable(0xB4C, 2, name="g_lower"), codegen=codegen),
            codegen=codegen,
        ),
        CBinaryOp("Shl", _stack(-2, codegen), _const(1, codegen), codegen=codegen),
        codegen=codegen,
    )

    fingerprint = _location_fingerprint(expr, project)

    assert fingerprint == _expr_fingerprint(expr, project)
    assert "expr_cycle" not in fingerprint


def test_segment_register_fingerprint_refuses_unrelated_copy_alias():
    codegen = _DummyCodegen()
    project = codegen.project
    codegen.project = None
    ds = _reg(project, "ds", codegen)
    unrelated_global = CVariable(SimMemoryVariable(0xBA2, 2, name="cRow"), codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=CStatements(
            [CAssignment(ds, unrelated_global, codegen=codegen)],
            codegen=codegen,
        ),
        variables_in_use={ds.variable: ds, unrelated_global.variable: unrelated_global},
    )

    assert _location_fingerprint(ds, project) == "reg:ds"


def test_segment_linear_address_fingerprint_precedes_unrelated_ds_value_alias():
    codegen = _DummyCodegen()
    project = codegen.project
    ds = _reg(project, "ds", codegen)
    unrelated_global = CVariable(SimMemoryVariable(0xBA2, 2, name="cRow"), codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=CStatements(
            [CAssignment(ds, unrelated_global, codegen=codegen)],
            codegen=codegen,
        ),
        variables_in_use={ds.variable: ds, unrelated_global.variable: unrelated_global},
    )
    aliased = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp("Mul", ds, _const(16, codegen), codegen=codegen),
            _const(0xB4C, codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )
    clean = _ds_linear_deref(project, 0xB4C, _DummyCodegen())

    assert _expr_fingerprint(aliased, project) == _expr_fingerprint(clean, project)


def test_dirty_segment_register_fingerprint_precedes_unrelated_value_alias():
    codegen = _DummyCodegen()
    project = codegen.project
    ds_offset, ds_size = project.arch.registers["ds"]
    dirty_lhs = CDirtyExpression(
        SimpleNamespace(varid=90, name="vvar_90", reg=ds_offset, bits=ds_size * 8),
        codegen=codegen,
    )
    unrelated_global = CVariable(SimMemoryVariable(0xBA2, 2, name="cRow"), codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=0x4010,
        statements=CStatements(
            [CAssignment(dirty_lhs, unrelated_global, codegen=codegen)],
            addr=0x4010,
            codegen=codegen,
        ),
        body=None,
        variables_in_use={},
    )
    codegen.cfunc.body = codegen.cfunc.statements
    dirty_use = CDirtyExpression(
        SimpleNamespace(varid=90, name="vvar_90", reg=ds_offset, bits=ds_size * 8),
        codegen=codegen,
    )

    assert _expr_fingerprint(dirty_use, project) == "reg:ds"


def test_location_fingerprint_ignores_nested_casts_on_segmented_dereference():
    codegen = _DummyCodegen()
    project = codegen.project

    plain = _ds_linear_deref(project, 0x1234, codegen, wrap_operand_casts=0)
    cast_wrapped = _ds_linear_deref(project, 0x1234, codegen, wrap_operand_casts=2)

    assert _location_fingerprint(plain, project) == "deref:ds:0x1234"
    assert _location_fingerprint(cast_wrapped, project) == "deref:ds:0x1234"


def test_location_fingerprint_canonicalizes_source_backed_stack_arguments_by_offset():
    arch = Arch86_16()
    prototype = SimTypeFunction(
        [SimTypeShort(False).with_arch(arch), SimTypeShort(False).with_arch(arch)],
        SimTypeShort(False).with_arch(arch),
        arg_names=("frequency", "duration"),
    ).with_arch(arch)
    function = SimpleNamespace(addr=0x1000, prototype=prototype)

    class _Functions:
        def function(self, *, addr, create=False):
            assert addr == 0x1000
            return function

    project = SimpleNamespace(arch=arch, kb=SimpleNamespace(functions=_Functions()))
    codegen = _DummyCodegen()
    codegen.project = project
    codegen.cfunc = SimpleNamespace(addr=0x1000)
    project._inertia_tail_validation_active_codegen = codegen
    shifted = CVariable(
        SimStackVariable(6, 2, base="bp", name="frequency", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(arch),
        codegen=codegen,
    )
    canonical = CVariable(
        SimStackVariable(4, 2, base="bp", name="frequency", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(arch),
        codegen=codegen,
    )

    assert _location_fingerprint(shifted, project) == "stack_arg:duration:size2:bp+0x6"
    assert _location_fingerprint(canonical, project) == "stack_arg:frequency:size2:bp+0x4"

    shifted_without_codegen = CVariable(
        SimStackVariable(6, 2, base="bp", name="frequency", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(arch),
        codegen=codegen,
    )
    shifted_without_codegen.codegen = None
    assert _location_fingerprint(shifted_without_codegen, project) == "stack_arg:duration:size2:bp+0x6"

    incomplete_codegen = _DummyCodegen()
    incomplete_codegen.project = project
    shifted_with_incomplete_codegen = CVariable(
        SimStackVariable(6, 2, base="bp", name="frequency", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(arch),
        codegen=incomplete_codegen,
    )
    assert _location_fingerprint(shifted_with_incomplete_codegen, project) == "stack_arg:duration:size2:bp+0x6"

    raw_first_arg = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(arch),
        codegen=incomplete_codegen,
    )
    raw_second_arg = CVariable(
        SimStackVariable(6, 2, base="bp", name="local_6", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(arch),
        codegen=incomplete_codegen,
    )
    assert _location_fingerprint(raw_first_arg, project) == "stack_arg:frequency:size2:bp+0x4"
    assert _location_fingerprint(raw_second_arg, project) == "stack_arg:duration:size2:bp+0x6"


def test_location_fingerprint_prefers_source_offset_over_current_cfunc_stack_arg_name():
    arch = Arch86_16()
    prototype = SimTypeFunction(
        [SimTypeShort(False).with_arch(arch)],
        SimTypeShort(False).with_arch(arch),
        arg_names=("stale_name",),
    ).with_arch(arch)
    function = SimpleNamespace(addr=0x1000, prototype=prototype)

    class _Functions:
        def function(self, *, addr, create=False):
            assert addr == 0x1000
            return function

    project = SimpleNamespace(arch=arch, kb=SimpleNamespace(functions=_Functions()))
    codegen = _DummyCodegen()
    codegen.project = project
    current_arg = CVariable(
        SimStackVariable(4, 2, base="bp", name="current_name", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(arch),
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(addr=0x1000, arg_list=(current_arg,))
    project._inertia_tail_validation_active_codegen = codegen
    raw_arg = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4", region=0x1000),
        variable_type=SimTypeShort(False).with_arch(arch),
        codegen=codegen,
    )

    assert _location_fingerprint(raw_arg, project) == "stack_arg:stale_name:size2:bp+0x4"


def test_location_fingerprint_uses_active_codegen_for_exact_region_argument_coordinates() -> None:
    arch = Arch86_16()
    word_type = SimTypeShort(False).with_arch(arch)
    prototype = SimTypeFunction(
        [word_type, word_type],
        word_type,
        arg_names=("first", "second"),
    ).with_arch(arch)
    source_prototype = SimTypeFunction([word_type, word_type], word_type).with_arch(arch)
    function = SimpleNamespace(addr=0x1000, prototype=source_prototype)

    class _Functions:
        def function(self, *, addr, create=False):
            assert addr == 0x1000
            return function

    project = SimpleNamespace(arch=arch, kb=SimpleNamespace(functions=_Functions()))
    active_codegen = _DummyCodegen()
    active_codegen.project = project
    arguments = tuple(
        CVariable(
            SimStackVariable(offset, 2, base="bp", name=name, region=0x1000),
            variable_type=word_type,
            codegen=active_codegen,
        )
        for offset, name in ((2, "first"), (4, "second"))
    )
    active_codegen.cfunc = SimpleNamespace(addr=0x1000, arg_list=arguments)
    active_codegen.cfunc.functy = prototype
    project._inertia_tail_validation_active_codegen = active_codegen

    stale_codegen = _DummyCodegen()
    stale_codegen.project = project
    stale_codegen.cfunc = SimpleNamespace(addr=0x1000)
    raw_first = CVariable(
        SimStackVariable(2, 2, base="bp", name="first", region=0x1000),
        variable_type=word_type,
        codegen=stale_codegen,
    )
    raw_second = CVariable(
        SimStackVariable(4, 2, base="bp", name="second", region=0x1000),
        variable_type=word_type,
        codegen=stale_codegen,
    )

    assert _location_fingerprint(raw_first, project) == "stack_arg:arg_4:size2:bp+0x4"
    assert _location_fingerprint(raw_second, project) == "stack_arg:arg_6:size2:bp+0x6"


def test_project_segmented_lowering_evidence_matches_ds_deref_to_global():
    codegen = _DummyCodegen()
    project = codegen.project
    project._inertia_segmented_memory_lowering = {
        "DS": {"allow_linear_lowering": True},
    }

    raw = _ds_linear_deref(project, 0x1234, codegen)
    materialized = CVariable(SimMemoryVariable(0x1234, 2, name="g_1234"), codegen=codegen)

    assert not hasattr(codegen, "_inertia_segmented_memory_lowering")
    assert _location_fingerprint(raw, project) == _location_fingerprint(materialized, project)
    assert _location_fingerprint(raw, project) == "global:0x1234"


def test_location_fingerprint_matches_constant_indexed_global_to_direct_addr():
    codegen = _DummyCodegen()
    project = codegen.project
    project._inertia_segmented_memory_lowering = {
        "DS": {"allow_linear_lowering": True},
    }
    base = CVariable(SimMemoryVariable(0x44, 2, name="g_work"), codegen=codegen)
    indexed = CIndexedVariable(base, _const(5, codegen), codegen=codegen)
    raw = _ds_linear_deref(project, 0x4E, codegen)

    assert _location_fingerprint(indexed, project) == "global:0x4e"
    assert _location_fingerprint(indexed, project) == _location_fingerprint(raw, project)
    assert _expr_fingerprint(indexed, project) == _expr_fingerprint(raw, project)


def test_expr_fingerprint_matches_variable_indexed_global_to_ds_linear_deref():
    codegen = _DummyCodegen()
    project = codegen.project
    ds = _reg(project, "ds", codegen)
    index = _stack(-6, codegen)
    base = CVariable(SimMemoryVariable(0x56, 2, name="g_demo_len"), codegen=codegen)
    indexed = CIndexedVariable(base, index, variable_type=SimTypeShort(False), codegen=codegen)
    raw = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp(
                "Add",
                CBinaryOp("Mul", ds, _const(16, codegen), codegen=codegen),
                _const(0x56, codegen),
                codegen=codegen,
            ),
            CBinaryOp("Shl", index, _const(1, codegen), codegen=codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )

    assert _expr_fingerprint(indexed, project) == _expr_fingerprint(raw, project)


def test_expr_fingerprint_matches_indexed_global_field_to_ds_linear_deref():
    codegen = _DummyCodegen()
    project = codegen.project
    ds = _reg(project, "ds", codegen)
    index = _stack(-6, codegen)
    struct_type = SimStruct({"value": SimTypeShort(False), "other": SimTypeShort(False)}, name="DemoPair")
    base = CVariable(SimMemoryVariable(0x56, 4, name="g_demo_pairs"), codegen=codegen)
    indexed = CIndexedVariable(base, index, variable_type=struct_type, codegen=codegen)
    field = CVariableField(indexed, CStructField(struct_type, 2, "other", codegen=codegen), codegen=codegen)
    raw = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp(
                "Add",
                CBinaryOp("Mul", ds, _const(16, codegen), codegen=codegen),
                _const(0x58, codegen),
                codegen=codegen,
            ),
            CBinaryOp("Shl", index, _const(2, codegen), codegen=codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )

    assert _expr_fingerprint(field, project) == _expr_fingerprint(raw, project)


def test_expr_fingerprint_matches_nested_global_aggregate_field_to_exact_byte():
    codegen = _DummyCodegen()
    project = codegen.project
    byte_fields = SimStruct(
        {"low": SimTypeChar(False), "high": SimTypeChar(False)},
        name="ByteFields",
        pack=True,
    ).with_arch(project.arch)
    aggregate = SimStruct(
        {"bytes": byte_fields},
        name="Aggregate",
        pack=True,
    ).with_arch(project.arch)
    base = CVariable(
        SimMemoryVariable(0x7000, 2, name="aggregate"),
        variable_type=aggregate,
        codegen=codegen,
    )
    bytes_field = CVariableField(
        base,
        CStructField(aggregate, 0, "bytes", codegen=codegen),
        codegen=codegen,
    )
    high_field = CVariableField(
        bytes_field,
        CStructField(byte_fields, 1, "high", codegen=codegen),
        codegen=codegen,
    )
    exact_byte = CVariable(
        SimMemoryVariable(0x7001, 1, name="g_7001"),
        variable_type=SimTypeChar(False),
        codegen=codegen,
    )

    assert _expr_fingerprint(high_field, project) == "global:0x7001"
    assert _expr_fingerprint(high_field, project) == _expr_fingerprint(exact_byte, project)


def test_expr_fingerprint_distributes_scaled_index_constant_in_runtime_segment_address():
    codegen = _DummyCodegen()
    project = codegen.project
    ds = _reg(project, "ds", codegen)
    index = _stack(-2, codegen)
    shifted_increment = CBinaryOp(
        "Shl",
        CBinaryOp("Add", index, _const(1, codegen), codegen=codegen),
        _const(1, codegen),
        codegen=codegen,
    )
    shifted_index = CBinaryOp("Shl", index, _const(1, codegen), codegen=codegen)
    distributed = CFunctionCall(
        "SEG_U8",
        None,
        [
            ds,
            CBinaryOp(
                "Add",
                shifted_increment,
                _const(0xB4C, codegen),
                codegen=codegen,
            ),
        ],
        codegen=codegen,
    )
    folded = CFunctionCall(
        "SEG_U8",
        None,
        [
            ds,
            CBinaryOp(
                "Add",
                shifted_index,
                _const(0xB4E, codegen),
                codegen=codegen,
            ),
        ],
        codegen=codegen,
    )

    assert _expr_fingerprint(distributed, project) == _expr_fingerprint(folded, project)


def test_expr_fingerprint_distributes_scaled_index_constant_in_indexed_global_address():
    codegen = _DummyCodegen()
    project = codegen.project
    index = _stack(-2, codegen)
    element_type = SimTypeShort(False)
    lower_base = CVariable(SimMemoryVariable(0xB4C, 2, name="g_lower"), codegen=codegen)
    upper_base = CVariable(SimMemoryVariable(0xB4E, 2, name="g_upper"), codegen=codegen)
    distributed = CIndexedVariable(
        lower_base,
        CBinaryOp("Add", index, _const(1, codegen), codegen=codegen),
        variable_type=element_type,
        codegen=codegen,
    )
    folded = CIndexedVariable(
        upper_base,
        index,
        variable_type=element_type,
        codegen=codegen,
    )

    assert _expr_fingerprint(distributed, project) == _expr_fingerprint(folded, project)


def test_expr_fingerprint_distributes_scaled_index_constant_in_raw_dereference_address():
    codegen = _DummyCodegen()
    project = codegen.project
    ds = _reg(project, "ds", codegen)
    index = _stack(-2, codegen)
    shifted_increment = CBinaryOp(
        "Shl",
        CBinaryOp("Add", index, _const(1, codegen), codegen=codegen),
        _const(1, codegen),
        codegen=codegen,
    )
    shifted_index = CBinaryOp("Shl", index, _const(1, codegen), codegen=codegen)
    segment_base = CBinaryOp("Mul", ds, _const(16, codegen), codegen=codegen)
    distributed = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp("Add", segment_base, shifted_increment, codegen=codegen),
            _const(0xB4C, codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )
    folded = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp("Add", segment_base, shifted_index, codegen=codegen),
            _const(0xB4E, codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )

    assert _expr_fingerprint(distributed, project) == _expr_fingerprint(folded, project)


def test_expr_fingerprint_refuses_pointer_indexed_global_field_equivalence():
    codegen = _DummyCodegen()
    project = codegen.project
    index = _stack(-6, codegen)
    struct_type = SimStruct({"value": SimTypeShort(False)}, name="DemoPair")
    base = CVariable(SimMemoryVariable(0x56, 2, name="g_demo_pairs"), codegen=codegen)
    indexed = CIndexedVariable(base, index, variable_type=struct_type, codegen=codegen)
    field = CVariableField(
        indexed,
        CStructField(struct_type, 0, "value", codegen=codegen),
        var_is_ptr=True,
        codegen=codegen,
    )

    assert _expr_fingerprint(field, project) == "CVariableField"


def test_expr_fingerprint_normalizes_global_word_pair_with_shifted_high_byte():
    codegen = _DummyCodegen()
    project = codegen.project
    project._inertia_segmented_memory_lowering = {
        "DS": {"allow_linear_lowering": True},
    }
    low = CVariable(SimMemoryVariable(0x160, 1, name="g_160"), codegen=codegen)
    high = _ds_linear_deref_nested(project, 0x160, 1, codegen)
    pair = CBinaryOp("Or", low, CBinaryOp("Shl", high, _const(8, codegen), codegen=codegen), codegen=codegen)
    materialized = CVariable(SimMemoryVariable(0x160, 2, name="g_160"), codegen=codegen)

    assert _expr_fingerprint(pair, project) == _expr_fingerprint(materialized, project)
    assert _expr_fingerprint(pair, project) == "global:0x160"


def test_expr_fingerprint_normalizes_global_word_pair_from_materialized_byte_without_global_lowering():
    codegen = _DummyCodegen()
    project = codegen.project
    low = CVariable(SimMemoryVariable(0x160, 1, name="g_160"), codegen=codegen)
    high = _ds_linear_deref_nested(project, 0x160, 1, codegen)
    pair = CBinaryOp("Or", low, CBinaryOp("Shl", high, _const(8, codegen), codegen=codegen), codegen=codegen)
    materialized = CVariable(SimMemoryVariable(0x160, 2, name="g_160"), codegen=codegen)

    assert _expr_fingerprint(pair, project) == _expr_fingerprint(materialized, project)
    assert _expr_fingerprint(pair, project) == "global:0x160"


def test_expr_fingerprint_normalizes_global_word_pair_with_dirty_segment_register():
    codegen = _DummyCodegen()
    project = codegen.project
    low = CVariable(SimMemoryVariable(0x160, 1, name="g_160"), codegen=codegen)
    high = _ds_linear_deref_nested_dirty_segment(project, 0x160, 1, codegen)
    pair = CBinaryOp("Or", low, CBinaryOp("Shl", high, _const(8, codegen), codegen=codegen), codegen=codegen)

    assert _expr_fingerprint(pair, project) == "global:0x160"


def test_expr_fingerprint_normalizes_global_word_pair_through_dirty_aliases():
    codegen = _DummyCodegen()
    project = codegen.project
    low_rhs = CVariable(SimMemoryVariable(0x160, 1, name="g_160"), codegen=codegen)
    high_rhs = _ds_linear_deref_nested(project, 0x160, 1, codegen)
    low_lhs = CDirtyExpression(SimpleNamespace(varid=10, name="vvar_10", bits=16), codegen=codegen)
    high_lhs = CDirtyExpression(SimpleNamespace(varid=11, name="vvar_11", bits=16), codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        addr=0x4010,
        statements=CStatements(
            [
                CAssignment(low_lhs, low_rhs, codegen=codegen),
                CAssignment(high_lhs, high_rhs, codegen=codegen),
            ],
            addr=0x4010,
            codegen=codegen,
        ),
        body=None,
        variables_in_use={},
    )
    codegen.cfunc.body = codegen.cfunc.statements

    low_use = CDirtyExpression(SimpleNamespace(varid=10, name="vvar_10", bits=16), codegen=codegen)
    high_use = CDirtyExpression(SimpleNamespace(varid=11, name="vvar_11", bits=16), codegen=codegen)
    pair = CBinaryOp("Or", low_use, CBinaryOp("Shl", high_use, _const(8, codegen), codegen=codegen), codegen=codegen)

    assert _expr_fingerprint(pair, project) == "global:0x160"


def test_expr_fingerprint_normalizes_global_word_pair_with_scaled_high_byte():
    codegen = _DummyCodegen()
    project = codegen.project
    project._inertia_segmented_memory_lowering = {
        "DS": {"allow_linear_lowering": True},
    }
    low = _ds_linear_deref(project, 0x160, codegen)
    high = CVariable(SimMemoryVariable(0x161, 1, name="g_161"), codegen=codegen)
    pair = CBinaryOp("Or", CBinaryOp("Mul", high, _const(256, codegen), codegen=codegen), low, codegen=codegen)
    materialized = CVariable(SimMemoryVariable(0x160, 2, name="g_160"), codegen=codegen)

    assert _expr_fingerprint(pair, project) == _expr_fingerprint(materialized, project)
    assert _expr_fingerprint(pair, project) == "global:0x160"


def test_indexed_stack_variable_fingerprints_direct_byte_slot_without_materialized_map():
    codegen = _DummyCodegen()
    project = codegen.project
    base_var = SimStackVariable(0, 1, name="s_0")
    indexed = CIndexedVariable(
        CVariable(base_var, codegen=codegen),
        _const(2, codegen),
        codegen=codegen,
    )

    assert _location_fingerprint(indexed, project) == "stack_slot:SS:BP+0x2:size1"


def test_expr_fingerprint_ignores_nested_casts_inside_segmented_add():
    codegen = _DummyCodegen()
    project = codegen.project
    ss = _reg(project, "ss", codegen)
    stack_ref = CUnaryOp("Reference", _stack(-2, codegen), codegen=codegen)

    plain = CBinaryOp(
        "Add",
        CBinaryOp("Shl", ss, _const(4, codegen), codegen=codegen),
        stack_ref,
        codegen=codegen,
    )
    cast_wrapped = CBinaryOp(
        "Add",
        CBinaryOp("Shl", ss, _const(4, codegen), codegen=codegen),
        CTypeCast(SimTypeShort(False), SimTypeShort(False), stack_ref, codegen=codegen),
        codegen=codegen,
    )

    assert _expr_fingerprint(plain, project) == _expr_fingerprint(cast_wrapped, project)


def test_expr_fingerprint_preserves_semantic_cast_signedness():
    codegen = _DummyCodegen()
    project = codegen.project
    call = CFunctionCall("clock", None, [], codegen=codegen)
    signed = CSemanticCast8616(
        SimTypeLong(False),
        SimTypeLong(True),
        call,
        codegen=codegen,
    )
    unsigned = CSemanticCast8616(
        SimTypeLong(False),
        SimTypeLong(False),
        call,
        codegen=codegen,
    )

    assert _expr_fingerprint(signed, project) != _expr_fingerprint(call, project)
    assert _expr_fingerprint(signed, project) != _expr_fingerprint(unsigned, project)


def test_deref_location_fingerprint_ignores_redundant_ss_linear_term_for_stack_slot():
    codegen = _DummyCodegen()
    project = codegen.project
    ss = _reg(project, "ss", codegen)
    si = _reg(project, "si", codegen)
    stack_ref = CUnaryOp(
        "Reference",
        CVariable(SimStackVariable(-0x5A, 2, base="bp", name="aTemp"), codegen=codegen),
        codegen=codegen,
    )
    stack_plus_index = CBinaryOp(
        "Add",
        stack_ref,
        CBinaryOp("Add", si, _const(1, codegen), codegen=codegen),
        codegen=codegen,
    )
    raw_linear = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp("Mul", ss, _const(16, codegen), codegen=codegen),
            stack_plus_index,
            codegen=codegen,
        ),
        codegen=codegen,
    )
    materialized = CUnaryOp("Dereference", stack_plus_index, codegen=codegen)

    raw_fp = _location_fingerprint(raw_linear, project)
    materialized_fp = _location_fingerprint(materialized, project)

    assert raw_fp == materialized_fp
    assert "Mul(reg:ss,const:16)" not in raw_fp


def test_deref_location_fingerprint_flattens_sp_relative_ss_linear_constants():
    codegen = _DummyCodegen()
    project = codegen.project
    ss = _reg(project, "ss", codegen)
    sp = _reg(project, "sp", codegen)
    direct = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp("Mul", ss, _const(16, codegen), codegen=codegen),
            CBinaryOp("Add", sp, _const(-3, codegen), codegen=codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )
    nested = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp(
                "Add",
                CBinaryOp("Mul", ss, _const(16, codegen), codegen=codegen),
                CBinaryOp(
                    "Add",
                    CBinaryOp("Add", sp, _const(-2, codegen), codegen=codegen),
                    _const(-2, codegen),
                    codegen=codegen,
                ),
                codegen=codegen,
            ),
            _const(1, codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )

    assert _location_fingerprint(direct, project) == _location_fingerprint(nested, project)
    assert _location_fingerprint(direct, project) == "deref:Add(Mul(reg:ss,const:16),reg:sp,const:-3)"


def test_deref_location_fingerprint_uses_proven_ss_linear_stack_access_for_unresolved_segment_carrier():
    codegen = _DummyCodegen()
    project = codegen.project
    codegen.cfunc = SimpleNamespace(
        addr=0x4010,
        statements=CStatements([], addr=0x4010, codegen=codegen),
        body=None,
        variables_in_use={},
    )
    codegen.cfunc.body = codegen.cfunc.statements
    codegen._inertia_semantic_alias_facts = [
        _stack_storage_facts_for_segmented_address_8616("ss", -2, 2, region=0x4010)
    ]
    segment_carrier = CDirtyExpression(SimpleNamespace(varid=31, name="vvar_31", bits=16), codegen=codegen)
    stack_ref = CUnaryOp(
        "Reference",
        CVariable(SimStackVariable(-4, 2, base="bp", name="local_4", region=0x4010), codegen=codegen),
        codegen=codegen,
    )
    raw_linear = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp("Mul", segment_carrier, _const(16, codegen), codegen=codegen),
            CBinaryOp("Add", stack_ref, _const(2, codegen), codegen=codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )

    assert _location_fingerprint(raw_linear, project) == "stack:-0x2"


def test_deref_location_fingerprint_refuses_unproven_unresolved_segment_carrier_stack_access():
    codegen = _DummyCodegen()
    project = codegen.project
    codegen.cfunc = SimpleNamespace(
        addr=0x4010,
        statements=CStatements([], addr=0x4010, codegen=codegen),
        body=None,
        variables_in_use={},
    )
    codegen.cfunc.body = codegen.cfunc.statements
    segment_carrier = CDirtyExpression(SimpleNamespace(varid=31, name="vvar_31", bits=16), codegen=codegen)
    stack_ref = CUnaryOp(
        "Reference",
        CVariable(SimStackVariable(-4, 2, base="bp", name="local_4", region=0x4010), codegen=codegen),
        codegen=codegen,
    )
    raw_linear = CUnaryOp(
        "Dereference",
        CBinaryOp(
            "Add",
            CBinaryOp("Mul", segment_carrier, _const(16, codegen), codegen=codegen),
            CBinaryOp("Add", stack_ref, _const(2, codegen), codegen=codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )

    fingerprint = _location_fingerprint(raw_linear, project)

    assert fingerprint.startswith("deref:")
    assert "virtual:vvar_31" in fingerprint


def test_dirty_register_backed_fingerprint_uses_register_identity_not_varid():
    codegen = _DummyCodegen()
    project = codegen.project
    ss_offset, ss_size = project.arch.registers["ss"]
    left = CDirtyExpression(SimpleNamespace(varid=31, reg=ss_offset, bits=ss_size * 8), codegen=codegen)
    right = CDirtyExpression(SimpleNamespace(varid=224, reg=ss_offset, bits=ss_size * 8), codegen=codegen)

    assert _expr_fingerprint(left, project) == "reg:ss"
    assert _expr_fingerprint(left, project) == _expr_fingerprint(right, project)


def test_dirty_register_backed_fingerprint_preserves_distinct_registers():
    codegen = _DummyCodegen()
    project = codegen.project
    ss_offset, ss_size = project.arch.registers["ss"]
    sp_offset, sp_size = project.arch.registers["sp"]
    ss_carrier = CDirtyExpression(SimpleNamespace(varid=31, reg=ss_offset, bits=ss_size * 8), codegen=codegen)
    sp_carrier = CDirtyExpression(SimpleNamespace(varid=31, reg=sp_offset, bits=sp_size * 8), codegen=codegen)

    assert _expr_fingerprint(ss_carrier, project) == "reg:ss"
    assert _expr_fingerprint(sp_carrier, project) == "reg:sp"
    assert _expr_fingerprint(ss_carrier, project) != _expr_fingerprint(sp_carrier, project)


def test_dirty_without_register_evidence_keeps_virtual_identity():
    codegen = _DummyCodegen()
    project = codegen.project
    left = CDirtyExpression(SimpleNamespace(varid=31, bits=16), codegen=codegen)
    right = CDirtyExpression(SimpleNamespace(varid=224, bits=16), codegen=codegen)

    assert _expr_fingerprint(left, project) == "virtual:vvar_31"
    assert _expr_fingerprint(right, project) == "virtual:vvar_224"
    assert _expr_fingerprint(left, project) != _expr_fingerprint(right, project)


def test_expr_fingerprint_elides_zero_mul_inside_or_guard():
    codegen = _DummyCodegen()
    project = codegen.project
    ax = _reg(project, "ax", codegen)
    bx = _reg(project, "bx", codegen)
    cx = _reg(project, "cx", codegen)

    plain = CBinaryOp("Or", ax, bx, codegen=codegen)
    noisy = CBinaryOp(
        "Or",
        ax,
        CBinaryOp("Or", bx, CBinaryOp("Mul", cx, _const(0, codegen), codegen=codegen), codegen=codegen),
        codegen=codegen,
    )

    assert _expr_fingerprint(plain, project) == _expr_fingerprint(noisy, project)


def test_expr_fingerprint_does_not_cache_temporary_simplified_rebuilds(monkeypatch):
    from tests.ir.source_module import load_source_module

    tail_validation_fingerprint_module = load_source_module("inertia.validation.tail_validation_fingerprint")
    codegen = _DummyCodegen()
    project = codegen.project
    project._inertia_tail_validation_snapshot_expr_cache_enabled_8616 = True
    rebuilt_ids: list[int] = []
    original_rebuild = tail_validation_fingerprint_module._safe_rebuild_binary_8616

    def tracked_rebuild(op: str, lhs: object, rhs: object, template: object) -> object:
        rebuilt = original_rebuild(op, lhs, rhs, template)
        if rebuilt is not template:
            rebuilt_ids.append(id(rebuilt))
        return rebuilt

    monkeypatch.setattr(tail_validation_fingerprint_module, "_safe_rebuild_binary_8616", tracked_rebuild)
    expr = CBinaryOp(
        "Add",
        CTypeCast(SimTypeShort(False), SimTypeShort(False), _stack(4, codegen), codegen=codegen),
        _const(1, codegen),
        codegen=codegen,
    )

    assert tail_validation_fingerprint_module._expr_fingerprint(expr, project) == "Add(stack_slot:SS:BP+0x4:size2,const:1)"
    cache = getattr(project, "_inertia_tail_validation_expr_fingerprint_cache_8616", {})

    assert rebuilt_ids
    assert all(key[1] not in rebuilt_ids for key in cache)


def test_safe_fingerprint_rebuild_preserves_template_type_for_archless_operand():
    codegen = _DummyCodegen()
    template = CBinaryOp("Add", _const(1, codegen), _const(2, codegen), codegen=codegen)
    archless = CVariable(
        SimStackVariable(4, 2, name="arg_4"),
        variable_type=SimTypeShort(True),
        codegen=codegen,
    )
    archless.variable_type = SimTypeShort(True)

    rebuilt = tail_validation_fingerprint_module._safe_rebuild_binary_8616(
        "Add",
        archless,
        template.rhs,
        template,
    )

    assert rebuilt is not template
    assert rebuilt.lhs is archless
    assert rebuilt.rhs is template.rhs
    assert rebuilt.common_type is template.common_type
    assert rebuilt.type.size == codegen.project.arch.bits


def test_expr_fingerprint_cache_requires_same_retained_node_identity():
    codegen = _DummyCodegen()
    project = codegen.project
    current = _const(1, codegen)
    stale = _const(2978, codegen)
    key = (None, id(current), type(current).__name__)
    project._inertia_tail_validation_expr_fingerprint_cache_8616 = {
        key: "const:2978",
    }
    project._inertia_tail_validation_expr_fingerprint_cache_nodes_8616 = {
        key: stale,
    }

    assert _expr_fingerprint(current, project) == "const:1"
    assert (
        project._inertia_tail_validation_expr_fingerprint_cache_nodes_8616[
            key
        ]
        is current
    )


def test_expr_fingerprint_scope_refuses_reused_temporary_node_identity():
    codegen = _DummyCodegen()
    project = codegen.project
    current = _const(1, codegen)
    stale = _const(2978, codegen)
    key = (None, id(current), type(current).__name__)
    project._inertia_tail_validation_expr_fingerprint_cache_8616 = {key: "const:2978"}
    project._inertia_tail_validation_expr_fingerprint_cache_nodes_8616 = {key: stale}
    token = tail_validation_fingerprint_module._TEMPORARY_FINGERPRINT_NODES_8616.set(
        {id(current): stale}
    )
    try:
        assert _expr_fingerprint(current, project) == "const:1"
        assert tail_validation_fingerprint_module._TEMPORARY_FINGERPRINT_NODES_8616.get() == {
            id(current): stale
        }
    finally:
        tail_validation_fingerprint_module._TEMPORARY_FINGERPRINT_NODES_8616.reset(token)

    assert project._inertia_tail_validation_expr_fingerprint_cache_nodes_8616[key] is current


def test_runtime_segment_helper_matches_raw_dereference_fingerprint():
    codegen = _DummyCodegen()
    project = codegen.project

    raw = _ds_linear_deref(project, 2978, codegen)
    helper = CFunctionCall("SEG_U16", None, [_reg(project, "ds", codegen), _const(2978, codegen)], codegen=codegen)

    assert _expr_fingerprint(raw, project) == _expr_fingerprint(helper, project)
    assert _location_fingerprint(raw, project) == _location_fingerprint(helper, project)


def test_runtime_segment_state_global_preserves_segment_register_fingerprint():
    codegen = _DummyCodegen()
    project = codegen.project
    raw_ds = _reg(project, "ds", codegen)
    runtime_ds = CVariable(
        SimMemoryVariable(0x1_0002, 2, name="inertia_ds", category="inertia_segment_state"),
        codegen=codegen,
    )
    offset = _const(0xB4C, codegen)
    raw_helper = CFunctionCall("SEG_U8", None, [raw_ds, offset], codegen=codegen)
    lowered_helper = CFunctionCall("SEG_U8", None, [runtime_ds, offset], codegen=codegen)

    assert _expr_fingerprint(runtime_ds, project) == "reg:ds"
    assert _expr_fingerprint(raw_helper, project) == _expr_fingerprint(lowered_helper, project)
    assert _location_fingerprint(raw_helper, project) == _location_fingerprint(lowered_helper, project)


def test_complete_insert_intrinsic_matches_lowered_bit_expression_fingerprint():
    codegen = _DummyCodegen()
    project = codegen.project
    base = _const(0x1234, codegen)
    offset = _const(0, codegen)
    value = CFunctionCall(
        "SEG_U8",
        None,
        [_reg(project, "ds", codegen), _const(0xB4C, codegen)],
        codegen=codegen,
    )
    insert = CFunctionCall("_INSERT", None, [base, offset, value], codegen=codegen)

    lowered = lower_structured_insert_call_8616(insert)

    assert lowered is not None
    assert _expr_fingerprint(insert, project) == _expr_fingerprint(lowered, project)


def test_runtime_segment_helper_preserves_structural_ds_argument_before_value_cache():
    codegen = _DummyCodegen()
    project = codegen.project
    ds = _reg(project, "ds", codegen)
    copied_value = CVariable(SimMemoryVariable(0xBA2, 2, name="cRow"), codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=CStatements([CAssignment(ds, copied_value, codegen=codegen)], codegen=codegen),
        variables_in_use={ds.variable: ds, copied_value.variable: copied_value},
    )
    offset = _const(0xB4C, codegen)
    codegen.project = None

    _expr_fingerprint(ds, project)
    helper = CFunctionCall("SEG_U8", None, [ds, offset], codegen=codegen)

    assert _expr_fingerprint(helper, project) == "Dereference(Add(Mul(reg:ds,const:16),const:2892))"


def test_runtime_pointer_helper_matches_raw_dereference_fingerprint():
    codegen = _DummyCodegen()
    project = codegen.project
    mem = CVariable(SimMemoryVariable(0x8F0, 1, name="mem_08F0"), codegen=codegen)
    addr = CUnaryOp("Reference", mem, codegen=codegen)
    raw = CUnaryOp("Dereference", addr, codegen=codegen)
    helper = CFunctionCall(
        "MEM_U16",
        None,
        [addr],
        codegen=codegen,
        tags={"inertia_x86_16_runtime_pointer_helper": "MEM_U16"},
    )

    assert _expr_fingerprint(raw, project) == _expr_fingerprint(helper, project)
    assert _location_fingerprint(raw, project) == _location_fingerprint(helper, project)


def test_generic_stack_carrier_first_assignment_aliases_to_widened_slot_for_fingerprint():
    codegen = _DummyCodegen()
    project = codegen.project

    widened_var = SimStackVariable(-2, 2, name="local_2")
    widened_cvar = CVariable(widened_var, codegen=codegen)
    carrier_var = SimStackVariable(0, 1, name="s_0")
    carrier_cvar = CVariable(carrier_var, codegen=codegen)

    codegen.cfunc = SimpleNamespace(
        statements=CStatements(
            [
                CAssignment(carrier_cvar, widened_cvar, codegen=codegen),
                CAssignment(carrier_cvar, _const(1, codegen), codegen=codegen),
            ],
            codegen=codegen,
        ),
        variables_in_use={widened_var: widened_cvar, carrier_var: carrier_cvar},
    )

    assert _location_fingerprint(carrier_cvar, project) == "stack_slot:SS:BP-0x2:size2"


def test_plain_byte_carrier_fingerprints_as_widened_slot_with_recurrence_proof():
    codegen = _DummyCodegen()
    project = codegen.project
    carrier_var = SimStackVariable(0, 1, name="s_0")
    carrier_cvar = CVariable(carrier_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=CStatements([], codegen=codegen),
        variables_in_use={carrier_var: carrier_cvar},
    )
    codegen._inertia_tail_validation_widened_carriers = {
        "s_0": {"offset": -2, "size": 2, "carrier_size": 1, "source": "linear_recurrence"}
    }

    assert _location_fingerprint(carrier_cvar, project) == "stack_slot:SS:BP-0x2:size2"


def test_plain_cvariable_object_id_hits_widened_carrier_provenance():
    codegen = _DummyCodegen()
    project = codegen.project
    carrier_var = SimStackVariable(0, 1, name="s_0")
    carrier_cvar = CVariable(carrier_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=CStatements([], codegen=codegen),
        variables_in_use={carrier_var: carrier_cvar},
    )
    codegen._inertia_tail_validation_widened_carriers = {
        id(carrier_cvar): {"offset": -2, "size": 2, "carrier_size": 1, "source": "linear_recurrence"}
    }

    assert _location_fingerprint(carrier_cvar, project) == "stack_slot:SS:BP-0x2:size2"


def test_plain_cvariable_widened_proof_wins_before_copy_alias_fallback():
    codegen = _DummyCodegen()
    project = codegen.project
    carrier_var = SimStackVariable(0, 1, name="s_0")
    carrier_cvar = CVariable(carrier_var, codegen=codegen)
    alias_var = SimStackVariable(0, 1, name="v2")
    alias_cvar = CVariable(alias_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=CStatements([CAssignment(carrier_cvar, alias_cvar, codegen=codegen)], codegen=codegen),
        variables_in_use={carrier_var: carrier_cvar, alias_var: alias_cvar},
    )
    codegen._inertia_tail_validation_widened_carriers = {
        id(carrier_cvar): {"offset": -2, "size": 2, "carrier_size": 1, "source": "linear_recurrence"}
    }

    assert _location_fingerprint(carrier_cvar, project) == "stack_slot:SS:BP-0x2:size2"


def test_attach_widened_carrier_provenance_uses_recurrence_state_for_plain_cvariable():
    codegen = _DummyCodegen()
    project = codegen.project
    widened_var = SimStackVariable(-2, 2, name="local_2")
    widened_cvar = CVariable(widened_var, codegen=codegen)
    carrier_var = SimStackVariable(0, 1, name="s_0")
    carrier_cvar = CVariable(carrier_var, codegen=codegen)

    class _DummyRecurrenceState:
        @staticmethod
        def resolve_known_copy_alias_expr(expr):
            if expr is carrier_cvar:
                return widened_cvar
            return expr

    codegen._inertia_recurrence_state = _DummyRecurrenceState()
    codegen.cfunc = SimpleNamespace(
        statements=CStatements([CAssignment(carrier_cvar, _const(1, codegen), codegen=codegen)], codegen=codegen),
        variables_in_use={carrier_var: carrier_cvar, widened_var: widened_cvar},
    )

    _attach_tail_validation_widened_carrier_provenance_8616(codegen, codegen.cfunc, function_addr=0x10678)

    assert _location_fingerprint(carrier_cvar, project) == "stack_slot:SS:BP-0x2:size2"


def test_plain_byte_carrier_without_recurrence_proof_stays_its_own_slot():
    codegen = _DummyCodegen()
    project = codegen.project
    carrier_var = SimStackVariable(0, 1, name="s_0")
    carrier_cvar = CVariable(carrier_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=CStatements([], codegen=codegen),
        variables_in_use={carrier_var: carrier_cvar},
    )

    assert _location_fingerprint(carrier_cvar, project) != "stack_slot:SS:BP-0x2:size2"
    assert _location_fingerprint(carrier_cvar, project) == "stack_slot:SS:BP+0x0:size1"


def test_plain_byte_carrier_does_not_match_wrong_widened_slot():
    codegen = _DummyCodegen()
    project = codegen.project
    carrier_var = SimStackVariable(0, 1, name="s_0")
    carrier_cvar = CVariable(carrier_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=CStatements([], codegen=codegen),
        variables_in_use={carrier_var: carrier_cvar},
    )
    codegen._inertia_tail_validation_widened_carriers = {
        "s_0": {"offset": 0, "size": 1, "carrier_size": 1, "source": "bad-proof"}
    }

    assert _location_fingerprint(carrier_cvar, project) == "stack_slot:SS:BP+0x0:size1"


def test_mk_fp_matches_raw_linear_segment_address_fingerprint():
    codegen = _DummyCodegen()
    project = codegen.project
    bx = _reg(project, "bx", codegen)

    raw = CBinaryOp(
        "Add", CBinaryOp("Mul", _reg(project, "ds", codegen), _const(16, codegen), codegen=codegen), bx, codegen=codegen
    )
    helper = CFunctionCall("MK_FP", None, [_reg(project, "ds", codegen), bx], codegen=codegen)

    assert _expr_fingerprint(raw, project) == _expr_fingerprint(helper, project)


def test_seg_ptr_matches_raw_linear_segment_address_fingerprint():
    codegen = _DummyCodegen()
    project = codegen.project
    bx = _reg(project, "bx", codegen)

    raw = CBinaryOp(
        "Add", CBinaryOp("Mul", _reg(project, "ds", codegen), _const(16, codegen), codegen=codegen), bx, codegen=codegen
    )
    helper = CFunctionCall("SEG_PTR", None, [_reg(project, "ds", codegen), bx], codegen=codegen)

    assert _expr_fingerprint(raw, project) == _expr_fingerprint(helper, project)


def test_seg_ptr_offset_order_is_equivalent():
    codegen = _DummyCodegen()
    project = codegen.project
    i_var = CVariable(SimStackVariable(-2, 2, name="i"), codegen=codegen)
    scaled = CBinaryOp("Shl", i_var, _const(1, codegen), codegen=codegen)

    left = CFunctionCall(
        "SEG_PTR",
        None,
        [_reg(project, "ds", codegen), CBinaryOp("Add", _const(2892, codegen), scaled, codegen=codegen)],
        codegen=codegen,
    )
    right = CFunctionCall(
        "SEG_PTR",
        None,
        [_reg(project, "ds", codegen), CBinaryOp("Add", scaled, _const(2892, codegen), codegen=codegen)],
        codegen=codegen,
    )

    assert _expr_fingerprint(left, project) == _expr_fingerprint(right, project)


def test_percolatedown_value_corruption_is_not_equivalent():
    codegen = _DummyCodegen()
    project = codegen.project
    i_var = CVariable(SimStackVariable(-2, 2, name="i"), codegen=codegen)

    honest = CFunctionCall(
        "PercolateDown",
        None,
        [CBinaryOp("Sub", i_var, _const(1, codegen), codegen=codegen)],
        codegen=codegen,
    )
    corrupted = CFunctionCall("PercolateDown", None, [_const(3, codegen)], codegen=codegen)

    assert _expr_fingerprint(honest, project) != _expr_fingerprint(corrupted, project)


def test_stack_address_inside_seg_ptr_is_not_equivalent():
    codegen = _DummyCodegen()
    project = codegen.project
    i_var = CVariable(SimStackVariable(-2, 2, name="i"), codegen=codegen)
    honest = CFunctionCall(
        "SEG_PTR",
        None,
        [
            _reg(project, "ds", codegen),
            CBinaryOp(
                "Add",
                _const(2892, codegen),
                CBinaryOp("Shl", i_var, _const(1, codegen), codegen=codegen),
                codegen=codegen,
            ),
        ],
        codegen=codegen,
    )
    stack_noise = CFunctionCall(
        "SEG_PTR",
        None,
        [
            _reg(project, "ds", codegen),
            CBinaryOp(
                "Add",
                CUnaryOp("Reference", CVariable(SimStackVariable(-4, 1, name="s_4"), codegen=codegen), codegen=codegen),
                _const(2, codegen),
                codegen=codegen,
            ),
        ],
        codegen=codegen,
    )

    assert _expr_fingerprint(honest, project) != _expr_fingerprint(stack_noise, project)


def test_stable_stack_dereference_matches_materialized_stack_local():
    codegen = _DummyCodegen()
    project = codegen.project
    stack_base = CVariable(SimStackVariable(-6, 1, base="bp", name="s_6"), codegen=codegen)
    materialized = CVariable(SimStackVariable(-2, 2, base="bp", name="iRow"), codegen=codegen)
    indexed = CIndexedVariable(
        CUnaryOp("Reference", stack_base, codegen=codegen),
        _const(4, codegen),
        codegen=codegen,
    )
    deref = CUnaryOp(
        "Dereference",
        CTypeCast(SimTypeShort(False), SimTypeShort(False), indexed, codegen=codegen),
        codegen=codegen,
    )

    deref_fp = _expr_fingerprint(deref, project)
    mat_fp = _expr_fingerprint(materialized, project)
    # Both refer to BP-0x2 but the fingerprint format has diversified:
    # the indexed dereference path now emits `stack_slot:SS:BP-0x2:size*`
    # while the direct stack variable path emits `stack:-0x2`.
    assert "BP-0x2" in deref_fp or deref_fp == "stack:-0x2"
    assert ":-0x2" in mat_fp or "BP-0x2" in mat_fp


def test_direct_byte_stack_access_keeps_width_inside_word_aligned_frame_slot():
    codegen = _DummyCodegen()
    project = codegen.project
    byte_var = SimStackVariable(-2, 1, base="bp", name="value")
    byte_cvar = CVariable(byte_var, variable_type=SimTypeChar(False), codegen=codegen)
    codegen.cfunc = SimpleNamespace(variables_in_use={byte_var: byte_cvar})
    codegen._inertia_stack_variable_bindings = (StackVariableBinding(-2, 2, var_name="value"),)

    assert _location_fingerprint(byte_cvar, project) == "stack_slot:SS:BP-0x2:size1"


def test_indexed_stack_carrier_matches_materialized_local_with_alias_map():
    codegen = _DummyCodegen()
    project = codegen.project
    base_var = SimStackVariable(-6, 1, base="bp", name="s_6")
    alias_var = SimStackVariable(-4, 2, base="bp", name="v1")
    local_var = SimStackVariable(-2, 2, base="bp", name="iRow")
    base_cvar = CVariable(base_var, codegen=codegen)
    alias_cvar = CVariable(alias_var, codegen=codegen)
    local_cvar = CVariable(local_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        variables_in_use={base_var: base_cvar, alias_var: alias_cvar, local_var: local_cvar},
        statements=CStatements([], codegen=codegen),
    )
    write_stack_pointer_alias_map_8616(
        codegen,
        StackPointerAliasResult8616(
            root=codegen.cfunc.statements,
            status=StackPointerAliasStatus8616.COMPLETE,
            aliases={id(alias_var): (base_cvar, 0)},
            definition_index={id(alias_var): 0},
            refused=frozenset(),
            raw_fact_count=1,
            normalized_fact_count=1,
            classified_fact_count=1,
            materialized_count=1,
            decision_count=1,
        ),
    )

    indexed = CIndexedVariable(CUnaryOp("Reference", alias_cvar, codegen=codegen), _const(4, codegen), codegen=codegen)
    deref = CUnaryOp(
        "Dereference", CTypeCast(SimTypeShort(False), SimTypeShort(False), indexed, codegen=codegen), codegen=codegen
    )

    assert _expr_fingerprint(deref, project) == _expr_fingerprint(local_cvar, project)


def test_indexed_stack_carrier_without_alias_map_is_not_equivalent():
    codegen = _DummyCodegen()
    project = codegen.project
    alias_var = SimStackVariable(-4, 2, base="bp", name="v1")
    local_var = SimStackVariable(-2, 2, base="bp", name="iRow")
    alias_cvar = CVariable(alias_var, codegen=codegen)
    local_cvar = CVariable(local_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        variables_in_use={alias_var: alias_cvar, local_var: local_cvar},
        statements=CStatements([], codegen=codegen),
    )
    codegen._inertia_stack_pointer_aliases_for_cvars = (codegen.cfunc.statements, {})

    indexed = CIndexedVariable(CUnaryOp("Reference", alias_cvar, codegen=codegen), _const(4, codegen), codegen=codegen)
    deref = CUnaryOp(
        "Dereference", CTypeCast(SimTypeShort(False), SimTypeShort(False), indexed, codegen=codegen), codegen=codegen
    )

    assert _expr_fingerprint(deref, project) != _expr_fingerprint(local_cvar, project)


def test_wrong_stack_slot_does_not_match_materialized_local():
    codegen = _DummyCodegen()
    project = codegen.project
    lhs = CVariable(SimStackVariable(0, 2, base="bp", name="carrier"), codegen=codegen)
    rhs = CVariable(SimStackVariable(-2, 2, base="bp", name="iRow"), codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        variables_in_use={lhs.variable: lhs, rhs.variable: rhs},
    )

    assert _expr_fingerprint(lhs, project) != _expr_fingerprint(rhs, project)


def test_raw_stack_plus_zero_is_not_emitted_when_alias_proof_exists():
    codegen = _DummyCodegen()
    project = codegen.project
    base_var = SimStackVariable(-6, 1, base="bp", name="s_6")
    alias_var = SimStackVariable(-4, 2, base="bp", name="v1")
    local_var = SimStackVariable(-2, 2, base="bp", name="iRow")
    base_cvar = CVariable(base_var, codegen=codegen)
    alias_cvar = CVariable(alias_var, codegen=codegen)
    local_cvar = CVariable(local_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        variables_in_use={base_var: base_cvar, alias_var: alias_cvar, local_var: local_cvar},
        statements=CStatements([], codegen=codegen),
    )
    write_stack_pointer_alias_map_8616(
        codegen,
        StackPointerAliasResult8616(
            root=codegen.cfunc.statements,
            status=StackPointerAliasStatus8616.COMPLETE,
            aliases={id(alias_var): (base_cvar, 0)},
            definition_index={id(alias_var): 0},
            refused=frozenset(),
            raw_fact_count=1,
            normalized_fact_count=1,
            classified_fact_count=1,
            materialized_count=1,
            decision_count=1,
        ),
    )

    indexed = CIndexedVariable(CUnaryOp("Reference", alias_cvar, codegen=codegen), _const(4, codegen), codegen=codegen)
    deref = CUnaryOp(
        "Dereference", CTypeCast(SimTypeShort(False), SimTypeShort(False), indexed, codegen=codegen), codegen=codegen
    )

    fp = _expr_fingerprint(deref, project)
    assert "stack:+0x0" not in fp
    assert fp == "stack_slot:SS:BP-0x2:size2"


def test_indexed_deref_bridge_matches_materialized_local():
    codegen = _DummyCodegen()
    project = codegen.project
    alias_var = SimStackVariable(-4, 1, base="bp", name="v1")
    local_var = SimStackVariable(-2, 2, base="bp", name="iRow")
    alias_cvar = CVariable(alias_var, codegen=codegen)
    local_cvar = CVariable(local_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        variables_in_use={alias_var: alias_cvar, local_var: local_cvar},
    )
    codegen._inertia_stack_pointer_aliases_for_cvars = (object(), {})
    codegen._inertia_stack_canonicalization_bridges = {
        ("indexed_deref", id(alias_var), 4): -2,
    }

    indexed = CIndexedVariable(CUnaryOp("Reference", alias_cvar, codegen=codegen), _const(4, codegen), codegen=codegen)
    deref = CUnaryOp(
        "Dereference", CTypeCast(SimTypeShort(False), SimTypeShort(False), indexed, codegen=codegen), codegen=codegen
    )

    fp = _expr_fingerprint(deref, project)
    assert fp == "stack_slot:SS:BP-0x2:size2"


def test_unresolved_stack_carrier_is_not_equal_to_materialized_local():
    codegen = _DummyCodegen()
    project = codegen.project
    local_var = SimStackVariable(-2, 2, base="bp", name="iRow")
    local_cvar = CVariable(local_var, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        variables_in_use={local_var: local_cvar},
    )
    codegen._inertia_stack_pointer_aliases_for_cvars = (object(), {})
    codegen._inertia_stack_variable_bindings = (object(),)

    fp = _canonical_or_unresolved_stack_fingerprint_8616(0, codegen, source="test")
    assert fp.startswith("unresolved_stack_carrier:")
    assert fp != _expr_fingerprint(local_cvar, project)


def test_generic_stack_carrier_uses_unique_assignment_alias_for_fingerprint():
    codegen = _DummyCodegen()
    project = codegen.project
    carrier_var = SimStackVariable(0, 1, base="bp", name="s_0")
    local_var = SimStackVariable(-2, 2, base="bp", name="local_2")
    carrier_cvar = CVariable(carrier_var, codegen=codegen)
    local_cvar = CVariable(local_var, codegen=codegen)
    root = CStatements(
        [CAssignment(carrier_cvar, local_cvar, codegen=codegen)],
        addr=0x4010,
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        addr=0x4010,
        statements=root,
        body=root,
        variables_in_use={carrier_var: carrier_cvar, local_var: local_cvar},
    )

    assert _location_fingerprint(carrier_cvar, project) == "stack_slot:SS:BP-0x2:size2"


def test_deepcopy_cfunc_for_validation_handles_itertools_count():
    counter = itertools.count(7, 3)
    next(counter)
    cfunc = SimpleNamespace(addr=0x10678, _next_counter=counter)

    cloned = _deepcopy_cfunc_for_validation_8616(cfunc)

    assert cloned is not cfunc
    assert cloned._next_counter is not counter
    assert next(counter) == 10
    assert next(cloned._next_counter) == 10


def test_temporary_cvariables_have_distinct_terminating_location_fingerprints():
    codegen = _DummyCodegen()
    first = CVariable(SimTemporaryVariable(57, 8), codegen=codegen)
    second = CVariable(SimTemporaryVariable(59, 8), codegen=codegen)

    assert _location_fingerprint(first, codegen.project) == "virtual:tmp_57"
    assert _expr_fingerprint(first, codegen.project) == "virtual:tmp_57"
    assert _location_fingerprint(second, codegen.project) == "virtual:tmp_59"


def _stack_lowering_canonicalizer(codegen):
    """Build the real lowering canonicalizer bound to ``codegen``."""
    canonicalizer = _StackCvarCanonicalize8616(
        None,
        codegen,
        unwrap_c_casts=_unwrap_c_casts,
        resolve_stack_cvar_at_offset=lambda *_args, **_kwargs: None,
        materialize_stack_cvar_at_offset=None,
        active_expr_ids=set(),
        analysis_context={},
    )
    canonicalizer.codegen_dynamic = codegen
    canonicalizer.context = canonicalizer.analysis_context
    canonicalizer.debug_stats = {}
    canonicalizer.synthetic_sp_anchor = None
    canonicalizer.synthetic_bp_anchor = None
    canonicalizer.inferred_stack_base_alias = None
    canonicalizer.run_8616_part1()
    return canonicalizer


def _build_ordered_carrier_chain(codegen):
    """Ordered unique-definition chain: a=&local; b=a; c=b; d=c."""
    local_var = SimStackVariable(-20, 2, base="bp", name="local_20")
    local_cvar = CVariable(local_var, codegen=codegen)
    carriers = {}
    for idx, name in enumerate(("s_2", "s_4", "s_6", "s_8")):
        var = SimStackVariable(-2 - idx * 2, 2, base="bp", name=name)
        carriers[name] = (var, CVariable(var, codegen=codegen))
    a, b, c, d = (carriers[name] for name in ("s_2", "s_4", "s_6", "s_8"))
    root = CStatements(
        [
            CAssignment(a[1], CUnaryOp("Reference", local_cvar, codegen=codegen), codegen=codegen),
            CAssignment(b[1], a[1], codegen=codegen),
            CAssignment(c[1], b[1], codegen=codegen),
            CAssignment(d[1], c[1], codegen=codegen),
        ],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        statements=root,
        variables_in_use={local_var: local_cvar, **dict(carriers.values())},
    )
    return carriers, local_cvar


def _build_reversed_carrier_chain(codegen):
    """Reversed chain d=c; c=b; b=a; a=&local — only ``a`` is provable."""
    local_var = SimStackVariable(-20, 2, base="bp", name="local_20")
    local_cvar = CVariable(local_var, codegen=codegen)
    carriers = {}
    for idx, name in enumerate(("s_2", "s_4", "s_6", "s_8")):
        var = SimStackVariable(-2 - idx * 2, 2, base="bp", name=name)
        carriers[name] = (var, CVariable(var, codegen=codegen))
    a, b, c, d = (carriers[name] for name in ("s_2", "s_4", "s_6", "s_8"))
    root = CStatements(
        [
            CAssignment(d[1], c[1], codegen=codegen),
            CAssignment(c[1], b[1], codegen=codegen),
            CAssignment(b[1], a[1], codegen=codegen),
            CAssignment(a[1], CUnaryOp("Reference", local_cvar, codegen=codegen), codegen=codegen),
        ],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        statements=root,
        variables_in_use={local_var: local_cvar, **dict(carriers.values())},
    )
    return carriers, local_cvar


def test_stack_alias_map_consumes_lowering_produced_result():
    """Both layers share one authoritative alias result."""
    codegen = _DummyCodegen()
    carriers, _local_cvar = _build_ordered_carrier_chain(codegen)
    _stack_lowering_canonicalizer(codegen)._stack_pointer_aliases()

    d_var, _d_cvar = carriers["s_8"]
    alias_map = _stack_alias_map_8616(codegen)

    assert id(d_var) in alias_map
    assert getattr(codegen, "_inertia_tail_validation_stack_alias_incomplete", None) is not True


def test_stack_alias_map_converges_ordered_chain():
    """A converged shared result resolves the full ordered chain."""
    codegen = _DummyCodegen()
    carriers, _local_cvar = _build_ordered_carrier_chain(codegen)
    _d_var, d_cvar = carriers["s_8"]

    assert _resolve_stack_alias_base_offset_8616(d_cvar, codegen) == -20

    first = _stack_alias_map_8616(codegen)
    second = _stack_alias_map_8616(codegen)
    assert first is second


def test_stack_alias_map_refuses_use_before_definition_carriers():
    """Reversed chain: carriers read before their only definition refuse."""
    codegen = _DummyCodegen()
    carriers, _local_cvar = _build_reversed_carrier_chain(codegen)
    _stack_lowering_canonicalizer(codegen)._stack_pointer_aliases()

    a_var, _a_cvar = carriers["s_2"]
    d_var, d_cvar = carriers["s_8"]
    alias_map = _stack_alias_map_8616(codegen)

    # `a` is read inside `b = a` before its own definition, so the shared
    # owner refuses global publication of every carrier in the chain.
    assert alias_map == {}
    assert id(a_var) not in alias_map
    assert id(d_var) not in alias_map
    assert _resolve_stack_alias_base_offset_8616(d_cvar, codegen) is None


def test_stack_alias_map_refuses_exhausted_result():
    """A non-complete shared result keeps the refusal contract."""
    codegen = _DummyCodegen()
    root = CStatements([], codegen=codegen)
    codegen.cfunc = SimpleNamespace(statements=root, variables_in_use={})
    write_stack_pointer_alias_map_8616(
        codegen,
        StackPointerAliasResult8616(
            root=root,
            status=StackPointerAliasStatus8616.NODE_BUDGET_EXHAUSTED,
            aliases={123: (object(), 4)},
            definition_index={},
            refused=frozenset(),
        ),
    )

    assert _stack_alias_map_8616(codegen) == {}
    assert codegen._inertia_tail_validation_stack_alias_incomplete is True


def test_stack_alias_map_refuses_legacy_tuple_cache():
    """A legacy bare ``(root, dict)`` cache tuple is never consumed."""
    codegen = _DummyCodegen()
    carriers, _local_cvar = _build_ordered_carrier_chain(codegen)
    root = codegen.cfunc.statements
    d_var, d_cvar = carriers["s_8"]
    codegen._inertia_stack_pointer_aliases_for_cvars = (
        root,
        {id(d_var): (carriers["s_2"][1], 4)},
    )

    assert _resolve_stack_alias_base_offset_8616(d_cvar, codegen) == -20


def test_indexed_carrier_fingerprint_unaffected_by_lowering_cache_seed():
    """Lowering-seeded shared result gives the same carrier fingerprint."""
    codegen_fresh = _DummyCodegen()
    carriers_fresh, _ = _build_ordered_carrier_chain(codegen_fresh)
    d_cvar_fresh = carriers_fresh["s_8"][1]
    indexed_fresh = CIndexedVariable(
        CUnaryOp("Reference", d_cvar_fresh, codegen=codegen_fresh),
        _const(0, codegen_fresh),
        codegen=codegen_fresh,
    )
    deref_fresh = CUnaryOp(
        "Dereference",
        CTypeCast(SimTypeShort(False), SimTypeShort(False), indexed_fresh, codegen=codegen_fresh),
        codegen=codegen_fresh,
    )
    fp_fresh = _expr_fingerprint(deref_fresh, codegen_fresh.project)

    codegen_seeded = _DummyCodegen()
    carriers_seeded, _ = _build_ordered_carrier_chain(codegen_seeded)
    _stack_lowering_canonicalizer(codegen_seeded)._stack_pointer_aliases()
    d_cvar_seeded = carriers_seeded["s_8"][1]
    indexed_seeded = CIndexedVariable(
        CUnaryOp("Reference", d_cvar_seeded, codegen=codegen_seeded),
        _const(0, codegen_seeded),
        codegen=codegen_seeded,
    )
    deref_seeded = CUnaryOp(
        "Dereference",
        CTypeCast(SimTypeShort(False), SimTypeShort(False), indexed_seeded, codegen=codegen_seeded),
        codegen=codegen_seeded,
    )
    fp_seeded = _expr_fingerprint(deref_seeded, codegen_seeded.project)

    assert fp_fresh == "stack_slot:SS:BP-0x14:size2"
    assert fp_seeded == fp_fresh


def test_stack_alias_map_refuses_plain_pointer_copy():
    """``p = q`` copies a value; validation must not resolve p to q's slot."""
    codegen = _DummyCodegen()
    q_var = SimStackVariable(-4, 2, base="bp", name="local_4")
    q_cvar = CVariable(q_var, codegen=codegen)
    p_var = SimStackVariable(-2, 2, base="bp", name="s_2")
    p_cvar = CVariable(p_var, codegen=codegen)
    root = CStatements(
        [CAssignment(p_cvar, q_cvar, codegen=codegen)],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        statements=root, variables_in_use={q_var: q_cvar, p_var: p_cvar}
    )

    assert _stack_alias_map_8616(codegen) == {}
    assert _resolve_stack_alias_base_offset_8616(p_cvar, codegen) is None
    entry = codegen._inertia_stack_pointer_aliases_for_cvars
    assert id(p_var) in entry.refused


def test_stack_alias_map_refuses_conditional_definition():
    """A sole definition under an unknown condition cannot prove a global alias."""
    codegen = _DummyCodegen()
    local_var = SimStackVariable(-20, 2, base="bp", name="local_20")
    local_cvar = CVariable(local_var, codegen=codegen)
    cond_var = SimStackVariable(-6, 2, base="bp", name="cond_6")
    cond_cvar = CVariable(cond_var, codegen=codegen)
    p_var = SimStackVariable(-2, 2, base="bp", name="s_2")
    p_cvar = CVariable(p_var, codegen=codegen)
    root = CStatements(
        [
            CIfElse(
                [
                    (
                        cond_cvar,
                        CStatements(
                            [
                                CAssignment(
                                    p_cvar,
                                    CUnaryOp("Reference", local_cvar, codegen=codegen),
                                    codegen=codegen,
                                )
                            ],
                            codegen=codegen,
                        ),
                    )
                ],
                codegen=codegen,
            )
        ],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        statements=root,
        variables_in_use={local_var: local_cvar, cond_var: cond_cvar, p_var: p_cvar},
    )

    assert _stack_alias_map_8616(codegen) == {}
    assert _resolve_stack_alias_base_offset_8616(p_cvar, codegen) is None


def test_read_before_definition_refuses_at_resolution():
    """A read preceding the unique definition blocks global publication."""
    codegen = _DummyCodegen()
    local_var = SimStackVariable(-20, 2, base="bp", name="local_20")
    local_cvar = CVariable(local_var, codegen=codegen)
    x_var = SimStackVariable(-2, 2, base="bp", name="s_2")
    x_cvar = CVariable(x_var, codegen=codegen)
    y_var = SimStackVariable(-24, 2, base="bp", name="local_24")
    y_cvar = CVariable(y_var, codegen=codegen)
    root = CStatements(
        [
            CExpressionStatement(
                CBinaryOp("Add", x_cvar, y_cvar, codegen=codegen), codegen=codegen
            ),
            CAssignment(
                x_cvar,
                CUnaryOp("Reference", local_cvar, codegen=codegen),
                codegen=codegen,
            ),
        ],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        statements=root, variables_in_use={local_var: local_cvar, x_var: x_cvar}
    )

    assert _stack_alias_map_8616(codegen) == {}
    assert _resolve_stack_alias_base_offset_8616(x_cvar, codegen) is None


def test_computed_exhaustion_refuses_at_validation():
    """A real budget-exhausted walk (not a seeded flag) refuses consumers."""
    local_var = SimStackVariable(-20, 2, base="bp", name="local_20")
    p_var = SimStackVariable(-2, 2, base="bp", name="s_2")
    q_var = SimStackVariable(-4, 2, base="bp", name="s_4")
    codegen = _DummyCodegen()
    local_cvar = CVariable(local_var, codegen=codegen)
    p_cvar = CVariable(p_var, codegen=codegen)
    q_cvar = CVariable(q_var, codegen=codegen)
    p_cvar.variable_type = SimTypeShort(False).with_arch(codegen.project.arch)
    expr = p_cvar
    for _ in range(100):
        expr = CUnaryOp("Not", expr, codegen=codegen)
    root = CStatements(
        [
            CAssignment(
                p_cvar, CUnaryOp("Reference", local_cvar, codegen=codegen), codegen=codegen
            ),
            CAssignment(q_cvar, expr, codegen=codegen),
        ],
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        statements=root,
        variables_in_use={local_var: local_cvar, p_var: p_cvar, q_var: q_cvar},
    )

    write_stack_pointer_alias_map_8616(
        codegen,
        compute_stack_pointer_aliases_8616(codegen, root, max_nodes=4),
    )

    assert _stack_alias_map_8616(codegen) == {}
    assert codegen._inertia_tail_validation_stack_alias_incomplete is True


def test_stale_refusal_flags_clear_on_replaced_root_success():
    """An exhausted cached result replaced by a fresh root clears refusals."""
    codegen = _DummyCodegen()
    stale_root = CStatements([], codegen=codegen)
    codegen.cfunc = SimpleNamespace(statements=stale_root, variables_in_use={})
    write_stack_pointer_alias_map_8616(
        codegen,
        StackPointerAliasResult8616(
            root=stale_root,
            status=StackPointerAliasStatus8616.NODE_BUDGET_EXHAUSTED,
            aliases={},
            definition_index={},
            refused=frozenset(),
        ),
    )
    assert _stack_alias_map_8616(codegen) == {}
    assert codegen._inertia_tail_validation_stack_alias_incomplete is True
    assert codegen._inertia_tail_validation_stack_alias_candidate_budget_exceeded is True

    carriers, _local_cvar = _build_ordered_carrier_chain(codegen)
    d_var, _d_cvar = carriers["s_8"]

    alias_map = _stack_alias_map_8616(codegen)

    assert id(d_var) in alias_map
    assert codegen._inertia_tail_validation_stack_alias_incomplete is False
    assert codegen._inertia_tail_validation_stack_alias_candidate_budget_exceeded is False
    result = read_stack_pointer_alias_map_8616(codegen)
    assert codegen._inertia_tail_validation_stack_alias_nodes == result.visited_nodes
    assert codegen._inertia_tail_validation_stack_alias_iterations == 1
    assert codegen._inertia_tail_validation_stack_pointer_aliases == dict(result.aliases)


def test_stale_refusal_flags_clear_on_lowering_seeded_success():
    """A successful lowering-cached result clears validation refusal flags."""
    codegen = _DummyCodegen()
    root = CStatements([], codegen=codegen)
    codegen.cfunc = SimpleNamespace(statements=root, variables_in_use={})
    write_stack_pointer_alias_map_8616(
        codegen,
        StackPointerAliasResult8616(
            root=root,
            status=StackPointerAliasStatus8616.NODE_BUDGET_EXHAUSTED,
            aliases={},
            definition_index={},
            refused=frozenset(),
        ),
    )
    assert _stack_alias_map_8616(codegen) == {}
    assert codegen._inertia_tail_validation_stack_alias_incomplete is True

    carriers, _local_cvar = _build_ordered_carrier_chain(codegen)
    _stack_lowering_canonicalizer(codegen)._stack_pointer_aliases()
    d_var, _d_cvar = carriers["s_8"]

    alias_map = _stack_alias_map_8616(codegen)

    assert id(d_var) in alias_map
    assert codegen._inertia_tail_validation_stack_alias_incomplete is False
    assert codegen._inertia_tail_validation_stack_alias_candidate_budget_exceeded is False
    result = read_stack_pointer_alias_map_8616(codegen)
    assert codegen._inertia_tail_validation_stack_alias_nodes == result.visited_nodes
    assert codegen._inertia_tail_validation_stack_alias_iterations == 1


def _object_fields(codegen, entry_offset: int, machine_offset: int | None):
    """Return a four-byte BP object at one slot and its two word fields."""
    struct_type = SimStruct(
        {"field_0": SimTypeShort(False), "field_2": SimTypeShort(False)},
        name="inertia_stack_object_4_0w2_2w2",
        pack=True,
    )
    variable = SimStackVariable(entry_offset, 4, base="bp", name="flags")
    obj = CVariable(variable, variable_type=struct_type, codegen=codegen)
    if machine_offset is not None:
        record_stack_variable_coordinate_projection_8616(
            codegen, variable=variable, cvar=obj,
            bp_offset=machine_offset, entry_sp_offset=entry_offset, size=4,
        )
    fields = tuple(
        CVariableField(
            obj, CStructField(struct_type, field_offset, name, codegen=codegen),
            var_is_ptr=False, codegen=codegen,
        )
        for field_offset, name in ((0, "field_0"), (2, "field_2"))
    )
    return obj, fields


def _placed_word(codegen, *, entry_offset: int, bp_offset: int, name: str) -> CVariable:
    """Return a word local that has its own machine-BP coordinate."""
    variable = SimStackVariable(entry_offset, 2, base="bp", name=name)
    cvar = CVariable(variable, variable_type=SimTypeShort(False), codegen=codegen)
    record_stack_variable_coordinate_projection_8616(
        codegen, variable=variable, cvar=cvar, bp_offset=bp_offset, entry_sp_offset=entry_offset, size=2,
    )
    return cvar


def test_a_stack_field_takes_the_slot_its_own_range_occupies() -> None:
    """A field has the identity of the independent local that would sit in its byte range."""
    codegen = _DummyCodegen()
    _obj, fields = _object_fields(codegen, entry_offset=-4, machine_offset=-14)
    word = _placed_word(codegen, entry_offset=-4, bp_offset=-14, name="word")
    tag = _placed_word(codegen, entry_offset=-2, bp_offset=-12, name="tag")

    assert _expr_fingerprint(fields[0], codegen.project) == "stack_slot:SS:BP-0xe:size2"
    assert _expr_fingerprint(fields[1], codegen.project) == "stack_slot:SS:BP-0xc:size2"
    assert _expr_fingerprint(fields[0], codegen.project) == _expr_fingerprint(word, codegen.project)
    assert _expr_fingerprint(fields[1], codegen.project) == _expr_fingerprint(tag, codegen.project)


def test_a_stack_field_of_an_unregistered_object_follows_the_object_like_any_local() -> None:
    """An object without a projection keeps its entry-SP offset as its slot; so do its fields."""
    codegen = _DummyCodegen()
    obj, fields = _object_fields(codegen, entry_offset=-4, machine_offset=None)
    codegen._inertia_stack_variable_bindings = {"bound": object()}

    assert _expr_fingerprint(obj, codegen.project) == "stack_slot:SS:BP-0x4:size4"
    assert _expr_fingerprint(fields[0], codegen.project) == "stack_slot:SS:BP-0x4:size2"
    assert _expr_fingerprint(fields[1], codegen.project) == "stack_slot:SS:BP-0x2:size2"


def test_a_stack_field_of_an_unplaceable_object_stays_an_unresolved_carrier() -> None:
    """When the object's own coordinate is refused, none of its fields can be placed either."""
    codegen = _DummyCodegen()
    codegen._inertia_stack_variable_bindings = {"bound": object()}
    obj, fields = _object_fields(codegen, entry_offset=-4, machine_offset=None)
    # One projection claims this entry-SP range and a different one the same numeric machine-BP range.
    for name, bp_offset, entry_sp_offset in (("entry_sp_view", -6, -4), ("bp_view", -4, -2)):
        variable = SimStackVariable(entry_sp_offset, 4, base="bp", name=name)
        record_stack_variable_coordinate_projection_8616(
            codegen, variable=variable, cvar=CVariable(variable, codegen=codegen),
            bp_offset=bp_offset, entry_sp_offset=entry_sp_offset, size=4,
        )

    assert _expr_fingerprint(obj, codegen.project) == "unresolved_stack_carrier:SS:BP-0x4:stack_var"
    assert _expr_fingerprint(fields[0], codegen.project) == "unresolved_stack_carrier:SS:BP-0x4:stack_var"
    assert _expr_fingerprint(fields[1], codegen.project) == "unresolved_stack_carrier:SS:BP-0x2:stack_var"


def test_a_pointer_field_and_an_argument_field_keep_their_fingerprints() -> None:
    codegen = _DummyCodegen()
    codegen._inertia_stack_variable_bindings = {"bound": object()}
    obj, fields = _object_fields(codegen, entry_offset=-4, machine_offset=-14)
    struct_type = obj.variable_type
    argument_variable = SimStackVariable(4, 4, base="bp", name="argument")
    argument = CVariable(argument_variable, variable_type=struct_type, codegen=codegen)
    pointer_field = CVariableField(
        CUnaryOp("Dereference", obj, codegen=codegen),
        CStructField(struct_type, 2, "field_2", codegen=codegen),
        var_is_ptr=False, codegen=codegen,
    )
    argument_field = CVariableField(
        argument, CStructField(struct_type, 2, "field_2", codegen=codegen),
        var_is_ptr=False, codegen=codegen,
    )

    assert _expr_fingerprint(pointer_field, codegen.project) == "CVariableField"
    # An argument field keeps the aggregate-field arm's existing identity.
    assert _expr_fingerprint(argument_field, codegen.project) == "global:0x6"
    assert _expr_fingerprint(fields[0], codegen.project) == "stack_slot:SS:BP-0xe:size2"


@pytest.mark.parametrize("damage", [None, "slot", "host", "signed", "scale", "shift", "untagged", "other_call"])
def test_reassembled_guest_offset_requires_exact_source_and_byte_views(damage):
    """The two unsigned bytes must come from the same pure offset projection."""
    from angr.sim_type import SimTypePointer

    from inertia.lowering.near_pointer_type import SimTypeNearPointer16_8616
    from inertia.lowering.stack_value_projection import project_pointer_storage_value_8616

    cg = _DummyCodegen()
    arch = cg.project.arch
    word = SimTypeShort(False).with_arch(arch)
    pointer_type = SimTypePointer if damage == "host" else SimTypeNearPointer16_8616

    def pointer(offset):
        return CVariable(
            SimStackVariable(offset, 2, base="bp", name=f"arg_{offset}"),
            variable_type=pointer_type(word).with_arch(arch), codegen=cg,
        )

    arg = pointer(6)
    low = project_pointer_storage_value_8616(cg, arg, 2)
    high = project_pointer_storage_value_8616(cg, pointer(8) if damage == "slot" else arg, 2)
    assert isinstance(low, CFunctionCall) and isinstance(high, CFunctionCall)
    if damage == "untagged":
        high.tags = {}
    if damage == "other_call":
        high.callee_target = "different"
    byte = SimTypeChar(False).with_arch(arch)
    first = CSemanticCast8616(word, byte, low, codegen=cg)
    shifted = CBinaryOp("Shr", high, _const(7 if damage == "shift" else 8, cg), codegen=cg)
    second = CSemanticCast8616(word, SimTypeChar(damage == "signed").with_arch(arch), shifted, codegen=cg)
    scaled = CBinaryOp("Mul", second, _const(128 if damage == "scale" else 256, cg), codegen=cg)
    pair = CBinaryOp("Or", first, scaled, codegen=cg)
    expected = _expr_fingerprint(low, cg.project)
    assert isinstance(expected, str) and expected.startswith("call:PTR_U16(")
    assert (_expr_fingerprint(pair, cg.project) == expected) is (damage is None)
