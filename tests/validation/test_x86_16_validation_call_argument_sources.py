from types import SimpleNamespace

from angr.analyses.decompiler.structured_codegen.c import (
    CBinaryOp,
    CConstant,
    CFunctionCall,
    CIndexedVariable,
    CStatements,
    CStructField,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimStruct, SimTypeChar, SimTypeFunction, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable
from archinfo import ArchX86

from inertia.lowering.call_argument_stack_sources import containing_stack_cvariable_8616
from inertia.lowering.stack_variable_coordinates import (
    record_stack_variable_coordinate_alias_8616,
    record_stack_variable_coordinate_projection_8616,
)
from inertia.semantics.callsite_summary import CallsitePushSourceKind8616, CallsiteSummary8616
from inertia.validation.validation_calls import validate_call_argument_classes_8616


class _Codegen:
    def __init__(self) -> None:
        self._next_index = 0
        self._inertia_callsite_summaries: dict[int, CallsiteSummary8616] = {}
        self.cstyle_null_cmp = False
        self.project = SimpleNamespace(arch=ArchX86())

    def next_idx(self, _kind: str) -> int:
        index = self._next_index
        self._next_index += 1
        return index
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def _summary() -> CallsiteSummary8616:
    address_source = (
        "expr",
        ("bp", 6),
        (("add_source", ("expr", ("bp", -2), (("shl", 1),))),),
    )
    return CallsiteSummary8616(
        callsite_addr=0x1010,
        target_addr=0x2000,
        return_addr=0x1013,
        kind="direct_near",
        arg_count=2,
        arg_widths=(2, 2),
        stack_cleanup=4,
        return_register="ax",
        return_used=True,
        push_arg_sources=(("imm", 104), ("seg_indirect", "ds", 2, address_source)),
        logical_arg_classes=(),
    )


def _byte_source_summary() -> CallsiteSummary8616:
    return CallsiteSummary8616(
        callsite_addr=0x1030,
        target_addr=0x2000,
        return_addr=0x1033,
        kind="direct_near",
        arg_count=1,
        arg_widths=(2,),
        stack_cleanup=2,
        return_register="ax",
        return_used=False,
        push_arg_sources=(("bp", 5, 1),),
        logical_arg_classes=(),
    )


def _call_with_first_argument(codegen: _Codegen, first_argument: object) -> CFunctionCall:
    call = CFunctionCall(
        "consume",
        None,
        [first_argument, CConstant(104, SimTypeShort(False), codegen=codegen)],
        tags={"ins_addr": 0x1010},
        codegen=codegen,
    )
    codegen._inertia_callsite_summaries[id(call)] = _summary()
    return call


def test_word_copy_dependencies_replay_push_origin_and_live_definitions() -> None:
    from dataclasses import replace

    from angr.analyses.decompiler.structured_codegen.c import (
        CAssignment,
        CExpressionStatement,
        CMultiStatementExpression,
    )

    from inertia.validation.call_argument_copy_dependencies import call_argument_copy_dependencies_8616

    codegen = _Codegen()
    byte = SimTypeChar(False).with_arch(codegen.project.arch)
    word = SimTypeShort(False).with_arch(codegen.project.arch)

    def variable(offset, size, ty):
        return CVariable(SimStackVariable(offset, size, region=0x1000, base="bp"),
                         variable_type=ty, codegen=codegen)

    source = variable(6, 2, word)
    low = variable(-4, 1, byte)
    high = variable(-3, 1, byte)
    pushed = {"ins_addr": 0x1004}
    low_store = CAssignment(low, source, tags=dict(pushed), codegen=codegen)
    high_store = CAssignment(high, source, tags=dict(pushed), codegen=codegen)
    argument = CBinaryOp("Or", low, high, codegen=codegen)
    call = _call_with_first_argument(codegen, argument)
    codegen._inertia_callsite_summaries[id(call)] = replace(
        _summary(), push_arg_sources=(("imm", 104), ("bp", 6, 2)),
        push_arg_instruction_addrs=(0x1002, 0x1004),
    )
    wrapper = CMultiStatementExpression(CStatements([], codegen=codegen), call, codegen=codegen)
    body = CStatements([low_store, high_store, CExpressionStatement(wrapper, codegen=codegen)], codegen=codegen)

    def dependencies():
        return call_argument_copy_dependencies_8616(body, call, argument, 0x1004, lambda node: node.variable.offset)

    assert dependencies() == (6,)
    assert validate_call_argument_classes_8616(codegen, body).passed
    high_store.rhs = variable(8, 2, word)
    assert dependencies() == (6, 8)
    assert not validate_call_argument_classes_8616(codegen, body).passed
    high_store.rhs = source
    high_store.tags["ins_addr"] = 0x1005
    assert dependencies() is None
    high_store.tags["ins_addr"] = 0x1004
    body.statements.insert(2, CAssignment(low, source, codegen=codegen))
    assert dependencies() is None


def test_call_argument_source_validation_accepts_exact_stack_dependencies() -> None:
    codegen = _Codegen()
    short_type = SimTypeShort(False)
    pointer_type = SimTypePointer(short_type).with_arch(codegen.project.arch)
    argument = CVariable(
        SimStackVariable(6, 2, base="bp", name="arg_5"),
        variable_type=pointer_type,
        codegen=codegen,
    )
    index = CVariable(
        SimStackVariable(-2, 2, base="bp", name="local_2"),
        variable_type=short_type,
        codegen=codegen,
    )
    indexed = CIndexedVariable(argument, index, variable_type=short_type, codegen=codegen)
    call = _call_with_first_argument(codegen, indexed)

    report = validate_call_argument_classes_8616(codegen, CStatements([call], codegen=codegen))

    assert report.passed
    assert report.classified_fact_count == 1
    assert report.materialized_count == 1


def test_call_argument_source_validation_uses_machine_bp_projection() -> None:
    codegen = _Codegen()
    short_type = SimTypeShort(False)
    producer_variable = SimStackVariable(-4, 2, base="bp", name="local_2")
    producer_cvar = CVariable(
        producer_variable,
        variable_type=short_type,
        codegen=codegen,
    )
    variable = SimStackVariable(-4, 2, base="bp", name="local_2")
    argument = CVariable(
        variable,
        variable_type=short_type,
        codegen=codegen,
    )
    call = CFunctionCall(
        "consume",
        None,
        [argument],
        tags={"ins_addr": 0x1040},
        codegen=codegen,
    )
    codegen._inertia_callsite_summaries[id(call)] = CallsiteSummary8616(
        callsite_addr=0x1040,
        target_addr=0x2000,
        return_addr=0x1043,
        kind="direct_near",
        arg_count=1,
        arg_widths=(2,),
        stack_cleanup=2,
        return_register=None,
        return_used=False,
        push_arg_sources=(("bp", -2, 2),),
    )
    record_stack_variable_coordinate_projection_8616(
        codegen,
        variable=producer_variable,
        cvar=producer_cvar,
        bp_offset=-2,
        entry_sp_offset=-4,
        size=2,
    )
    record_stack_variable_coordinate_alias_8616(
        codegen,
        bp_offset=-2,
        size=2,
        variable=variable,
    )

    report = validate_call_argument_classes_8616(
        codegen,
        CStatements([call], codegen=codegen),
    )

    assert report.passed
    assert report.materialized_count == 1


def test_call_argument_source_validation_uses_typed_function_coordinate_delta() -> None:
    codegen = _Codegen()
    short_type = SimTypeShort(False)
    formal = CVariable(
        SimStackVariable(2, 2, base="bp", name="arg_4"),
        variable_type=short_type,
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        arg_list=(formal,),
        functy=SimTypeFunction((short_type,), short_type),
    )
    local_argument = CVariable(
        SimStackVariable(-0x2E, 2, base="bp", name="local_2c"),
        variable_type=short_type,
        codegen=codegen,
    )
    call = CFunctionCall(
        "consume",
        None,
        [local_argument],
        tags={"ins_addr": 0x1040},
        codegen=codegen,
    )
    codegen._inertia_callsite_summaries[id(call)] = CallsiteSummary8616(
        callsite_addr=0x1040,
        target_addr=0x2000,
        return_addr=0x1043,
        kind="direct_near",
        arg_count=1,
        arg_widths=(2,),
        stack_cleanup=2,
        return_register=None,
        return_used=False,
        push_arg_sources=(("bp", -0x2C, 2),),
    )

    report = validate_call_argument_classes_8616(
        codegen,
        CStatements([call], codegen=codegen),
    )

    assert report.passed
    assert report.materialized_count == 1


def test_call_argument_source_validation_refuses_recycled_constant_pointer() -> None:
    codegen = _Codegen()
    wrong_argument = CConstant(104, SimTypeShort(False), codegen=codegen)
    call = _call_with_first_argument(codegen, wrong_argument)

    report = validate_call_argument_classes_8616(codegen, CStatements([call], codegen=codegen))

    assert report.passed is False
    assert report.classified_fact_count == 1
    assert report.materialized_count == 0
    assert report.issue_tokens() == (
        "call-argument-source:stack-dependency-mismatch:callsite=0x1010:"
        "target=0x2000:arg=0:expected-bp=-0x2,+0x6:actual-bp=none",
    )


def test_call_argument_source_validation_refuses_recycled_call_node_id() -> None:
    codegen = _Codegen()
    short_type = SimTypeShort(False)
    pointer_type = SimTypePointer(short_type).with_arch(codegen.project.arch)
    wrong_call = CFunctionCall(
        "consume",
        None,
        [CConstant(104, short_type, codegen=codegen), CConstant(104, short_type, codegen=codegen)],
        tags={"ins_addr": 0x1020},
        codegen=codegen,
    )
    argument = CVariable(
        SimStackVariable(6, 2, base="bp", name="arg_5"),
        variable_type=pointer_type,
        codegen=codegen,
    )
    index = CVariable(
        SimStackVariable(-2, 2, base="bp", name="local_2"),
        variable_type=short_type,
        codegen=codegen,
    )
    right_call = CFunctionCall(
        "consume",
        None,
        [CIndexedVariable(argument, index, variable_type=short_type, codegen=codegen), CConstant(104, short_type, codegen=codegen)],
        tags={"ins_addr": 0x1010},
        codegen=codegen,
    )
    codegen._inertia_callsite_summaries[id(wrong_call)] = _summary()

    report = validate_call_argument_classes_8616(
        codegen,
        CStatements([wrong_call, right_call], codegen=codegen),
    )

    assert report.passed
    assert report.classified_fact_count == 1
    assert report.materialized_count == 1


def test_containing_stack_source_sees_object_created_during_same_call_pass() -> None:
    codegen = _Codegen()
    codegen.cfunc = SimpleNamespace(arg_list=(), statements=None, variables_in_use={})
    argument = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )

    selected = containing_stack_cvariable_8616(codegen, {4: argument}, offset=5, size_hint=2)

    assert selected is argument


def test_containing_stack_source_sees_declared_function_argument() -> None:
    codegen = _Codegen()
    argument = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(arg_list=(argument,), statements=None, variables_in_use={})

    selected = containing_stack_cvariable_8616(codegen, {}, offset=5, size_hint=2)

    assert selected is argument


def test_containing_stack_source_prefers_exact_word_over_wider_overlap() -> None:
    codegen = _Codegen()
    argument = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    overlapping = CVariable(
        SimStackVariable(2, 4, base="bp", name="local_2"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        arg_list=(argument,),
        statements=None,
        variables_in_use={overlapping.variable: overlapping},
    )

    selected = containing_stack_cvariable_8616(codegen, {}, offset=4, size_hint=2)

    assert selected is argument


def test_containing_stack_source_prefers_exact_width_at_same_offset() -> None:
    codegen = _Codegen()
    exact = CVariable(
        SimStackVariable(-2, 2, base="bp", name="err"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    widened = CVariable(
        SimStackVariable(-2, 4, base="bp", name="err"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    codegen.cfunc = SimpleNamespace(
        arg_list=(),
        statements=None,
        variables_in_use={widened.variable: widened, exact.variable: exact},
    )

    selected = containing_stack_cvariable_8616(codegen, {}, offset=-2, size_hint=2)

    assert selected is exact


def test_call_argument_source_validation_accepts_high_byte_projection() -> None:
    codegen = _Codegen()
    short_type = SimTypeShort(False)
    argument = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4"),
        variable_type=short_type,
        codegen=codegen,
    )
    high_byte = CBinaryOp(
        "Shr",
        argument,
        CConstant(8, short_type, codegen=codegen),
        codegen=codegen,
    )
    call = CFunctionCall(
        "consume",
        None,
        [high_byte],
        tags={"ins_addr": 0x1030},
        codegen=codegen,
    )
    codegen._inertia_callsite_summaries[id(call)] = _byte_source_summary()

    report = validate_call_argument_classes_8616(codegen, CStatements([call], codegen=codegen))

    assert report.passed
    assert report.materialized_count == 1


def test_call_argument_source_validation_refuses_wrong_high_byte_projection() -> None:
    codegen = _Codegen()
    short_type = SimTypeShort(False)
    overlapping = CVariable(
        SimStackVariable(2, 4, base="bp", name="local_2"),
        variable_type=short_type,
        codegen=codegen,
    )
    wrong_high_byte = CBinaryOp(
        "Shr",
        overlapping,
        CConstant(8, short_type, codegen=codegen),
        codegen=codegen,
    )
    call = CFunctionCall(
        "consume",
        None,
        [wrong_high_byte],
        tags={"ins_addr": 0x1030},
        codegen=codegen,
    )
    codegen._inertia_callsite_summaries[id(call)] = _byte_source_summary()

    report = validate_call_argument_classes_8616(codegen, CStatements([call], codegen=codegen))

    assert report.passed is False
    assert report.issue_tokens() == (
        "call-argument-source:stack-dependency-mismatch:callsite=0x1030:"
        "target=0x2000:arg=0:expected-bp=+0x5:actual-bp=+0x3",
    )


def _object_field_address_call(*, field_offset: int, expected_offset: int) -> tuple[_Codegen, CFunctionCall]:
    """A callee receives the address of one field of a sixteen-byte call-addressed frame object.

    The object is alias-proven storage: angr holds its entry-SP coordinate (machine BP-2) and the
    coordinate owner projects it onto machine BP-16, where the frame-object pass declares it.
    """
    codegen = _Codegen()
    byte_type = SimTypeChar(False)
    struct_type = SimStruct(
        {"field_8": byte_type, "field_9": byte_type}, name="inertia_stack_object_16_8b_9b", pack=True
    )
    base_variable = SimStackVariable(-18, 16, base="bp", name="local_10")
    base = CVariable(base_variable, variable_type=struct_type, codegen=codegen)
    record_stack_variable_coordinate_projection_8616(
        codegen,
        variable=base_variable,
        cvar=base,
        bp_offset=-16,
        entry_sp_offset=-18,
        size=16,
    )
    field = CVariableField(
        base,
        CStructField(struct_type, field_offset, f"field_{field_offset}", codegen=codegen),
        var_is_ptr=False,
        codegen=codegen,
    )
    address = CUnaryOp("AddrOf", field, codegen=codegen)
    call = CFunctionCall("fill", None, [address], tags={"ins_addr": 0x22bb}, codegen=codegen)
    codegen._inertia_callsite_summaries[id(call)] = CallsiteSummary8616(
        callsite_addr=0x22bb,
        target_addr=0x2212,
        return_addr=0x22be,
        kind="direct_near",
        arg_count=1,
        arg_widths=(2,),
        stack_cleanup=2,
        return_register=None,
        return_used=False,
        push_arg_sources=((CallsitePushSourceKind8616.BP_ADDRESS.value, expected_offset),),
        logical_arg_classes=(),
    )
    return codegen, call


def test_call_argument_source_validation_places_an_object_field_address_at_its_field_offset() -> None:
    """``&object.field_8`` is the address of machine BP-8, not of the object's base machine BP-16."""
    codegen, call = _object_field_address_call(field_offset=8, expected_offset=-8)

    report = validate_call_argument_classes_8616(codegen, CStatements([call], codegen=codegen))

    assert report.passed
    assert report.materialized_count == 1


def test_call_argument_source_validation_refuses_another_field_of_the_object() -> None:
    """The field offset is part of the identity: field_9 is machine BP-7 and cannot stand in for BP-8."""
    codegen, call = _object_field_address_call(field_offset=9, expected_offset=-8)

    report = validate_call_argument_classes_8616(codegen, CStatements([call], codegen=codegen))

    assert report.passed is False
    assert report.issue_tokens() == (
        "call-argument-source:stack-dependency-mismatch:callsite=0x22bb:"
        "target=0x2212:arg=0:expected-bp=-0x8:actual-bp=-0x7",
    )


def test_call_argument_source_validation_keeps_a_pointer_field_on_the_pointer_storage() -> None:
    """``p->field`` reads the pointer: the dependency is the pointer argument, not a stack field range."""
    codegen = _Codegen()
    byte_type = SimTypeChar(False)
    struct_type = SimStruct({"field_8": byte_type}, name="inertia_stack_object_16_8b", pack=True)
    pointer_type = SimTypePointer(struct_type).with_arch(codegen.project.arch)
    pointer = CVariable(
        SimStackVariable(4, 2, base="bp", name="arg_4"),
        variable_type=pointer_type,
        codegen=codegen,
    )
    through_pointer = CVariableField(
        pointer,
        CStructField(struct_type, 8, "field_8", codegen=codegen),
        var_is_ptr=True,
        codegen=codegen,
    )
    call = CFunctionCall("consume", None, [through_pointer], tags={"ins_addr": 0x22bb}, codegen=codegen)
    codegen._inertia_callsite_summaries[id(call)] = CallsiteSummary8616(
        callsite_addr=0x22bb,
        target_addr=0x2212,
        return_addr=0x22be,
        kind="direct_near",
        arg_count=1,
        arg_widths=(2,),
        stack_cleanup=2,
        return_register=None,
        return_used=False,
        push_arg_sources=((CallsitePushSourceKind8616.BP_VALUE.value, 4, 2),),
        logical_arg_classes=(),
    )

    report = validate_call_argument_classes_8616(codegen, CStatements([call], codegen=codegen))

    assert report.passed
    assert report.materialized_count == 1
