"""Call-addressed frame objects take the byte extent their callees reach."""

from dataclasses import replace
from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CFunctionCall,
    CIfElse,
    CIndexedVariable,
    CReturn,
    CStatements,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimStruct, SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.lowering import call_addressed_frame_objects as objects
from inertia.lowering.call_addressed_frame_objects import (
    CallAddressedFrameObjectFailure8616,
    CalleeWrittenFrameRange8616,
    call_addressed_frame_objects_materialized_8616,
    frame_object_address_operand_8616,
    lower_call_addressed_frame_objects_8616,
    stack_range_inside_frame_object_8616,
)
from inertia.lowering.stack_variable_coordinates import (
    machine_bp_offset_for_stack_variable_8616,
    record_stack_variable_coordinate_projection_8616,
    stack_variable_coordinate_registry_8616,
)
from inertia.semantics.callsite_summary import CallsiteSummary8616
from inertia.semantics.pointer_parameter_access_spans import (
    PointerParameterAccessSpan8616,
    PointerParameterAccessSpanEvidence8616,
    PointerParameterAccessSpanFailure8616,
    PointerParameterAccessSpanStats8616,
    PointerParameterStore8616,
    PointerParameterStoreEvidence8616,
)

_CALLEE = 0x3000
_CALLSITE = 0x1035
_BASE_BP = -14
_TAG_BP = -12


class _Types:
    def __init__(self):
        self.values = {}

    def __setitem__(self, name, value):
        self.values[name] = value


class _VariableManager:
    def __init__(self):
        self.types = _Types()
        self.variable_to_types = {}
        self.unified_variables = {}

    def set_variable_type(self, variable, type_, **_kwargs):
        self.variable_to_types[variable] = type_

    def unified_variable(self, variable):
        return self.unified_variables.get(variable)


class _CFunction:
    def __init__(self, statements, variables_in_use):
        self.addr = 0x1000
        self.statements = statements
        self.variables_in_use = variables_in_use
        self.unified_local_vars = {}
        self.variable_manager = _VariableManager()
        self.refresh_count = 0

    def refresh(self):
        self.refresh_count += 1


class _Codegen:
    def __init__(self):
        self._next_idx = 0
        self.project = SimpleNamespace(arch=Arch86_16(), _inertia_pointer_parameter_access_spans_8616={})
        self.cstyle_null_cmp = False
        self.show_local_types = False
        self.show_casts = False
        self.stmt_comments = {}
        self.ins_comments = {}
        self.expr_comments = {}
        self.display_vvar_ids = False
        self.use_compound_assignments = False
        self.const_formats = {}

    def next_idx(self, _name):
        self._next_idx += 1
        return self._next_idx
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def _complete(*spans: PointerParameterAccessSpan8616, count: int = 12) -> PointerParameterAccessSpanEvidence8616:
    return PointerParameterAccessSpanEvidence8616(
        function_addr=_CALLEE,
        spans=tuple(spans),
        stats=PointerParameterAccessSpanStats8616(
            raw_fact_count=sum(span.loads + span.stores for span in spans) or 1,
            normalized_fact_count=sum(span.loads + span.stores for span in spans) or 1,
            classified_fact_count=sum(span.loads + span.stores for span in spans) or 1,
            materialized_count=len(spans),
        ),
        instruction_count=count,
    )


def _fixture(*, span_end: int = 4, push_sources=(("bp_addr", _BASE_BP),), arg_count: int = 1):
    """A caller whose word and tag slots are passed to a callee by address.

    The angr variables use entry-SP offsets two bytes above their machine-BP
    coordinates, as the real pipeline's frame does.
    """
    codegen = _Codegen()
    base_variable = SimStackVariable(_BASE_BP + 2, 2, base="bp", name="local_e", region=0x1000)
    tag_variable = SimStackVariable(_TAG_BP + 2, 2, base="bp", name="local_c", region=0x1000)
    word_type = SimTypeShort(False)
    base = CVariable(base_variable, variable_type=word_type, codegen=codegen)
    tag = CVariable(tag_variable, variable_type=word_type, codegen=codegen)
    byte_pointer = SimTypePointer(SimTypeChar(False)).with_arch(codegen.project.arch)
    call = CFunctionCall(
        "sub_3000", None, [CUnaryOp("Reference", base, codegen=codegen)], codegen=codegen,
    )
    statements = CStatements(
        [
            CAssignment(tag, CConstant(564, word_type, codegen=codegen), codegen=codegen),
            CAssignment(
                CIndexedVariable(
                    CTypeCast(None, byte_pointer, CUnaryOp("Reference", base, codegen=codegen), codegen=codegen),
                    CConstant(1, SimTypeChar(False), codegen=codegen),
                    codegen=codegen,
                ),
                CConstant(0x85, SimTypeChar(False), codegen=codegen),
                codegen=codegen,
            ),
            call,
            CIfElse(
                [(
                    CBinaryOp("CmpEQ", tag, CConstant(564, word_type, codegen=codegen), codegen=codegen),
                    CStatements([CReturn(CConstant(255, word_type, codegen=codegen), codegen=codegen)], codegen=codegen),
                )],
                codegen=codegen,
            ),
        ],
        codegen=codegen,
    )
    codegen.cfunc = _CFunction(statements, {base_variable: base, tag_variable: tag})
    for variable, cvar, bp_offset in ((base_variable, base, _BASE_BP), (tag_variable, tag, _TAG_BP)):
        record_stack_variable_coordinate_projection_8616(
            codegen, variable=variable, cvar=cvar, bp_offset=bp_offset, entry_sp_offset=variable.offset,
            size=variable.size,
        )
    codegen._inertia_callsite_summaries = {
        id(call): CallsiteSummary8616(
            callsite_addr=_CALLSITE, target_addr=_CALLEE, return_addr=0x103A, kind="near", arg_count=arg_count,
            arg_widths=(2,) * arg_count, stack_cleanup=2 * arg_count, return_register="ax", return_used=False,
            push_arg_sources=tuple(push_sources),
        ),
    }
    codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE] = _complete(
        PointerParameterAccessSpan8616(4, 0, span_end, 3, 1),
    )
    return codegen, base_variable, tag_variable


def _walk(root):
    from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

    return list(_iter_c_nodes_deep_8616(root))


def _fields(codegen, base_variable) -> list[CVariableField]:
    return [
        node for node in _walk(codegen.cfunc.statements)
        if isinstance(node, CVariableField) and node.variable.variable is base_variable
    ]


def test_the_word_and_tag_slots_become_one_object_the_callee_reaches() -> None:
    codegen, base_variable, tag_variable = _fixture()

    changed = lower_call_addressed_frame_objects_8616(codegen)

    assert changed is True
    fields = _fields(codegen, base_variable)
    assert sorted(node.field.offset for node in fields) == [0, 2, 2]
    struct_type = codegen.cfunc.variable_manager.variable_to_types[base_variable]
    assert isinstance(struct_type, SimStruct)
    arch_bound = struct_type.with_arch(codegen.project.arch)
    assert [(name, offset) for name, offset in arch_bound.offsets.items()] == [("field_0", 0), ("field_2", 2)]
    assert [field.size for field in arch_bound.fields.values()] == [16, 16]
    assert arch_bound.size == 32
    assert base_variable.size == 4
    assert tag_variable not in codegen.cfunc.variables_in_use
    assert base_variable in codegen.cfunc.variables_in_use
    assert codegen.show_local_types is True
    store, byte_store, call_node, branch = codegen.cfunc.statements.statements
    assert store.c_repr().strip() == "local_e.field_2 = 564;"
    assert byte_store.c_repr().strip() == "(&local_e.field_0)[1] = 133;"
    # The callee reaches the whole object, so it receives the object's own address.
    assert call_node.c_repr().strip() == "sub_3000(&local_e)"
    assert branch.condition_and_nodes[0][0].c_repr() == "local_e.field_2 == 564"
    stats = codegen._inertia_call_addressed_frame_object_stats_8616
    assert (stats.raw_fact_count, stats.normalized_fact_count, stats.classified_fact_count) == (1, 1, 1)
    assert stats.materialized_count == 1
    assert stats.failure_count == 0
    assert codegen._inertia_call_addressed_frame_object_refusals_8616 == ()
    assert len(codegen._inertia_call_addressed_frame_object_facts_8616) == 1
    # A frame object is its callee's input, never a call-output object.
    assert not hasattr(codegen, "_inertia_call_output_stack_object_facts_8616")


def test_the_object_releases_the_member_slot_projections() -> None:
    """The tag slot's storage is the object's now: its former scalar must not answer for that range."""
    codegen, base_variable, tag_variable = _fixture()
    registry = stack_variable_coordinate_registry_8616(codegen)
    assert registry.for_bp_range(_TAG_BP, 2) is not None

    lower_call_addressed_frame_objects_8616(codegen)

    registry = stack_variable_coordinate_registry_8616(codegen)
    assert registry.for_bp_range(_TAG_BP, 2) is None
    assert registry.for_variable(tag_variable) is None
    owner = registry.containing_bp_range(_TAG_BP, 2)
    assert owner is not None and owner.variable is base_variable
    assert (owner.bp_offset, owner.size) == (_BASE_BP, 4)


def test_a_member_becomes_a_field_while_its_own_projection_still_answers() -> None:
    """A slot whose machine-BP range numbers a member's entry-SP offset must not hide the member.

    The tag's entry-SP offset is ``-10``. A bystander slot at machine ``BP-10``
    answers the raw-range question with that number, so once the object has
    released the tag's own projection the coordinate owner refuses to place the
    tag: its fallback cannot choose between a raw machine-BP slot and a subview
    of the object. Member uses become fields while their own projections still
    answer; the projections are released only afterwards.
    """
    codegen, _base_variable, tag_variable = _fixture()
    bystander = SimStackVariable(-12, 2, base="bp", name="local_a", region=0x1000)
    record_stack_variable_coordinate_projection_8616(
        codegen,
        variable=bystander,
        cvar=CVariable(bystander, variable_type=SimTypeShort(False), codegen=codegen),
        bp_offset=-10,
        entry_sp_offset=-12,
        size=2,
    )

    changed = lower_call_addressed_frame_objects_8616(codegen)

    assert changed is True
    store, _byte_store, _call_node, branch = codegen.cfunc.statements.statements
    assert store.c_repr().strip() == "local_e.field_2 = 564;"
    assert branch.condition_and_nodes[0][0].c_repr() == "local_e.field_2 == 564"
    assert [node for node in _walk(codegen.cfunc.statements) if isinstance(node, CVariable) and node.variable is tag_variable] == []
    registry = stack_variable_coordinate_registry_8616(codegen)
    assert registry.for_bp_range(_TAG_BP, 2) is None
    assert registry.for_bp_range(-10, 2) is not None
    assert registry.for_bp_range(-10, 2).variable is bystander


def test_a_second_run_changes_nothing() -> None:
    codegen, base_variable, _tag_variable = _fixture()
    assert lower_call_addressed_frame_objects_8616(codegen) is True
    before = [statement.c_repr() for statement in codegen.cfunc.statements.statements[:3]]

    assert lower_call_addressed_frame_objects_8616(codegen) is False

    assert [statement.c_repr() for statement in codegen.cfunc.statements.statements[:3]] == before
    assert len(codegen._inertia_call_addressed_frame_object_facts_8616) == 1
    assert len(_fields(codegen, base_variable)) == 3


def test_the_slots_filed_copies_grow_with_it_and_stay_its_keys() -> None:
    """angr files one slot under several equal copies of its variable: the copies stay its keys.

    A stack variable is its width as much as its offset. Grown alone, the base
    variable stops comparing equal to the copies the function filed, and the
    variable no longer finds the type and the declaration filed under them.
    Another slot keeps its width.
    """
    codegen, base_variable, _tag_variable = _fixture()
    base = codegen.cfunc.variables_in_use[base_variable]
    declaration_key = base_variable.copy()
    manager_twin = base_variable.copy()
    filed_hash = hash(declaration_key)
    base.unified_variable = declaration_key
    bystander = SimStackVariable(-24, 2, base="bp", name="local_2", region=0x1000)
    codegen.cfunc.unified_local_vars = {declaration_key: {(base, SimTypeShort(False))}}
    manager = codegen.cfunc.variable_manager
    manager.variable_to_types[declaration_key] = SimTypeShort(False)
    manager.variable_to_types[bystander] = SimTypeShort(False)
    manager.unified_variables[base_variable.copy()] = manager_twin

    assert lower_call_addressed_frame_objects_8616(codegen) is True

    assert (base_variable.size, declaration_key.size, manager_twin.size) == (4, 4, 4)
    assert declaration_key == base_variable
    assert hash(declaration_key) == filed_hash == hash(base_variable) == hash(manager_twin)
    assert isinstance(manager.variable_to_types[base_variable], SimStruct)
    entry = next(iter(codegen.cfunc.unified_local_vars[base_variable]))
    assert entry[0] is base
    assert isinstance(entry[1], SimStruct)
    # A later filing by the variable lands on the same key: one slot, one declaration.
    codegen.cfunc.unified_local_vars[base_variable] = {entry}
    assert list(codegen.cfunc.unified_local_vars) == [declaration_key]
    assert codegen.cfunc.variables_in_use[base_variable] is base
    assert (bystander.size, manager.variable_to_types[bystander]) == (2, SimTypeShort(False))


def test_a_copy_the_manager_typed_alone_grows_with_it_and_stays_its_key() -> None:
    """A copy filed only in the manager's type table is a filing of the slot too.

    A validation clone types its own copy of the slot's variable in the live
    manager before the frame object is materialized. Filed under that copy
    and grown without it, the base variable stops comparing equal to the key
    and no longer finds the struct: the declaration renders the object as
    ``int`` where the C reads its fields.
    """
    codegen, base_variable, _tag_variable = _fixture()
    typed_copy = base_variable.copy()
    filed_hash = hash(typed_copy)
    manager = codegen.cfunc.variable_manager
    manager.variable_to_types[typed_copy] = SimTypeShort(False)

    assert lower_call_addressed_frame_objects_8616(codegen) is True

    assert (typed_copy.size, base_variable.size) == (4, 4)
    assert hash(typed_copy) == filed_hash == hash(base_variable)
    assert typed_copy == base_variable
    assert isinstance(manager.variable_to_types[base_variable], SimStruct)


def test_an_extent_the_base_fills_alone_leaves_the_frame_alone() -> None:
    codegen, base_variable, tag_variable = _fixture(span_end=2)

    assert lower_call_addressed_frame_objects_8616(codegen) is False

    assert codegen.cfunc.variable_manager.variable_to_types == {}
    assert tag_variable in codegen.cfunc.variables_in_use
    assert base_variable.size == 2
    assert codegen._inertia_call_addressed_frame_object_refusals_8616 == ()


def test_an_extent_that_cuts_a_slot_refuses_and_keeps_the_slots() -> None:
    codegen, _base_variable, tag_variable = _fixture(span_end=3)

    assert lower_call_addressed_frame_objects_8616(codegen) is False

    refusal = codegen._inertia_call_addressed_frame_object_refusals_8616[0]
    assert refusal.failure is CallAddressedFrameObjectFailure8616.SLOT_STRADDLES_OBJECT
    assert (refusal.callsite_addr, refusal.callee_addr, refusal.base_offset) == (_CALLSITE, _CALLEE, _BASE_BP)
    assert tag_variable in codegen.cfunc.variables_in_use
    assert codegen.cfunc.variable_manager.variable_to_types == {}


@pytest.mark.parametrize(
    ("span", "failure"),
    [
        (PointerParameterAccessSpan8616(4, 2, 4, 1, 0), CallAddressedFrameObjectFailure8616.OBJECT_BELOW_ADDRESS),
    ],
)
def test_a_callee_reaching_below_the_address_refuses(span, failure) -> None:
    codegen, _base_variable, tag_variable = _fixture()
    codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE] = _complete(span)

    assert lower_call_addressed_frame_objects_8616(codegen) is False

    assert codegen._inertia_call_addressed_frame_object_refusals_8616[0].failure is failure
    assert tag_variable in codegen.cfunc.variables_in_use


def test_an_unproven_callee_extent_keeps_the_slots_and_names_the_cause() -> None:
    codegen, _base_variable, tag_variable = _fixture()
    codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE] = PointerParameterAccessSpanEvidence8616(
        function_addr=_CALLEE, failure=PointerParameterAccessSpanFailure8616.INDEXED_ACCESS,
        stats=PointerParameterAccessSpanStats8616(raw_fact_count=1, normalized_fact_count=1, failure_count=1),
        instruction_count=9,
    )

    assert lower_call_addressed_frame_objects_8616(codegen) is False

    refusal = codegen._inertia_call_addressed_frame_object_refusals_8616[0]
    assert refusal.failure is CallAddressedFrameObjectFailure8616.CALLEE_EXTENT_UNPROVEN
    assert refusal.cause is PointerParameterAccessSpanFailure8616.INDEXED_ACCESS
    assert tag_variable in codegen.cfunc.variables_in_use


def test_a_callee_that_never_dereferences_the_argument_changes_nothing() -> None:
    codegen, _base_variable, tag_variable = _fixture()
    codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE] = _complete(count=6)

    assert lower_call_addressed_frame_objects_8616(codegen) is False

    assert codegen._inertia_call_addressed_frame_object_refusals_8616 == ()
    assert tag_variable in codegen.cfunc.variables_in_use


def _rebind(codegen, **changes) -> None:
    """Replace the call's callsite summary in place."""
    call = next(
        node for node in _walk(codegen.cfunc.statements)
        if isinstance(node, CFunctionCall)
    )
    summary = next(iter(codegen._inertia_callsite_summaries.values()))
    del codegen._inertia_callsite_summaries[id(call)]
    codegen._inertia_callsite_summaries[id(call)] = replace(summary, **changes)


def test_the_pushed_address_binds_to_the_callee_argument_word() -> None:
    """Pushes are in push order, so the last push is the callee's first argument."""
    codegen, base_variable, _tag_variable = _fixture(
        push_sources=(("bp", _BASE_BP - 4, 2), ("bp_addr", _BASE_BP)), arg_count=2,
    )
    codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE] = _complete(
        PointerParameterAccessSpan8616(6, 0, 4, 3, 1),
    )

    assert lower_call_addressed_frame_objects_8616(codegen) is False
    assert codegen._inertia_call_addressed_frame_object_refusals_8616 == ()

    codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE] = _complete(
        PointerParameterAccessSpan8616(4, 0, 4, 3, 1),
    )

    assert lower_call_addressed_frame_objects_8616(codegen) is True

    assert len(_fields(codegen, base_variable)) == 3


def test_an_address_of_the_callers_own_argument_is_refused() -> None:
    codegen, _base_variable, _tag_variable = _fixture(push_sources=(("bp_addr", 8),))

    assert lower_call_addressed_frame_objects_8616(codegen) is False

    assert codegen._inertia_call_addressed_frame_object_refusals_8616[0].failure is CallAddressedFrameObjectFailure8616.ARGUMENT_OBJECT


def test_a_call_without_a_direct_target_is_a_typed_refusal() -> None:
    codegen, _base_variable, tag_variable = _fixture()
    _rebind(codegen, target_addr=None)

    assert lower_call_addressed_frame_objects_8616(codegen) is False

    assert codegen._inertia_call_addressed_frame_object_refusals_8616[0].failure is CallAddressedFrameObjectFailure8616.CALL_TARGET_UNPROVEN
    assert tag_variable in codegen.cfunc.variables_in_use


def test_callee_extents_are_computed_once_per_project(monkeypatch: pytest.MonkeyPatch) -> None:
    codegen, _base_variable, _tag_variable = _fixture()
    del codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE]
    calls: list[int] = []
    evidence = _complete(PointerParameterAccessSpan8616(4, 0, 2, 1, 0), count=5)
    monkeypatch.setattr(
        objects, "collect_pointer_parameter_access_spans_8616",
        lambda project, address: calls.append(address) or evidence,
    )

    first = objects.callee_pointer_access_spans_8616(codegen.project, _CALLEE)
    second = objects.callee_pointer_access_spans_8616(codegen.project, _CALLEE)

    assert first is second is evidence
    assert calls == [_CALLEE]


def test_the_object_keeps_the_machine_bp_coordinates_of_its_members() -> None:
    codegen, base_variable, _tag_variable = _fixture()
    lower_call_addressed_frame_objects_8616(codegen)

    assert machine_bp_offset_for_stack_variable_8616(codegen, base_variable) == _BASE_BP


def test_a_materialized_frame_object_is_reported_to_scalar_only_consumers() -> None:
    """The legacy rewrite loop asks this before it runs over a function."""
    codegen, _base_variable, _tag_variable = _fixture()
    assert call_addressed_frame_objects_materialized_8616(codegen) is False
    assert call_addressed_frame_objects_materialized_8616(SimpleNamespace()) is False

    lower_call_addressed_frame_objects_8616(codegen)

    assert call_addressed_frame_objects_materialized_8616(codegen) is True


def test_an_extent_that_leaves_the_frame_alone_reports_nothing_materialized() -> None:
    codegen, _base_variable, _tag_variable = _fixture(span_end=2)

    lower_call_addressed_frame_objects_8616(codegen)

    assert call_addressed_frame_objects_materialized_8616(codegen) is False


def test_only_ranges_inside_the_object_are_its_members() -> None:
    """Scalar consumers ask this before resolving a stack range: only the object's bytes are owned."""
    codegen, _base_variable, _tag_variable = _fixture()
    assert stack_range_inside_frame_object_8616(codegen, -12, 2) is False
    assert stack_range_inside_frame_object_8616(SimpleNamespace(), -12, 2) is False

    lower_call_addressed_frame_objects_8616(codegen)

    assert stack_range_inside_frame_object_8616(codegen, -14, 4) is True
    assert stack_range_inside_frame_object_8616(codegen, -13, 1) is True
    assert stack_range_inside_frame_object_8616(codegen, -12, 2) is True
    assert stack_range_inside_frame_object_8616(codegen, -12, 0) is False
    assert stack_range_inside_frame_object_8616(codegen, -16, 2) is False
    assert stack_range_inside_frame_object_8616(codegen, -10, 2) is False


def _store_evidence(
    slots: dict, *, failure: PointerParameterAccessSpanFailure8616 | None = None,
) -> PointerParameterStoreEvidence8616:
    """Build one callee's closed store evidence: ``{argument word or None: store sites}``, or its refusal."""
    kept = len(slots)
    return PointerParameterStoreEvidence8616(
        function_addr=_CALLEE,
        stores=tuple(
            PointerParameterStore8616(slot, count) for slot, count in slots.items() if slot is not None
        ),
        derived_stores=slots.get(None, 0),
        failure=failure,
        stats=PointerParameterAccessSpanStats8616(
            raw_fact_count=sum(slots.values()),
            normalized_fact_count=sum(slots.values()),
            classified_fact_count=kept,
            materialized_count=0 if failure is not None else kept,
            failure_count=1 if failure is not None else 0,
        ),
        instruction_count=5,
    )


def _refused_span(failure: PointerParameterAccessSpanFailure8616) -> PointerParameterAccessSpanEvidence8616:
    return PointerParameterAccessSpanEvidence8616(
        function_addr=_CALLEE, failure=failure,
        stats=PointerParameterAccessSpanStats8616(failure_count=1), instruction_count=3,
    )


def _install_store_evidence(codegen, stores, spans=None) -> None:
    codegen.project._inertia_pointer_parameter_stores_8616 = {_CALLEE: stores}
    if spans is not None:
        codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE] = spans


def test_a_proven_storing_span_yields_the_exact_written_range() -> None:
    """A callee that stores through the addressed word writes exactly the span it reaches."""
    codegen, _base, _tag = _fixture(span_end=4)
    _install_store_evidence(codegen, _store_evidence({4: 1}))

    lower_call_addressed_frame_objects_8616(codegen)

    assert codegen._inertia_callee_written_frame_ranges_8616 == (
        CalleeWrittenFrameRange8616(_CALLSITE, _CALLEE, _BASE_BP, _BASE_BP + 4, True),
    )
    stats = codegen._inertia_callee_written_frame_range_stats_8616
    assert (stats.raw_fact_count, stats.normalized_fact_count, stats.classified_fact_count) == (1, 1, 1)
    assert stats.materialized_count == 1 and stats.failure_count == 0


def test_an_unbounded_store_through_the_word_runs_to_the_frame_pointer() -> None:
    """``dst[i] = v`` names its word but no extent: the range is the addressed byte up to BP."""
    codegen, _base, _tag = _fixture()
    _install_store_evidence(
        codegen, _store_evidence({4: 1}),
        _refused_span(PointerParameterAccessSpanFailure8616.INDEXED_ACCESS),
    )

    lower_call_addressed_frame_objects_8616(codegen)

    assert codegen._inertia_callee_written_frame_ranges_8616 == (
        CalleeWrittenFrameRange8616(_CALLSITE, _CALLEE, _BASE_BP, 0, False),
    )


def test_a_store_through_an_unnamed_argument_word_covers_every_address_argument() -> None:
    """A pointer the callee bumps loses its word; each addressed argument may then be the one written."""
    codegen, _base, _tag = _fixture()
    _install_store_evidence(
        codegen, _store_evidence({None: 1}),
        _refused_span(PointerParameterAccessSpanFailure8616.DERIVED_BASE),
    )

    lower_call_addressed_frame_objects_8616(codegen)

    assert codegen._inertia_callee_written_frame_ranges_8616 == (
        CalleeWrittenFrameRange8616(_CALLSITE, _CALLEE, _BASE_BP, 0, False),
    )


def test_a_load_only_span_is_no_written_range_even_with_a_complete_extent() -> None:
    """Reaching bytes is not writing them: a callee that only loads defines nothing."""
    codegen, _base, _tag = _fixture(span_end=4)
    codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE] = _complete(
        PointerParameterAccessSpan8616(4, 0, 4, 3, 0),
    )
    _install_store_evidence(codegen, _store_evidence({}))

    lower_call_addressed_frame_objects_8616(codegen)

    assert codegen._inertia_callee_written_frame_ranges_8616 == ()
    stats = codegen._inertia_callee_written_frame_range_stats_8616
    assert (stats.raw_fact_count, stats.normalized_fact_count, stats.classified_fact_count) == (1, 1, 1)
    assert stats.materialized_count == 0 and stats.failure_count == 0


def test_an_unproven_store_evidence_is_a_counted_failure_not_a_range() -> None:
    codegen, _base, _tag = _fixture()
    _install_store_evidence(
        codegen, _store_evidence({}, failure=PointerParameterAccessSpanFailure8616.INDIRECT_CONTROL),
    )

    lower_call_addressed_frame_objects_8616(codegen)

    assert codegen._inertia_callee_written_frame_ranges_8616 == ()
    stats = codegen._inertia_callee_written_frame_range_stats_8616
    assert (stats.raw_fact_count, stats.normalized_fact_count, stats.materialized_count, stats.failure_count) == (1, 0, 0, 1)


@pytest.mark.parametrize("slot, closed, expected", [(4, True, True), (6, True, False), (4, False, False)])
def test_indexed_read_preserves_frame_backing_without_a_written_range(slot, closed, expected):
    """An indexed input read needs physical storage, without proving any exact byte extent."""
    codegen, base, tag = _fixture()
    failure = None if closed else PointerParameterAccessSpanFailure8616.INDIRECT_CONTROL
    stores = replace(
        _store_evidence({}, failure=failure), indexed_read_slots=(slot,),
        read_stats=PointerParameterAccessSpanStats8616(1, 1, 1, 1, 0),
    )
    _install_store_evidence(codegen, stores, _refused_span(PointerParameterAccessSpanFailure8616.INDEXED_ACCESS))
    assert lower_call_addressed_frame_objects_8616(codegen) is expected
    assert codegen._inertia_callee_written_frame_ranges_8616 == ()
    if expected:
        assert base.size == -_BASE_BP
        assert tag not in codegen.cfunc.variables_in_use
        assert _TAG_BP - _BASE_BP in [node.field.offset for node in _fields(codegen, base)]
    else:
        assert tag in codegen.cfunc.variables_in_use
        assert codegen._inertia_call_addressed_frame_object_refusals_8616


def test_an_unbounded_store_over_a_lower_address_owns_up_to_the_frame_pointer() -> None:
    """Two addresses of one array reach a store the walk cannot bound: no boundary is proven between them.

    A ``fill_bytes(p, n, v)`` callee writes ``n`` bytes from the addressed byte with ``n`` unknown
    to the walk. The lower addressed byte owns every slot up to BP, the range the written-range
    ledger already names, and the higher address is an interior address of that object. The
    extent is unproven, so both arguments are member addresses: the base's is the first field.
    """
    codegen, base_variable, tag_variable = _fixture(
        push_sources=(("bp_addr", _BASE_BP), ("bp_addr", _TAG_BP)), arg_count=2,
    )
    _install_store_evidence(
        codegen, _store_evidence({4: 1, 6: 1}), _refused_span(PointerParameterAccessSpanFailure8616.INDEXED_ACCESS),
    )

    assert lower_call_addressed_frame_objects_8616(codegen) is True

    assert sorted(node.field.offset for node in _fields(codegen, base_variable)) == [0, 0, 2, 2]
    assert codegen._inertia_call_addressed_frame_object_refusals_8616 == ()
    assert stack_range_inside_frame_object_8616(codegen, _BASE_BP, -_BASE_BP) is True
    assert base_variable.size == -_BASE_BP
    assert base_variable in codegen.cfunc.variables_in_use
    assert tag_variable not in codegen.cfunc.variables_in_use


def test_an_interior_address_of_the_object_is_passed_as_its_field() -> None:
    """Later calls that address the object's base and a member slot hand the callee fields inside it.

    The extent is unproven: the object only runs up to the frame pointer, so its base is the first
    member's address and no call keeps the object variable's own address.
    """
    codegen, base_variable, tag_variable = _fixture()
    _install_store_evidence(codegen, _store_evidence({4: 1}), _refused_span(PointerParameterAccessSpanFailure8616.DERIVED_BASE))
    tag_cvar = codegen.cfunc.variables_in_use[tag_variable]
    interior_call = CFunctionCall("sub_3001", None, [CUnaryOp("Reference", tag_cvar, codegen=codegen)], codegen=codegen)
    codegen.cfunc.statements.statements.append(interior_call)
    summary = next(iter(codegen._inertia_callsite_summaries.values()))
    codegen._inertia_callsite_summaries[id(interior_call)] = replace(
        summary, callsite_addr=_CALLSITE + 5, target_addr=_CALLEE + 1, push_arg_sources=(("bp_addr", _TAG_BP),),
    )
    codegen.project._inertia_pointer_parameter_access_spans_8616[_CALLEE + 1] = _refused_span(
        PointerParameterAccessSpanFailure8616.DERIVED_BASE,
    )
    codegen.project._inertia_pointer_parameter_stores_8616[_CALLEE + 1] = _store_evidence({4: 1})

    assert lower_call_addressed_frame_objects_8616(codegen) is True

    base_call = next(
        node for node in _walk(codegen.cfunc.statements)
        if isinstance(node, CFunctionCall) and node is not interior_call
    )
    assert isinstance(base_call.args[0].operand, CVariableField)
    assert base_call.args[0].operand.variable.variable is base_variable
    assert base_call.args[0].operand.field.offset == 0
    address = interior_call.args[0]
    assert isinstance(address.operand, CVariableField)
    assert address.operand.variable.variable is base_variable
    assert address.operand.field.offset == _TAG_BP - _BASE_BP
    assert codegen._inertia_call_addressed_frame_object_refusals_8616 == ()


def _field_operand(codegen, machine_bp_offset):
    operand = frame_object_address_operand_8616(codegen, machine_bp_offset)
    assert isinstance(operand, CVariableField)
    assert operand.var_is_ptr is False
    return operand


def test_an_address_inside_an_object_of_unproven_extent_is_its_members_address() -> None:
    """The object only runs up to the frame pointer: every address in it, the base included, is a member's.

    An offset inside a field starts no member: nothing is named for it, and the consumer's own
    resolution stands instead of a guessed address.
    """
    codegen, base_variable, _tag_variable = _fixture()
    _install_store_evidence(
        codegen, _store_evidence({4: 1}), _refused_span(PointerParameterAccessSpanFailure8616.DERIVED_BASE),
    )

    assert lower_call_addressed_frame_objects_8616(codegen) is True

    base = _field_operand(codegen, _BASE_BP)
    assert base.variable.variable is base_variable
    assert base.field.offset == 0
    tag = _field_operand(codegen, _TAG_BP)
    assert tag.variable.variable is base_variable
    assert tag.field.offset == _TAG_BP - _BASE_BP
    assert frame_object_address_operand_8616(codegen, _BASE_BP + 1) is None
    assert frame_object_address_operand_8616(codegen, _BASE_BP - 1) is None


def test_the_base_of_an_object_of_proven_extent_is_the_object_itself() -> None:
    """The callee's access walk closed the extent: the callee receives the object's own address."""
    codegen, base_variable, _tag_variable = _fixture(span_end=4)

    assert lower_call_addressed_frame_objects_8616(codegen) is True

    assert frame_object_address_operand_8616(codegen, _BASE_BP) is None
    tag = _field_operand(codegen, _TAG_BP)
    assert tag.variable.variable is base_variable
    assert tag.field.offset == _TAG_BP - _BASE_BP
    assert frame_object_address_operand_8616(codegen, _BASE_BP - 1) is None
    assert frame_object_address_operand_8616(codegen, _TAG_BP + 1) is None


def test_a_store_through_another_argument_word_names_no_range() -> None:
    """The callee writes through its second pointer only: the first argument's bytes stay unchecked-by-us."""
    codegen, _base, _tag = _fixture(
        push_sources=(("bp_addr", _BASE_BP), ("bp_addr", _TAG_BP)), arg_count=2,
    )
    _install_store_evidence(codegen, _store_evidence({4: 1}))

    lower_call_addressed_frame_objects_8616(codegen)

    # Argument index 1 is the callee's first word (BP+4); the fixture's span for it stores bytes 0..3.
    assert codegen._inertia_callee_written_frame_ranges_8616 == (
        CalleeWrittenFrameRange8616(_CALLSITE, _CALLEE, _TAG_BP, _TAG_BP + 4, True),
    )
