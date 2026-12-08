"""Focused tests for conservative x86-16 local declaration cleanup."""

from __future__ import annotations

from types import SimpleNamespace

import archinfo
import pytest
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeArray, SimTypeInt, SimTypePointer, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.postprocess.optimization.dce import _dead_code_elimination_8616
from inertia.postprocess.optimization.local_declarations import (
    SEGMENT_ARGUMENT_RENDER_LIMIT_8616,
    SegmentOffsetNamingRefusal8616,
    dedupe_equivalent_stack_local_declarations_8616,
    name_long_segmented_access_offsets_8616,
    prune_dce_proven_declarations_8616,
    prune_unreferenced_scalar_declarations_8616,
)


@pytest.mark.parametrize("reference", ["none", "body", "argument", "alias"])
def test_scalar_declaration_retirement_preserves_references(reference: str) -> None:
    """Only an orphan scalar leaves both declaration inventories."""
    codegen = _FakeCodegen()
    variable = SimStackVariable(-4, 2, base="bp", ident="orphan", name="local_word")
    cvar = _stack_cvar(variable, codegen)
    live = cvar
    if reference == "alias":
        live = _stack_cvar(SimStackVariable(-4, 2, base="bp", ident="other", name="other_word"), codegen)
    retval = live if reference in {"body", "alias"} else None
    statements = structured_c.CStatements([structured_c.CReturn(retval, codegen=codegen)], codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=statements, arg_list=[live] if reference == "argument" else [],
        variables_in_use={variable: cvar}, unified_local_vars={variable: {(cvar, cvar.variable_type)}},
    )
    assert prune_unreferenced_scalar_declarations_8616(codegen) is (reference == "none")
    assert bool(codegen.cfunc.variables_in_use) is (reference != "none")
    assert bool(codegen.cfunc.unified_local_vars) is (reference != "none")


@pytest.mark.parametrize("type_kind", ["unknown", "array", "pointer"])
def test_non_scalar_declarations_remain_unknown(type_kind: str) -> None:
    """Unknown or potentially evaluating declarators are never retired as scalars."""
    codegen = _FakeCodegen()
    variable = SimStackVariable(-4, 2, base="bp", ident="keep", name="keep_local")
    cvar = _stack_cvar(variable, codegen)
    cvar.variable_type = {
        "unknown": None,
        "array": SimTypeArray(SimTypeShort(False), 4),
        "pointer": SimTypePointer(SimTypeShort(False)),
    }[type_kind]
    codegen.cfunc = SimpleNamespace(
        statements=structured_c.CStatements([structured_c.CReturn(None, codegen=codegen)], codegen=codegen),
        arg_list=[], variables_in_use={variable: cvar}, unified_local_vars={},
    )
    assert prune_unreferenced_scalar_declarations_8616(codegen) is False
    assert variable in codegen.cfunc.variables_in_use


def test_opaque_body_refuses_declaration_retirement() -> None:
    """An unavailable reference inventory keeps every declaration."""
    codegen = _FakeCodegen()
    variable = SimStackVariable(-4, 2, base="bp", ident="keep", name="keep_local")
    cvar = _stack_cvar(variable, codegen)
    codegen.cfunc = SimpleNamespace(statements=object(), arg_list=[], variables_in_use={variable: cvar}, unified_local_vars={})
    assert prune_unreferenced_scalar_declarations_8616(codegen) is False
    assert variable in codegen.cfunc.variables_in_use


class _FakeCodegen:
    def __init__(self) -> None:
        self.cfunc: object | None = None
        self.project = SimpleNamespace(arch=archinfo.ArchX86())
        self._next_idx = 0

    def next_idx(self, _kind: str) -> int:
        self._next_idx += 1
        return self._next_idx
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def _stack_cvar(
    variable: SimStackVariable,
    codegen: _FakeCodegen,
    *,
    signed: bool = False,
    emitted_name: str | None = None,
) -> structured_c.CVariable:
    unified = None
    if emitted_name is not None:
        unified = SimStackVariable(
            variable.offset,
            variable.size,
            base=variable.base,
            ident=f"unified_{variable.ident}",
            name=emitted_name,
        )
    return structured_c.CVariable(
        variable,
        unified_variable=unified,
        variable_type=SimTypeShort(signed),
        codegen=codegen,
    )


def test_dedupe_equivalent_stack_declarations_across_regions() -> None:
    codegen = _FakeCodegen()
    first = SimStackVariable(-4, 2, base="bp", ident="first", name="local_4", region=0x108D0)
    regenerated = SimStackVariable(-4, 2, base="bp", ident="rebuilt", name="local_4", region=None)
    first_cvar = _stack_cvar(first, codegen, emitted_name="local_4")
    regenerated_cvar = _stack_cvar(regenerated, codegen, emitted_name="local_4")
    variables = {first: first_cvar, regenerated: regenerated_cvar}
    codegen.cfunc = SimpleNamespace(variables_in_use=variables, unified_local_vars={})

    assert dedupe_equivalent_stack_local_declarations_8616(codegen) is True
    assert variables == {first: first_cvar}


def test_dedupe_refuses_conflicting_stack_declaration_types() -> None:
    codegen = _FakeCodegen()
    unsigned = SimStackVariable(-4, 2, base="bp", ident="unsigned", name="local_4", region=0x108D0)
    signed = SimStackVariable(-4, 2, base="bp", ident="signed", name="local_4", region=None)
    variables = {
        unsigned: _stack_cvar(unsigned, codegen),
        signed: _stack_cvar(signed, codegen, signed=True),
    }
    codegen.cfunc = SimpleNamespace(variables_in_use=variables, unified_local_vars={})

    assert dedupe_equivalent_stack_local_declarations_8616(codegen) is False
    assert tuple(variables) == (unsigned, signed)


def test_dedupe_refuses_distinct_stack_declaration_names() -> None:
    codegen = _FakeCodegen()
    local = SimStackVariable(-4, 2, base="bp", ident="local", name="local_4", region=0x108D0)
    alias = SimStackVariable(-4, 2, base="bp", ident="alias", name="saved_bound", region=None)
    variables = {local: _stack_cvar(local, codegen), alias: _stack_cvar(alias, codegen)}
    codegen.cfunc = SimpleNamespace(variables_in_use=variables, unified_local_vars={})

    assert dedupe_equivalent_stack_local_declarations_8616(codegen) is False
    assert tuple(variables) == (local, alias)


def test_dedupe_equivalent_unified_stack_declarations() -> None:
    codegen = _FakeCodegen()
    first = SimStackVariable(-4, 2, base="bp", ident="first", name="local_4", region=0x108D0)
    regenerated = SimStackVariable(-4, 2, base="bp", ident="rebuilt", name="local_4", region=None)
    first_cvar = _stack_cvar(first, codegen)
    regenerated_cvar = _stack_cvar(regenerated, codegen)
    variable_type = SimTypeShort(False).with_arch(codegen.project.arch)
    unified = {
        first: {(first_cvar, variable_type)},
        regenerated: {(regenerated_cvar, variable_type)},
    }
    codegen.cfunc = SimpleNamespace(variables_in_use={}, unified_local_vars=unified)

    assert dedupe_equivalent_stack_local_declarations_8616(codegen) is True
    assert tuple(unified) == (first,)


def test_dedupe_refuses_conflicting_unified_stack_types() -> None:
    codegen = _FakeCodegen()
    first = SimStackVariable(-4, 2, base="bp", ident="first", name="local_4", region=0x108D0)
    regenerated = SimStackVariable(-4, 2, base="bp", ident="rebuilt", name="local_4", region=None)
    first_cvar = _stack_cvar(first, codegen)
    regenerated_cvar = _stack_cvar(regenerated, codegen, signed=True)
    unified = {
        first: {(first_cvar, SimTypeShort(False).with_arch(codegen.project.arch))},
        regenerated: {(regenerated_cvar, SimTypeShort(True).with_arch(codegen.project.arch))},
    }
    codegen.cfunc = SimpleNamespace(variables_in_use={}, unified_local_vars=unified)

    assert dedupe_equivalent_stack_local_declarations_8616(codegen) is False
    assert tuple(unified) == (first, regenerated)


def test_dce_removes_dead_frame_declarations_without_removing_same_named_live_storage():
    """DCE must retire declarations by storage key, never by a colliding name."""
    codegen = _FakeCodegen()
    dead = _stack_cvar(SimStackVariable(0, 2, base="bp", name="local_1"), codegen)
    live = _stack_cvar(SimStackVariable(-2, 2, base="bp", name="local_1"), codegen)
    value = structured_c.CConstant(7, SimTypeShort(False), codegen=codegen)
    root = structured_c.CStatements([
        structured_c.CAssignment(dead, value, codegen=codegen),
        structured_c.CReturn(live, codegen=codegen),
    ], codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=root, arg_list=[],
        variables_in_use={dead.variable: dead, live.variable: live},
        unified_local_vars={
            dead.variable: {(dead, dead.variable_type)},
            live.variable: {(live, live.variable_type)},
        },
    )
    assert _dead_code_elimination_8616(codegen)
    assert len(root.statements) == 1
    assert tuple(codegen.cfunc.variables_in_use) == (live.variable,)
    assert tuple(codegen.cfunc.unified_local_vars) == (live.variable,)


@pytest.mark.parametrize("entry", [None, set(), [(object(), None)], ["unknown"]])
def test_dce_declaration_cleanup_refuses_unknown_unified_entries(entry):
    """Missing declaration identity is not evidence that storage is dead."""
    codegen = _FakeCodegen()
    variable = SimStackVariable(0, 2, base="bp", name="slot")
    declarations = {variable: entry}
    codegen.cfunc = SimpleNamespace(variables_in_use={}, unified_local_vars=declarations)
    assert not prune_dce_proven_declarations_8616(
        codegen, dead_keys=frozenset({("stack", 0)}),
        key_of=lambda cvar: ("stack", cvar.variable.offset),
    )
    assert declarations == {variable: entry}


class _SegmentCodegen(SimpleNamespace):
    """Third-party codegen surface that renders segmented accesses."""

    def __init__(self) -> None:
        super().__init__(
            project=SimpleNamespace(arch=archinfo.ArchX86()),
            cfunc=None,
            cstyle_null_cmp=False,
            stmt_comments={},
            expr_comments={},
            indent_delta=4,
            braces_on_own_lines=False,
            show_casts=True,
            const_formats={},
            max_str_len=600,
            cexterns=[],
            prettify_thiscall=False,
            display_vvar_ids=False,
            use_compound_assignments=False,
            show_local_types=True,
            show_externs=True,
            comment_gotos=False,
        )
        self._next_index = 0
        self._variable_types: dict[object, object] = {}

    def next_idx(self, _kind: str) -> int:
        self._next_index += 1
        return self._next_index

    def next_node_idx(self) -> int:
        return self.next_idx("")

    def next_ident(self, name: str) -> str:
        return name


def _segment_world(statements: list) -> tuple[_SegmentCodegen, structured_c.CStatements]:
    """Build a function whose only declarations are the temporaries naming creates."""
    codegen = _SegmentCodegen()
    root = structured_c.CStatements(statements, codegen=codegen)
    codegen.cfunc = SimpleNamespace(
        statements=root,
        variables_in_use={},
        unified_local_vars={},
        variable_manager=SimpleNamespace(set_variable_type=codegen._variable_types.setdefault),
    )
    return codegen, root


def _register(codegen: _SegmentCodegen, name: str) -> structured_c.CVariable:
    return structured_c.CVariable(
        SimRegisterVariable(0x10, 4, name=name), variable_type=SimTypeInt(32, False), codegen=codegen
    )


def _constant(codegen: _SegmentCodegen, value: int) -> structured_c.CConstant:
    return structured_c.CConstant(value, SimTypeInt(32, False), codegen=codegen)


def _offset(codegen: _SegmentCodegen, *, terms: int, impure: bool = False) -> object:
    """Build ``base + 1 + 1 ...``; ``impure`` starts from a dereference instead of a register."""
    offset: object = (
        structured_c.CUnaryOp("Dereference", _register(codegen, "inertia_bx"), codegen=codegen)
        if impure
        else _register(codegen, "inertia_ebp")
    )
    for _ in range(terms):
        offset = structured_c.CBinaryOp("Add", offset, _constant(codegen, 1), codegen=codegen)
    return offset


def _segment_access(codegen: _SegmentCodegen, segment: str, offset: object) -> structured_c.CFunctionCall:
    return structured_c.CFunctionCall("SEG_U8", None, [_register(codegen, segment), offset], codegen=codegen)


def _store(codegen: _SegmentCodegen, value: object = None) -> structured_c.CAssignment:
    """Build a store of a long offset through ``inertia_es``."""
    return structured_c.CAssignment(
        _segment_access(codegen, "inertia_es", _offset(codegen, terms=30)),
        _constant(codegen, 7) if value is None else value,
        codegen=codegen,
    )


def test_long_segment_offsets_are_named_before_their_assignment() -> None:
    """A long pure offset moves into a temporary assigned right before its assignment."""
    codegen, root = _segment_world([])
    store_offset = _offset(codegen, terms=30)
    load_offset = _offset(codegen, terms=30)
    assert len(store_offset.c_repr()) >= SEGMENT_ARGUMENT_RENDER_LIMIT_8616
    root.statements.append(
        structured_c.CAssignment(
            _segment_access(codegen, "inertia_es", store_offset),
            _segment_access(codegen, "inertia_ds", load_offset),
            codegen=codegen,
        )
    )
    store = root.statements[0]

    assert name_long_segmented_access_offsets_8616(codegen) is True
    load_carrier, store_carrier, named = root.statements
    assert named is store
    assert load_carrier.rhs is load_offset and store_carrier.rhs is store_offset
    assert store.lhs.args[1] is store_carrier.lhs
    assert store.rhs.args[1] is load_carrier.lhs
    assert codegen.cfunc.variables_in_use[load_carrier.lhs.variable] is load_carrier.lhs
    assert codegen._variable_types[load_carrier.lhs.variable] is load_offset.type
    # The offset type is sized in bits; a carrier records its size in bytes.
    assert load_offset.type.size == 32 and load_carrier.lhs.variable.size == 4
    assert store_carrier.lhs.variable.tmp_id == load_carrier.lhs.variable.tmp_id + 1
    stats = codegen._inertia_segment_offset_naming_stats_8616
    assert (stats.access_count, stats.candidate_count, stats.named_count, stats.refusal_reasons) == (2, 2, 2, ())
    assert stats.closed
    assert name_long_segmented_access_offsets_8616(codegen) is False
    assert len(root.statements) == 3


@pytest.mark.parametrize(("impure", "terms"), [(False, 2), (True, 6), (True, 30), (False, 30)])
def test_offset_naming_names_long_pure_offsets_only(impure: bool, terms: int) -> None:
    """A short offset is no candidate and a long impure one is refused with its reason.

    The store offset is long and pure in every row; the load offset varies.
    """
    codegen, root = _segment_world([])
    store_offset = _offset(codegen, terms=30)
    load_offset = _offset(codegen, terms=terms, impure=impure)
    load_is_candidate = len(load_offset.c_repr()) >= SEGMENT_ARGUMENT_RENDER_LIMIT_8616
    load_is_named = load_is_candidate and not impure
    root.statements.append(
        structured_c.CAssignment(
            _segment_access(codegen, "inertia_es", store_offset),
            _segment_access(codegen, "inertia_ds", load_offset),
            codegen=codegen,
        )
    )
    store = root.statements[0]

    assert name_long_segmented_access_offsets_8616(codegen) is True
    assert root.statements[-1] is store
    assert store.lhs.args[1] is not store_offset
    assert (store.rhs.args[1] is not load_offset) is load_is_named
    hoisted = [statement.rhs for statement in root.statements[:-1]]
    assert hoisted == ([load_offset, store_offset] if load_is_named else [store_offset])
    stats = codegen._inertia_segment_offset_naming_stats_8616
    assert stats.access_count == 2
    assert stats.candidate_count == (2 if load_is_candidate else 1)
    assert stats.named_count == (2 if load_is_named else 1)
    assert stats.refusal_reasons == (
        ((SegmentOffsetNamingRefusal8616.IMPURE_OFFSET.value, 1),) if load_is_candidate and impure else ()
    )
    assert stats.closed


@pytest.mark.parametrize(
    ("effect", "reason"),
    [
        ("call", SegmentOffsetNamingRefusal8616.CALL_IN_STATEMENT),
        ("ite", SegmentOffsetNamingRefusal8616.CONDITIONAL_STATEMENT),
        ("increment", SegmentOffsetNamingRefusal8616.WRITE_IN_STATEMENT),
    ],
)
def test_offset_naming_refuses_an_assignment_that_may_act_or_branch(effect: str, reason: object) -> None:
    """A call, an increment or a conditional operator next to the offset leaves every offset in place."""
    codegen, root = _segment_world([])
    value: object = _segment_access(codegen, "inertia_ds", _offset(codegen, terms=30))
    if effect == "call":
        value = structured_c.CFunctionCall("rand", None, [value], codegen=codegen)
    elif effect == "increment":
        value = structured_c.CUnaryOp("PostIncrement", value, codegen=codegen)
    else:
        value = structured_c.CITE(_constant(codegen, 1), value, _constant(codegen, 0), codegen=codegen)
    root.statements.append(_store(codegen, value))
    store = root.statements[0]
    store_offset = store.lhs.args[1]

    assert name_long_segmented_access_offsets_8616(codegen) is False
    assert root.statements == [store]
    assert store.lhs.args[1] is store_offset
    stats = codegen._inertia_segment_offset_naming_stats_8616
    assert stats.candidate_count == 2
    assert stats.refusal_reasons == ((reason.value, 2),)
    assert stats.closed
    assert not codegen.cfunc.variables_in_use
