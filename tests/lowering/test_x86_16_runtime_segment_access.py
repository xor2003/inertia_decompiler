from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CFunctionCall,
    CStatements,
    CTypeCast,
    CUnaryOp,
    CVariable,
)
from angr.sim_type import SimTypeInt, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from archinfo import ArchX86

from inertia.ir.core import AddressStatus, IRAddress, MemSpace, SegmentOrigin
from inertia.ir.segment_contract import (
    SegmentAccessFact,
    SegmentAccessKind,
    SegmentFactVerdict,
    SegmentFunctionContract,
)
from inertia.lowering.runtime_segment_access import (
    _PURE_OFFSET_BINARY_OPS_8616,
    _PURE_OFFSET_UNARY_OPS_8616,
    WRITING_UNARY_OPS_8616,
    build_runtime_segment_access_context_8616,
    is_runtime_segment_load_helper_8616,
    offset_expression_is_pure_8616,
    runtime_segment_access_offset_expr_8616,
)
from inertia.lowering.segmented_global_loads import (
    IndexedSegmentedGlobalLoadSiteEvidence8616,
    _match_byte_store_lvalue_8616,
    _runtime_indexed_global_load_site_8616,
)
from inertia.postprocess.optimization.dce_purity import PURE_LOCAL_BINARY_OPS_8616, PURE_LOCAL_UNARY_OPS_8616


class _Codegen:
    def __init__(self) -> None:
        self._next_index = 0
        self.cstyle_null_cmp = False
        self.project = SimpleNamespace(arch=ArchX86())
        self.cfunc = SimpleNamespace(statements=None)

    def next_idx(self, _kind: str) -> int:
        index = self._next_index
        self._next_index += 1
        return index
    def next_node_idx(self) -> int:
        return self.next_idx("")
    def next_ident(self, name: str) -> str:
        return name


def _segment_variable(codegen: _Codegen, name: str) -> CVariable:
    return CVariable(
        SimRegisterVariable(codegen.project.arch.registers[name][0], 2, name=name),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )


def _segmented_access(
    codegen: _Codegen,
    segment: str,
    offset: object,
    *,
    width: int = 1,
) -> CFunctionCall:
    return CFunctionCall(
        f"SEG_U{width * 8}",
        None,
        [_segment_variable(codegen, segment), offset],
        codegen=codegen,
    )


def test_runtime_segment_access_returns_proven_ds_offset_expression() -> None:
    codegen = _Codegen()
    offset = CBinaryOp(
        "Add",
        CConstant(0xB4C, SimTypeShort(False), codegen=codegen),
        CConstant(2, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    store = _segmented_access(codegen, "ds", offset)

    assert runtime_segment_access_offset_expr_8616(
        codegen.project,
        codegen,
        store,
        expected_space=MemSpace.DS,
        width=1,
    ) is offset


def test_runtime_segment_load_helper_requires_owned_identity() -> None:
    codegen = _Codegen()
    offset = CConstant(0xB4C, SimTypeShort(False), codegen=codegen)
    tagged = CFunctionCall(
        0x1234,
        None,
        [],
        codegen=codegen,
        tags={"inertia_x86_16_runtime_segment_helper": "SEG_U16"},
    )

    assert is_runtime_segment_load_helper_8616(_segmented_access(codegen, "ds", offset))
    assert is_runtime_segment_load_helper_8616(tagged)
    assert not is_runtime_segment_load_helper_8616(
        CFunctionCall("rand", None, [], codegen=codegen)
    )


def test_runtime_segment_access_refuses_wrong_space_or_width() -> None:
    codegen = _Codegen()
    offset = CConstant(0xB4C, SimTypeShort(False), codegen=codegen)
    es_store = _segmented_access(codegen, "es", offset)

    for width in (1, 2):
        assert runtime_segment_access_offset_expr_8616(
            codegen.project,
            codegen,
            es_store,
            expected_space=MemSpace.DS,
            width=width,
        ) is None


def test_runtime_segment_access_context_skips_index_for_direct_segment(monkeypatch) -> None:
    import inertia.lowering.runtime_segment_access as runtime_segment_access

    codegen = _Codegen()
    calls = 0
    original = runtime_segment_access._assignment_sources_8616

    def _counted_sources(root: object):
        nonlocal calls
        calls += 1
        return original(root)

    monkeypatch.setattr(runtime_segment_access, "_assignment_sources_8616", _counted_sources)
    context = build_runtime_segment_access_context_8616(codegen)
    offset = CConstant(0xB4C, SimTypeShort(False), codegen=codegen)
    store = _segmented_access(codegen, "ds", offset)

    for _ in range(2):
        assert runtime_segment_access_offset_expr_8616(
            codegen.project,
            codegen,
            store,
            expected_space=MemSpace.DS,
            width=1,
            context=context,
        ) is offset

    assert calls == 0


def test_runtime_segment_access_context_reuses_index_for_copied_segment() -> None:
    """One context keeps answering from the index built at its first use.

    The reuse is observed through behavior, not through a patched module
    attribute: the compiled owner binds its own helper statically.
    """
    codegen = _Codegen()
    carrier = CVariable(
        SimRegisterVariable(0x200, 2, name="segment_copy"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    codegen.cfunc.statements = CStatements(
        [CAssignment(carrier, _segment_variable(codegen, "ds"), codegen=codegen)],
        codegen=codegen,
    )
    context = build_runtime_segment_access_context_8616(codegen)
    offset = CConstant(0xB4C, SimTypeShort(False), codegen=codegen)
    store = CFunctionCall("SEG_U8", None, [carrier, offset], codegen=codegen)

    assert runtime_segment_access_offset_expr_8616(
        codegen.project,
        codegen,
        store,
        expected_space=MemSpace.DS,
        width=1,
        context=context,
    ) is offset
    sources = context.assignment_sources
    # A tree that now copies ES must neither replace that index nor be read instead of it.
    codegen.cfunc.statements = CStatements(
        [CAssignment(carrier, _segment_variable(codegen, "es"), codegen=codegen)],
        codegen=codegen,
    )
    assert runtime_segment_access_offset_expr_8616(
        codegen.project,
        codegen,
        store,
        expected_space=MemSpace.DS,
        width=1,
        context=context,
    ) is offset
    assert context.assignment_sources is sources
    # Without the context the same access reads the current tree and refuses.
    assert runtime_segment_access_offset_expr_8616(
        codegen.project,
        codegen,
        store,
        expected_space=MemSpace.DS,
        width=1,
    ) is None


def test_indexed_lowering_matches_affine_ds_segment_helper_store() -> None:
    codegen = _Codegen()
    index = CVariable(
        SimStackVariable(-2, 2, base="bp", name="local_2"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    scaled = CBinaryOp(
        "Mul",
        index,
        CConstant(2, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    offset = CBinaryOp(
        "Add",
        CConstant(0xB4C, SimTypeShort(False), codegen=codegen),
        scaled,
        codegen=codegen,
    )
    store = _segmented_access(codegen, "ds", offset)

    matched = _match_byte_store_lvalue_8616(
        store,
        project=codegen.project,
        codegen=codegen,
        evidence_by_base={},
    )

    assert matched is not None
    assert matched[0] == 0xB4C
    assert matched[1] is index


def test_runtime_indexed_load_joins_exact_entry_ds_instruction() -> None:
    codegen = _Codegen()
    index = CVariable(
        SimStackVariable(-2, 2, base="bp", name="local_2"),
        variable_type=SimTypeShort(False),
        codegen=codegen,
    )
    offset = CBinaryOp(
        "Add",
        CConstant(0xB4C, SimTypeShort(False), codegen=codegen),
        CBinaryOp(
            "Shl",
            index,
            CConstant(1, SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        ),
        codegen=codegen,
    )
    load = _segmented_access(codegen, "ds", offset, width=2)
    site = IndexedSegmentedGlobalLoadSiteEvidence8616(
        base_offset=0xB4C,
        width=2,
        index_stack_offset=-2,
        index_shift=1,
        ins_addr=0x1082F,
        stack_stores=(),
    )
    access_fact = SegmentAccessFact(
        block_addr=0x1082F,
        instruction_addr=0x1082F,
        kind=SegmentAccessKind.READ,
        address=IRAddress(
            space=MemSpace.DS,
            offset=0xB4C,
            size=2,
            status=AddressStatus.STABLE,
            segment_origin=SegmentOrigin.PROVEN,
        ),
        segment_register="ds",
        physical_source="ds",
        verdict=SegmentFactVerdict.PROVEN,
    )
    codegen._inertia_segment_function_contract = SegmentFunctionContract(
        function_addr=0x10808,
        accesses=(access_fact,),
    )

    assert (
        _runtime_indexed_global_load_site_8616(
            codegen.project,
            codegen,
            load,
            {site.ins_addr: site},
            copies=None,
        )[0]
        is site
    )

    equivalent_site = replace(site, ins_addr=0x1083F)
    equivalent_fact = replace(
        access_fact,
        block_addr=equivalent_site.ins_addr,
        instruction_addr=equivalent_site.ins_addr,
    )
    codegen._inertia_segment_function_contract = SegmentFunctionContract(
        function_addr=0x10808,
        accesses=(access_fact, equivalent_fact),
    )
    assert (
        _runtime_indexed_global_load_site_8616(
            codegen.project,
            codegen,
            load,
            {site.ins_addr: site, equivalent_site.ins_addr: equivalent_site},
            copies=None,
        )[0]
        is site
    )

    codegen._inertia_segment_function_contract = SegmentFunctionContract(
        function_addr=0x10808,
        accesses=(access_fact, replace(equivalent_fact, physical_source="es")),
    )
    assert (
        _runtime_indexed_global_load_site_8616(
            codegen.project,
            codegen,
            load,
            {site.ins_addr: site, equivalent_site.ins_addr: equivalent_site},
            copies=None,
        )
        is None
    )


def test_offset_expression_is_pure_accepts_only_computing_nodes() -> None:
    """Only constants, variables, casts and non-faulting operators compute a value."""
    codegen = _Codegen()
    base = _segment_variable(codegen, "ds")
    constant = CConstant(0xB4C, SimTypeShort(False), codegen=codegen)
    assert offset_expression_is_pure_8616(constant)
    assert offset_expression_is_pure_8616(base)
    assert offset_expression_is_pure_8616(CBinaryOp("Add", base, constant, codegen=codegen))
    assert offset_expression_is_pure_8616(CUnaryOp("Neg", base, codegen=codegen))
    assert offset_expression_is_pure_8616(CTypeCast(SimTypeInt(32, False), SimTypeShort(False), base, codegen=codegen))
    for node in (
        None,
        _segmented_access(codegen, "ds", constant),
        CUnaryOp("Dereference", base, codegen=codegen),
        CUnaryOp("PostIncrement", base, codegen=codegen),
        CBinaryOp("Div", base, constant, codegen=codegen),
        CBinaryOp("LogicalAnd", base, constant, codegen=codegen),
    ):
        assert not offset_expression_is_pure_8616(node)


def test_writing_unary_operators_are_never_pure() -> None:
    """An operator that writes its operand is never one an offset may be evaluated through."""
    assert sorted(WRITING_UNARY_OPS_8616) == ["PostDecrement", "PostIncrement", "PreDecrement", "PreIncrement"]
    assert WRITING_UNARY_OPS_8616.isdisjoint(_PURE_OFFSET_UNARY_OPS_8616)
    codegen = _Codegen()
    base = _segment_variable(codegen, "ds")
    for operator in WRITING_UNARY_OPS_8616:
        assert not offset_expression_is_pure_8616(CUnaryOp(operator, base, codegen=codegen))


def test_offset_purity_vocabulary_stays_within_the_dce_pure_operators() -> None:
    """Early evaluation may only use operators DCE already knows as side-effect free."""
    assert _PURE_OFFSET_BINARY_OPS_8616 <= PURE_LOCAL_BINARY_OPS_8616
    assert _PURE_OFFSET_UNARY_OPS_8616 <= PURE_LOCAL_UNARY_OPS_8616
