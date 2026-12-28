from __future__ import annotations

from types import SimpleNamespace

import pytest
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CIndexedVariable,
    CStatements,
    CUnaryOp,
    CVariable,
)
from angr.sim_type import SimTypeBottom, SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimMemoryVariable

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.ir.core import AddressStatus, IRAddress, MemSpace, SegmentOrigin
from inertia.ir.segment_contract import (
    SegmentAccessFact,
    SegmentAccessKind,
    SegmentFactVerdict,
    SegmentFunctionContract,
)
from inertia.lowering.indexed_load_subviews import (
    project_indexed_load_subview_8616,
    project_word_load_index_8616,
)
from inertia.lowering.real_mode_linear import RealModeLinearGlobalAddress8616
from inertia.lowering.segmented_global_loads import (
    IndexedSegmentedGlobalEvidence8616,
    IndexedSegmentedGlobalLoadSiteEvidence8616,
    _indexed_global_load_from_site_evidence_8616,
    materialize_indexed_segmented_global_loads_from_evidence_8616,
)
from inertia.lowering.semantic_cast import CSemanticCast8616
from tests.lowering.test_x86_16_segmented_global_loads import _const, _deref, _dirty, _DummyCodegen, _stack

_BYTE_MASK = 0xFF
_BYTE_BITS = 8
_WORD_BYTES = 2
_TABLE_LOAD_SITE = 0x1154
_TABLE_OFFSET = 0x44


class _Codegen:
    def __init__(self) -> None:
        self.project = SimpleNamespace(arch=Arch86_16())
        self.cstyle_null_cmp = False
        self._node_index = 0

    def next_node_idx(self) -> int:
        self._node_index += 1
        return self._node_index

    def next_ident(self, name: str) -> str:
        return name


@pytest.mark.parametrize("source_type", [None, SimTypeBottom(), SimTypePointer(SimTypeShort()), SimTypeChar(False)])
def test_word_index_refuses_unknown_noninteger_or_narrow_type(source_type) -> None:
    """Physical word storage alone cannot prove its emitted C value width."""
    codegen = _DummyCodegen()
    index = _stack(-4, codegen, name="index")
    index.variable_type = source_type
    assert project_word_load_index_8616(index, _WORD_BYTES) is None


@pytest.mark.parametrize("signed", [False, True])
@pytest.mark.parametrize("storage_width", [1, 2, 4])
def test_raw_load_site_consumes_index_width_and_unsigned_view(signed: bool, storage_width: int) -> None:
    """A word-index fact cannot silently consume a byte or dword declaration."""
    codegen = _DummyCodegen()
    project = SimpleNamespace(arch=Arch86_16(), kb=SimpleNamespace(labels={}))
    index = _stack(-4, codegen, name="index")
    index.variable.size = storage_width
    index.variable_type = SimTypeShort(signed)
    codegen.cfunc = SimpleNamespace(addr=0x1050, variables_in_use={index.variable: index})
    pointer = CBinaryOp("Add", _dirty(11, codegen), _const(0, codegen), codegen=codegen,
                        tags={"ins_addr": 0x1057})
    site = IndexedSegmentedGlobalLoadSiteEvidence8616(0x42, 1, -4, 1, 0x1057)
    result = _indexed_global_load_from_site_evidence_8616(
        project, codegen, _deref(pointer, codegen),
        {(0x42, 1): IndexedSegmentedGlobalEvidence8616(0x42, "g_work", 0, 1)},
        {site.ins_addr: site}, copies=None,
    )
    if storage_width != site.index_stack_width:
        assert result is None
        return
    assert result is not None
    projected_index = result.variable.index
    if signed:
        assert isinstance(projected_index, CSemanticCast8616)
        assert projected_index.dst_type.signed is False
        assert projected_index.expr is index
    else:
        assert projected_index is index


def _ds_byte_read_contract(
    *,
    instruction_addr: int,
    physical_source: str | None,
    verdict: SegmentFactVerdict,
) -> SegmentFunctionContract:
    """Attach one typed DS byte read fact to the function contract."""
    return SegmentFunctionContract(
        function_addr=0x112C,
        accesses=(
            SegmentAccessFact(
                block_addr=instruction_addr,
                instruction_addr=instruction_addr,
                kind=SegmentAccessKind.READ,
                address=IRAddress(
                    space=MemSpace.DS,
                    offset=_TABLE_OFFSET,
                    size=1,
                    status=AddressStatus.STABLE,
                    segment_origin=SegmentOrigin.PROVEN,
                ),
                segment_register="ds",
                physical_source=physical_source,
                verdict=verdict,
            ),
        ),
    )


def _raw_table_load(codegen: _DummyCodegen) -> tuple[object, object, IndexedSegmentedGlobalLoadSiteEvidence8616]:
    """Build the indexed byte load of a DS table, its storage evidence and its load site."""
    project = SimpleNamespace(arch=Arch86_16(), kb=SimpleNamespace(labels={}))
    index = _stack(-4, codegen, name="index")
    index.variable.size = _WORD_BYTES
    index.variable_type = SimTypeShort(False)
    site = IndexedSegmentedGlobalLoadSiteEvidence8616(
        _TABLE_OFFSET, 1, -4, 0, _TABLE_LOAD_SITE,
    )
    evidence = {
        (_TABLE_OFFSET, 1): IndexedSegmentedGlobalEvidence8616(
            _TABLE_OFFSET, f"g_{_TABLE_OFFSET:04X}", 0, 1,
        ),
    }
    codegen.cfunc = SimpleNamespace(
        addr=0x112C, variables_in_use={index.variable: index},
        statements=CStatements([], addr=0x112C, codegen=codegen),
    )
    codegen.cfunc.body = codegen.cfunc.statements
    return project, evidence, site


def _load_from_site(codegen: _DummyCodegen, project: object, evidence: object, site: object) -> object:
    """Join a raw dereference to the load site through the owner under test."""
    pointer = CBinaryOp(
        "Add", _dirty(11, codegen), _const(0, codegen), codegen=codegen,
        tags={"ins_addr": _TABLE_LOAD_SITE},
    )
    return _indexed_global_load_from_site_evidence_8616(
        project, codegen, _deref(pointer, codegen), evidence,
        {site.ins_addr: site}, copies=None,
    )


@pytest.mark.parametrize(
    ("physical_source", "verdict"),
    [
        (None, SegmentFactVerdict.UNKNOWN_REFUSE),
        ("ds", SegmentFactVerdict.UNKNOWN_REFUSE),
        (None, SegmentFactVerdict.PROVEN),
    ],
    ids=["unproven-source", "unproven-verdict", "verdict-without-source"],
)
def test_raw_load_site_keeps_explicit_ds_access_without_proven_entry_ds(
    physical_source: str | None, verdict: SegmentFactVerdict,
) -> None:
    """A load site joined by instruction address must not name DS storage the access policy refuses."""
    codegen = _DummyCodegen()
    project, evidence, site = _raw_table_load(codegen)
    codegen._inertia_segment_function_contract = _ds_byte_read_contract(
        instruction_addr=_TABLE_LOAD_SITE, physical_source=physical_source, verdict=verdict,
    )

    assert _load_from_site(codegen, project, evidence, site) is None
    assert codegen._inertia_segment_access_lowering_stats_8616.failure_count == 1


def test_raw_load_site_refuses_ds_storage_absent_from_the_contract() -> None:
    """No typed fact at the load site is no proof, so the named object stays unnamed."""
    codegen = _DummyCodegen()
    project, evidence, site = _raw_table_load(codegen)
    codegen._inertia_segment_function_contract = _ds_byte_read_contract(
        instruction_addr=_TABLE_LOAD_SITE - 1,
        physical_source="ds",
        verdict=SegmentFactVerdict.PROVEN,
    )

    assert _load_from_site(codegen, project, evidence, site) is None
    assert codegen._inertia_segment_access_lowering_stats_8616.failure_count == 1


def test_raw_load_site_names_ds_storage_with_proven_entry_ds() -> None:
    """Control: a proven entry-DS byte read keeps the named indexed object."""
    codegen = _DummyCodegen()
    project, evidence, site = _raw_table_load(codegen)
    codegen._inertia_segment_function_contract = _ds_byte_read_contract(
        instruction_addr=_TABLE_LOAD_SITE, physical_source="ds", verdict=SegmentFactVerdict.PROVEN,
    )

    result = _load_from_site(codegen, project, evidence, site)

    assert isinstance(result, CIndexedVariable)
    assert result.variable.name == f"g_{_TABLE_OFFSET:04X}"
    assert isinstance(result.index, CVariable)


def _indexed_total_statement(codegen: _DummyCodegen) -> tuple[CStatements, CAssignment]:
    """Build one statement that adds the indexed DS table byte to a local total."""
    total = _stack(-2, codegen, name="total")
    pointer = CBinaryOp(
        "Add", _dirty(11, codegen), _const(0, codegen), codegen=codegen,
        tags={"ins_addr": _TABLE_LOAD_SITE},
    )
    total_addend = CBinaryOp("Add", total, _deref(pointer, codegen), codegen=codegen)
    assignment = CAssignment(total, total_addend, codegen=codegen)
    return CStatements([assignment], addr=0x112C, codegen=codegen), assignment


@pytest.mark.parametrize("proven", [False, True], ids=["unproven-ds", "proven-entry-ds"])
def test_indexed_materializer_names_ds_table_only_under_proven_entry_ds(proven: bool) -> None:
    """The whole indexed pass leaves the dereference alone unless the policy proves entry DS."""
    codegen = _DummyCodegen()
    project, evidence, site = _raw_table_load(codegen)
    codegen.cfunc.statements, assignment = _indexed_total_statement(codegen)
    codegen.cfunc.body = codegen.cfunc.statements
    codegen._inertia_segment_function_contract = _ds_byte_read_contract(
        instruction_addr=_TABLE_LOAD_SITE,
        physical_source="ds" if proven else None,
        verdict=SegmentFactVerdict.PROVEN if proven else SegmentFactVerdict.UNKNOWN_REFUSE,
    )

    changed = materialize_indexed_segmented_global_loads_from_evidence_8616(
        project, codegen, tuple(evidence.values()), load_site_evidence=(site,),
    )

    addend = assignment.rhs.rhs
    if proven:
        assert changed is True
        assert isinstance(addend, CIndexedVariable)
        assert addend.variable.name == f"g_{_TABLE_OFFSET:04X}"
    else:
        assert changed is False
        assert isinstance(addend, CUnaryOp)
        assert addend.op == "Dereference"


def _value(codegen: _Codegen, *, width: int) -> CVariable:
    variable_type = SimTypeChar(False) if width == 1 else SimTypeShort(False)
    return CVariable(
        SimMemoryVariable(0x222, width, name="words"),
        variable_type=variable_type,
        codegen=codegen,
    )


def test_indexed_load_subview_projects_high_byte_from_binary_word_site() -> None:
    codegen = _Codegen()
    full_value = _value(codegen, width=2)
    access_node = _value(codegen, width=1)
    access = RealModeLinearGlobalAddress8616("ds", 0x223, (), width=1)

    projection = project_indexed_load_subview_8616(
        codegen,
        access_node,
        full_value,
        access,
        site_base_offset=0x222,
        site_width=2,
    )

    assert projection is not None
    assert projection.byte_offset == 1
    assert projection.access_width == 1
    assert isinstance(projection.expression, CBinaryOp)
    assert projection.expression.op == "And"
    assert projection.expression.rhs.value == _BYTE_MASK
    assert isinstance(projection.expression.lhs, CBinaryOp)
    assert projection.expression.lhs.op == "Shr"
    assert projection.expression.lhs.lhs is full_value
    assert projection.expression.lhs.rhs.value == _BYTE_BITS


def test_indexed_load_subview_keeps_exact_full_width_value() -> None:
    codegen = _Codegen()
    full_value = _value(codegen, width=2)

    projection = project_indexed_load_subview_8616(
        codegen,
        full_value,
        full_value,
        None,
        site_base_offset=0x222,
        site_width=2,
    )

    assert projection is not None
    assert projection.expression is full_value
    assert projection.byte_offset == 0
    assert projection.access_width == _WORD_BYTES


def test_indexed_load_subview_accepts_untyped_single_byte_site() -> None:
    """A one-byte binary site has no ambiguous narrower lane to project."""
    codegen = _Codegen()
    full_value = _value(codegen, width=1)

    projection = project_indexed_load_subview_8616(
        codegen,
        object(),
        full_value,
        None,
        site_base_offset=0x222,
        site_width=1,
    )

    assert projection is not None
    assert projection.expression is full_value
    assert projection.byte_offset == 0
    assert projection.access_width == 1


def test_indexed_load_subview_refuses_wrong_segment_or_out_of_range_lane() -> None:
    codegen = _Codegen()
    full_value = _value(codegen, width=2)
    access_node = _value(codegen, width=1)

    for access in (
        RealModeLinearGlobalAddress8616("es", 0x222, (), width=1),
        RealModeLinearGlobalAddress8616("ds", 0x224, (), width=1),
    ):
        assert (
            project_indexed_load_subview_8616(
                codegen,
                access_node,
                full_value,
                access,
                site_base_offset=0x222,
                site_width=2,
            )
            is None
        )
