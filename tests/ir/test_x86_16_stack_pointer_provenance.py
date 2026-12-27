"""Stack producer links require exact source keys and distinct CFG occurrences."""

from types import SimpleNamespace
from typing import cast

import networkx as nx
import pytest
from angr import ailment

import inertia.ir.stack_pointer_provenance as provenance


def _graph(operation="Sub", width=16, *, ins_addr=0x1010, producer_index=8, write_index=15):
    value = ailment.Expr.BinaryOp(
        1, operation, [ailment.Expr.Tmp(0, 7, width), ailment.Expr.Const(1, 2, width)],
        False, bits=width, ins_addr=ins_addr, vex_block_addr=0x1000, vex_stmt_idx=producer_index,
    )
    write = ailment.Stmt.Assignment(
        4, ailment.Expr.Register(2, 16, width), value,
        ins_addr=ins_addr, vex_block_addr=0x1000, vex_stmt_idx=write_index,
    )
    block = ailment.Block(0x1000, 20, statements=[write])
    graph = nx.DiGraph()
    graph.add_node(block)
    return graph, block, write


@pytest.mark.parametrize("operation", ["Add", "Sub"])
@pytest.mark.parametrize("width", [16, 32])
def test_nonadjacent_producer_and_write_keep_exact_identity(operation, width):
    graph, _block, _write = _graph(operation, width)
    result = provenance.collect_stack_pointer_provenance_8616(graph, sp_offset=16)
    assert result.raw_fact_count == result.normalized_fact_count == 1
    assert result.classified_fact_count == result.materialized_count == 1
    assert result.failure_count == 0
    assert isinstance(result.projections, tuple)
    [fact] = result.projections
    assert fact.producer_index == 8 and fact.write_index == 15
    assert fact.instruction_addr == 0x1010 and fact.vex_block_addr == 0x1000
    assert fact.register_offset == 16 and fact.width_bits == width
    assert fact.operation is provenance.StackPointerArithmetic8616(operation)
    assert fact.amount == 2


def test_duplicate_source_keys_keep_separate_cfg_occurrences():
    graph, block, write = _graph()
    graph.add_node(ailment.Block(0x2000, 20, statements=[write.copy()], idx=1))
    result = provenance.collect_stack_pointer_provenance_8616(graph, sp_offset=16)
    assert isinstance(result.projections, tuple)
    assert len(result.projections) == 2
    assert {(fact.block_addr, fact.block_index) for fact in result.projections} == {(block.addr, None), (0x2000, 1)}
    assert {fact.write_index for fact in result.projections} == {15}


@pytest.mark.parametrize("corruption", ["missing", "instruction", "block", "width", "nonconstant"])
def test_unknown_producer_link_refuses_without_mutating_graph(corruption):
    graph, block, write = _graph()
    source = write.src
    tags = dict(source.tags)
    operands = list(source.operands)
    if corruption == "missing":
        tags.pop("vex_stmt_idx")
    elif corruption == "instruction":
        tags["ins_addr"] = 0x100F
    elif corruption == "block":
        tags["vex_block_addr"] = 0x2000
    elif corruption == "width":
        write.dst = ailment.Expr.Register(2, 16, 32)
    else:
        operands[1] = ailment.Expr.Tmp(3, 9, 16)
    write.src = ailment.Expr.BinaryOp(1, "Sub", operands, False, bits=16, **tags)
    original = tuple(block.statements)
    result = provenance.collect_stack_pointer_provenance_8616(graph, sp_offset=16)
    assert result.raw_fact_count == result.failure_count == 1
    assert result.classified_fact_count == result.materialized_count == 0
    assert not result.projections
    assert tuple(block.statements) == original


@pytest.mark.parametrize("value", [True, False, -1, None, "8"])
def test_source_key_refuses_non_integer_or_negative_metadata(value):
    assert provenance._source_key_8616({
        "ins_addr": 0x1010, "vex_block_addr": 0x1000, "vex_stmt_idx": value,
    }) is None


def test_unrelated_register_write_is_not_a_stack_candidate():
    graph, _block, write = _graph()
    write.dst = ailment.Expr.Register(2, 8, 16)
    result = provenance.collect_stack_pointer_provenance_8616(graph, sp_offset=16)
    assert result.raw_fact_count == result.failure_count == 0
    assert not result.projections


@pytest.mark.parametrize("returns", [True, False])
def test_native_stage_publishes_provenance_after_call_frame_consumption(monkeypatch, returns):
    """Only updates surviving the real frame consumer may reach provenance."""
    from angr.analyses.decompiler.clinic import Clinic

    import inertia.frontend.x86_16.call_frame_compat as adapter
    from inertia.semantics.call_return_frame_effects import (
        CallReturnFrameEffectCollection8616,
        CallReturnFrameEffectFact8616,
        CallReturnFrameEffectKey8616,
        CallReturnFrameEffectRole8616,
    )
    from inertia.semantics.call_return_frame_projections import CallReturnFrameProjectionCollection8616

    graph, block, write = _graph()
    value = ailment.Expr.Const(0, 0, 16)
    store = ailment.Stmt.Store(
        5, value, value, 2, "Iend_LE", ins_addr=0x1010, vex_block_addr=0x1000, vex_stmt_idx=16,
    )
    call = ailment.Stmt.SideEffectStatement(
        6, ailment.Expr.Call(6, value, args=(), bits=16),
        ins_addr=0x1010, vex_block_addr=0x1000, vex_stmt_idx=-2,
    )
    # Distinguish a legitimate earlier adjustment from the CPU return frame.
    _, _, local = _graph(ins_addr=0x1004, producer_index=1, write_index=5)
    block.statements[:] = [local, write, store, call]
    if returns:
        graph.add_edge(block, ailment.Block(0x1014, 1, statements=[]))
    effects = tuple(
        CallReturnFrameEffectFact8616(CallReturnFrameEffectKey8616(0x1010, 0x1000, index), role)
        for index, role in (
            (15, CallReturnFrameEffectRole8616.STACK_POINTER_UPDATE),
            (16, CallReturnFrameEffectRole8616.STACK_STORE),
        )
    )
    collection = CallReturnFrameEffectCollection8616(
        1, 1, 2, 2, 0, effects, CallReturnFrameProjectionCollection8616(0, 0, 0, 0, 0, (), ()),
    )

    def collect(project, function, calls):
        assert returns and calls == {0x1010: 0x1014}
        return collection

    monkeypatch.setattr(Clinic, "_stage_pre_ssa_level0_fixups", lambda _: None)
    monkeypatch.setattr(adapter, "_apply_return_cleanup_compatibility_8616", lambda: None)
    monkeypatch.setattr(adapter, "collect_call_return_frame_effects_8616", collect)
    adapter.apply_call_frame_compatibility_8616()
    clinic = SimpleNamespace(
        project=SimpleNamespace(arch=SimpleNamespace(name="86_16", sp_offset=16)),
        function=None, _ail_graph=graph, _ail_manager=ailment.Manager(),
    )
    Clinic._stage_pre_ssa_level0_fixups(cast(Clinic, clinic))
    stats = clinic._inertia_call_frame_boundary_stats_8616
    result = clinic._inertia_stack_pointer_provenance_8616
    assert result.failure_count == 0
    assert result.raw_fact_count == result.materialized_count
    expected = [(0, 0x1004)]
    if returns:
        assert stats.accepted_calls == (0x1010,)
        assert block.statements == [local, call]
    else:
        assert not stats.accepted_calls
        assert block.statements == [local, write, store, call]
        expected.append((1, 0x1010))
    assert result.materialized_count == len(expected)
    assert [(fact.statement_index, fact.instruction_addr) for fact in result.projections] == expected
