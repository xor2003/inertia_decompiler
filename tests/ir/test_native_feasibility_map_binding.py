"""Native feasibility maps bind only blocks that can contribute rows."""
import sys
from dataclasses import replace

import pytest

from tests.ir.source_module import load_source_module
from tests.ir.test_callee_local_feasibility import SHARED, world

# Internal Cython calls bypass the Python instrumentation exercised here.
owner = load_source_module("inertia.ir.real16_invocation_domain")

pytestmark = pytest.mark.decompiler


class StopObservation(Exception):
    """Stop after the real native map is handed to feasibility."""


@pytest.mark.parametrize("route", ["root", "callee"])
@pytest.mark.parametrize("mutation", ["none", "before", "callback"])
def test_load_maps_skip_empty_blocks_and_rebind_callbacks(tmp_path, monkeypatch, route, mutation):
    ctx, proof = world(tmp_path, SHARED)
    artifact = proof.callee.coverage.artifact
    blocks = artifact.blocks
    terminal = next(block for block in blocks if block.addr in proof.callee.return_block_addrs)
    loads = [row for block in blocks for row in block.instrs if row.op == "LOAD"]
    assert loads
    expected = {block.addr for block in blocks if any(row.op == "LOAD" for row in block.instrs)}
    assert len(expected) < len(blocks)
    if mutation == "before":
        object.__setattr__(loads[0], "size", loads[0].size + 1)
    counted = []
    original = owner._native_block_bound_8616

    def bind(native, block, **kwargs):
        caller = sys._getframe(1).f_code.co_name
        if caller in {"_feasibility_call_rows_8616", "_callee_feasible_scope_8616"}:
            counted.append(block.addr)
        return original(native, block, **kwargs)

    def observe(**kwargs):
        row = loads[0]
        if mutation == "callback":
            object.__setattr__(row, "size", row.size + 1)
        value = kwargs["read_load"](row, (0x2000, 2), owner.PathMemory8616())
        assert value == (77 if mutation == "none" else None)
        raise StopObservation

    monkeypatch.setattr(owner, "_native_block_bound_8616", bind)
    monkeypatch.setattr(owner, "path_load_value_8616", lambda *_args: 77)
    monkeypatch.setattr(owner, "invocation_feasible_scope_8616", observe)
    seed = owner._PathState8616({}, owner.PathMemory8616())
    with pytest.raises(StopObservation):
        if route == "callee":
            owner._callee_feasible_scope_8616(ctx, artifact, frozenset(proof.callee.return_block_addrs), seed)
        else:
            owner._census_invocation_8616(ctx, artifact, proof.callee.coverage.boundary,
                                        frozenset(block.addr for block in blocks), terminal,
                                        terminal.instrs[-1].addr, seed)
    assert set(counted) == expected


def test_call_map_ignores_empty_blocks_but_binds_eligible_rows(tmp_path, monkeypatch):
    ctx, proof = world(tmp_path, SHARED)
    artifact = proof.callee.coverage.artifact
    blocks = {block.addr: block for block in artifact.blocks}
    native = ctx.native_blocks[artifact.function_addr]
    calls = []
    original = owner._native_block_bound_8616

    def bind(native_block, block, **kwargs):
        calls.append(block.addr)
        return original(native_block, block, **kwargs)

    monkeypatch.setattr(owner, "_native_block_bound_8616", bind)
    assert owner._feasibility_call_rows_8616(blocks, native, frozenset(blocks), 0) == {}
    assert calls == []
    block = next(iter(blocks.values()))
    changed = replace(block.instrs[0], op="CALL", addr=block.addr)
    blocks[block.addr] = replace(block, instrs=(changed, *block.instrs[1:]))
    assert owner._feasibility_call_rows_8616(blocks, native, frozenset(blocks), 0) == {}
    assert calls == [block.addr]


@pytest.mark.parametrize("corrupt", [False, True])
def test_native_call_candidates_keep_exact_binding(tmp_path, monkeypatch, corrupt):
    """A real eligible CALL is retained only with the complete unchanged block."""
    from copy import deepcopy

    from tests.ir.test_segment_call_binding_regression import _coverage, _project

    project = _project(bytes.fromhex("83f8007403e80800c3") + b"\x90" * 7 + b"\xc3")
    coverage = _coverage(project, 0x1000, 0x1009)
    blocks = {block.addr: block for block in coverage.artifact.blocks}
    native = deepcopy(blocks)
    call = next(row for block in blocks.values() for row in block.instrs if row.op == "CALL")
    if corrupt:
        object.__setattr__(call, "size", call.size + 1)
    bound = owner._feasibility_call_rows_8616(blocks, native, frozenset(blocks), 0)
    assert (id(call) in bound) is not corrupt
    # The current terminal CALL never receives a callee-effect callback.
    assert owner._feasibility_call_rows_8616(blocks, native, frozenset(blocks), call.addr) == {}


@pytest.mark.parametrize("has_call", [False, True])
def test_malformed_call_block_remains_unbound(tmp_path, has_call):
    """Candidate filtering cannot dereference an unowned instruction payload."""
    from copy import deepcopy

    from inertia.ir.real16_edge_feasibility8616 import Real16CallCutRequest8616
    from tests.ir.test_segment_call_binding_regression import _coverage, _project

    project = _project(bytes.fromhex("e80d00c3") + b"\x90" * 12 + b"\xc3")
    coverage = _coverage(project, 0x1000, 0x1004)
    artifact = coverage.artifact
    blocks = {block.addr: block for block in artifact.blocks}
    native = deepcopy(blocks)
    block = next(block for block in blocks.values() if any(row.op == "CALL" for row in block.instrs))
    index = next(index for index, row in enumerate(block.instrs) if row.op == "CALL")
    cut = Real16CallCutRequest8616(artifact, block, index, block.instrs[index])
    rows = (object(), block.instrs[index]) if has_call else (object(),)
    blocks[block.addr] = replace(block, instrs=rows)
    assert owner._feasibility_call_rows_8616(blocks, native, frozenset(blocks), 0, call_cut=cut) == {}


@pytest.mark.parametrize("corrupt", [None, "LOAD", "CALL"])
def test_mixed_block_binds_once_for_both_feasibility_maps(monkeypatch, corrupt):
    """One proof covers both maps only for the same complete instruction stream."""
    from copy import deepcopy

    from tests.ir.test_segment_call_binding_regression import _coverage, _project

    project = _project(bytes.fromhex("83f8007406a10020e80800c3") + b"\x90" * 7 + b"\xc3")
    blocks = {b.addr: b for b in _coverage(project, 0x1000, 0x100C).artifact.blocks}
    native = deepcopy(blocks)
    block = blocks[0x1005]
    rows = {row.op: row for row in block.instrs if row.op in {"LOAD", "CALL"}}
    assert set(rows) == {"LOAD", "CALL"}
    if corrupt:
        object.__setattr__(rows[corrupt], "size", rows[corrupt].size + 1)
    compared = []
    bind = owner._native_block_bound_8616

    def observe(twin, candidate, **kwargs):
        compared.append(candidate.addr)
        return bind(twin, candidate, **kwargs)

    monkeypatch.setattr(owner, "_native_block_bound_8616", observe)
    loads = {}
    calls = owner._feasibility_call_rows_8616(blocks, native, frozenset(blocks), 0, load_rows=loads)
    assert compared.count(block.addr) == 1
    assert (id(rows["LOAD"]) in loads) == (corrupt is None)
    assert (id(rows["CALL"]) in calls) == (corrupt is None)


def test_joint_maps_never_publish_unchecked_suffix_rows_from_a_whole_twin():
    """A partial comparison authorizes only rows through its terminal instruction."""
    from inertia.ir.core import IRBlock, IRInstr

    rows = tuple(IRInstr(op, None, (), addr=addr) for addr, op in enumerate(
        ("CJMP", "LOAD", "CALL", "LOAD", "CALL"), 10,
    ))
    blocks = {10: IRBlock(10, rows)}
    loads = {}
    calls = owner._feasibility_call_rows_8616(
        blocks, blocks, frozenset(blocks), 12, prefix_blocks=frozenset(blocks), load_rows=loads,
    )
    assert not calls
    assert set(loads) == {id(rows[1])}


@pytest.mark.parametrize("replace_solver", [False, True])
def test_callee_load_binding_reuses_only_exact_unobserved_pairs(tmp_path, monkeypatch, replace_solver):
    """The solver cannot confer native identity on a replacement block or callback."""
    from inertia.ir import real16_invocation_domain as domain

    ctx, proof = world(tmp_path, SHARED)
    artifact = proof.callee.coverage.artifact
    native = ctx.native_blocks[artifact.function_addr]
    block = next(b for b in artifact.blocks if any(row.op == "LOAD" for row in b.instrs))
    twin = native[block.addr]
    seed = domain._PathState8616({}, domain.PathMemory8616())
    original = domain.invocation_feasible_scope_8616
    if replace_solver:
        monkeypatch.setattr(domain, "invocation_feasible_scope_8616", lambda **kw: original(**kw))
    result = domain._callee_feasible_scope_8616(ctx, artifact, frozenset(proof.callee.return_block_addrs), seed)
    assert not isinstance(result, domain.Real16InvocationFailure8616)
    key = (id(twin), id(block), None)
    assert (key in ctx.binding_verdicts) is not replace_solver
    if not replace_solver:
        before = ctx.work_units
        assert domain._bind_path_block_before_transfer_8616(ctx, artifact, block, None) is None
        assert ctx.work_units == before + 1
    native[block.addr] = replace(twin, instrs=())
    assert domain._bind_path_block_before_transfer_8616(
        ctx, artifact, block, None
    ) is domain.Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN


@pytest.mark.parametrize("control", ["whole", "cut", "observed", "changed"])
def test_caller_binding_requires_a_complete_owned_comparison(tmp_path, monkeypatch, control):
    """An invocation map can donate a complete pair, never an unchecked suffix."""
    from inertia.ir import real16_invocation_domain as domain

    ctx, proof = world(tmp_path, SHARED)
    artifact = proof.callee.coverage.artifact
    blocks = {b.addr: b for b in artifact.blocks}
    block = next(b for b in blocks.values() if any(row.op == "LOAD" for row in b.instrs))
    native = ctx.native_blocks[artifact.function_addr]
    if control == "changed":
        native[block.addr] = replace(native[block.addr], instrs=())
    if control == "observed":
        original = domain.invocation_feasible_scope_8616
        monkeypatch.setattr(domain, "invocation_feasible_scope_8616", lambda **kw: original(**kw))
    cuts = {block.addr} if control == "cut" else set()
    twin = native[block.addr]
    domain._feasibility_call_rows_8616(
        blocks, native, {block.addr}, block.instrs[-1].addr, prefix_blocks=cuts,
        load_rows={}, binding_context=ctx,
    )
    assert ((id(twin), id(block), None) in ctx.binding_verdicts) == (control == "whole")
    if control == "whole":
        before = ctx.work_units
        assert domain._bind_path_block_before_transfer_8616(ctx, artifact, block, None) is None
        assert ctx.work_units == before + 1
        native[block.addr] = replace(twin, instrs=())
        assert domain._bind_path_block_before_transfer_8616(
            ctx, artifact, block, None,
        ) is domain.Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN


@pytest.mark.parametrize("control", ["suffix", "backedge", "transitive", "cut", "observer", "unknown"])
def test_branch_demand_keeps_calls_whose_results_can_be_observed(tmp_path, monkeypatch, control):
    """Only the ordinary branch-free suffix may use conservative scratch transfer."""
    from inertia.ir import real16_invocation_domain as domain
    from tests.ir.test_segment_call_binding_regression import _coverage, _project

    ctx, _ = world(tmp_path, SHARED)
    project = _project(bytes.fromhex("83f8007406a10020e80800c3") + b"\x90" * 7 + b"\xc3")
    artifact = _coverage(project, 0x1000, 0x100C).artifact
    blocks = {b.addr: b for b in artifact.blocks}
    block = blocks[0x1005]
    row = next(i for i in block.instrs if i.op == "CALL")
    predecessors = domain.build_x86_16_ir_predecessor_map(artifact)
    cut = None
    if control == "backedge":
        predecessors[0x1000] = (block.addr,)
    if control == "transitive":
        predecessors[0x1000] = (0x100B,)
        predecessors[0x100B] = (block.addr,)
    if control == "cut":
        cut = domain.kb_owner_8616.Real16CallCutRequest8616(artifact, block, block.instrs.index(row), row)
    if control == "observer":
        monkeypatch.setattr(domain, "invocation_feasible_scope_8616", lambda **kw: None)
    if control == "unknown":
        row = replace(row, args=())
    calls = {id(row): (block, row)}
    selected = domain._branch_demanded_calls_8616(ctx, blocks, set(blocks), predecessors, calls, cut)
    assert selected == ({} if control == "suffix" else calls)
