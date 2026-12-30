"""Operation-local protection has bounded admission and no foreign-row surface."""
import importlib.machinery
import importlib.util
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import inertia.ir
from inertia.ir import real16_invocation_domain as owner
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616

pytestmark = pytest.mark.decompiler


def _load_domain_source_lane():
    """Load ``real16_invocation_domain`` interpreted for instrumentation.

    The installed extension's intra-module ``ccall`` bypasses
    ``monkeypatch`` on ``_feasibility_call_scratch_8616``, so the
    observation seam only exists on a genuinely interpreted module.
    Loading under a private name keeps the canonical module untouched.
    """
    path = Path(inertia.ir.__file__).resolve().parent / "real16_invocation_domain.py"
    name = "inertia.ir._r16invocation_source_lane_8616"
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_file_location(name, path, loader=loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        loader.exec_module(module)
    finally:
        sys.modules.pop(name, None)
    return module


def _context(limit: int=1000, lane: object = owner) -> owner._PathCensusContext8616:
    """Supply a real context the compiled preparation accepts.

    The installed extension enforces ``ctx: _PathCensusContext8616`` at
    call time; a namespace fake cannot cross the boundary, so the fixture
    builds the authentic dataclass and varies only the fields this
    preparation consumes.
    """
    return lane._PathCensusContext8616(
        project=object(), selector=0, image=None, boot=None, chain=None,
        call_preservations=(), entry_call_preservations=(),
        declared_services=(), environment_digest=None, environment=None,
        arena=None, service_consumptions=[], stop_block_addr=None,
        callsite_addr=111, callsite_call_state=None, callsite_memory=None,
        manifest=set(), machine_bytes={}, native_blocks={},
        checked_stores=0, censused_callees=set(), raw_facts=set(),
        normalized_facts=set(), classified_facts=set(),
        materialized_facts=set(), failures=0, work_units=0,
        work_limit=limit, deadline=time.monotonic()+10)


def _artifact() -> tuple[IRFunctionArtifact,IRInstr,dict[int,tuple[IRBlock,IRInstr]]]:
    """Provide nine immutable rows and one selected ordinary call."""
    call=IRInstr('CALL',None,(),addr=100,size=3)
    block=IRBlock(100,instrs=(call,*(IRInstr('MOV',None,(),addr=103+i,size=1) for i in range(8))))
    artifact=IRFunctionArtifact(100,(block,))
    return artifact,call,{id(call):(block,call)}


def _boundary(ctx: owner._PathCensusContext8616, artifact: IRFunctionArtifact) -> owner.ExactFunctionRangeBoundary8616:
    """Retain the complete native extent underlying these expanded IR rows."""
    native = SimpleNamespace(addr=100, size=11)
    return owner.ExactFunctionRangeBoundary8616(ctx.project, artifact.function_addr, 11, frozenset({100}),
        frozenset({100, *range(103,111)}), (), (native,))


@pytest.mark.parametrize(('limit','admitted','units'),[(4,True,4),(3,False,4)])



def test_preparation_exact_budget(limit: int,admitted: bool,units: int) -> None:
    """Native extent and ownership checks retain exact-limit admission."""
    ctx=_context(limit)
    artifact,_call,rows=_artifact()
    with segment_call_dependency_traversal_scope_8616():
        assert (owner._feasibility_call_handler_8616(ctx,artifact,_boundary(ctx,artifact),rows) is not None) is admitted
    assert ctx.work_units==units


def test_empty_expired_and_exhausted_skip_preparation() -> None:
    """Admission refuses before traversing caller geometry."""
    artifact,_call,rows=_artifact()
    for kind in ('empty','expired','work','no-callsite'):
        ctx=_context(-1 if kind=='work' else 1000)
        if kind=='expired':
            ctx.deadline=time.monotonic()-1
        if kind=='no-callsite':
            ctx.callsite_addr=None
        with segment_call_dependency_traversal_scope_8616():
            assert owner._feasibility_call_handler_8616(ctx,artifact,_boundary(ctx,artifact),{} if kind=='empty' else rows) is None
        assert ctx.work_units==0


@pytest.mark.parametrize("gap", (False, True))
def test_selected_geometry_is_local_and_fetched_manifest_stays_fresh(
    monkeypatch: pytest.MonkeyPatch, gap: bool,
) -> None:
    """Copies cannot inject foreign rows; current code spans remain per crossing.

    The ``_feasibility_call_scratch_8616`` observation seam runs on the
    interpreted lane because the installed extension's intra-module
    ``ccall`` bypasses module attribute patching; domain-owned types come
    from the lane so class identity stays consistent inside it.
    """
    lane=_load_domain_source_lane()
    assert type(lane.__loader__) is importlib.machinery.SourceFileLoader
    ctx=_context(lane=lane)
    artifact,call,rows=_artifact()
    boundary = _boundary(ctx, artifact)
    expected_spans = {(100, 11)}
    if gap:
        tail = IRBlock(120, instrs=(IRInstr("RET", None, (), addr=120, size=1),))
        artifact = IRFunctionArtifact(100, (*artifact.blocks, tail))
        boundary = lane.ExactFunctionRangeBoundary8616(
            ctx.project, 100, 21, frozenset({100, 120}),
            frozenset({*boundary.reachable_instruction_addrs, 120}), (),
            (*boundary.blocks, SimpleNamespace(addr=120, size=1)),
        )
        expected_spans.add((120, 1))
        # An instruction fetched in the hole is outside both native intervals.
        ctx.manifest = lane.FetchedCodeSpans8616(((115, 2),))
        expected_spans.add((115, 2))
    seen=[]
    def reject(_ctx: object,_artifact: IRFunctionArtifact,_block: IRBlock,
        _row: IRInstr,_regs: dict[str,int],_memory: owner.PathMemory8616,
        spans: tuple[tuple[int,int],...] | frozenset[tuple[int,int]], *,
        caller_range: owner.ScratchCallerRange8616 | None = None) -> bool:
        assert (caller_range is None) is gap
        assert expected_spans <= set(spans)
        seen.append(set(spans))
        return False
    monkeypatch.setattr(lane,'_feasibility_call_scratch_8616',reject)
    with segment_call_dependency_traversal_scope_8616():
        apply=lane._feasibility_call_handler_8616(ctx,artifact,boundary,rows)
        assert apply is not None
        for address in (200,300):
            ctx.manifest.add((address,2))
            assert not apply(call,{},owner.PathMemory8616())
        foreign=IRInstr('CALL',None,(),addr=100,size=3)
        rows[id(foreign)]=(artifact.blocks[0],foreign)
        assert not apply(foreign,{},owner.PathMemory8616())
        object.__setattr__(artifact,'blocks',(*artifact.blocks,))
        assert not apply(call,{},owner.PathMemory8616())
    assert len(seen)==2 and (200,2) in seen[0] and (300,2) not in seen[0]
    assert {(200,2),(300,2)}<=seen[1]
    assert ctx.work_units == (6 if gap else 4)


def test_scratch_copy_elides_only_current_fully_covered_manifest(monkeypatch):
    """A later outside fetch must immediately restore all caller protection."""
    lane = _load_domain_source_lane()
    ctx = _context(lane=lane)
    artifact, call, rows = _artifact()
    boundary = _boundary(ctx, artifact)
    ctx.manifest = lane.FetchedCodeSpans8616(((100, 1), (103, 4), (109, 2)))
    seen = []

    def observe(_ctx, _artifact, _block, _row, _regs, _memory, spans, *, caller_range):
        seen.append(tuple(spans))
        return False

    monkeypatch.setattr(lane, "_feasibility_call_scratch_8616", observe)
    with segment_call_dependency_traversal_scope_8616():
        apply = lane._feasibility_call_handler_8616(ctx, artifact, boundary, rows)
        assert apply is not None
        assert not apply(call, {}, owner.PathMemory8616())
        assert seen == [((100, 11),)]
        assert set(ctx.manifest) == {(100, 1), (103, 4), (109, 2)}
        ctx.manifest.add((110, 2))
        assert not apply(call, {}, owner.PathMemory8616())
        assert set(seen[-1]) == {(100, 11), *ctx.manifest}


@pytest.mark.parametrize("extra", [(99, 2), (111, 1), (101, 0), (True, 1), (100, -1)])
def test_scratch_envelope_rejects_outside_or_malformed_spans(extra):
    manifest = owner.FetchedCodeSpans8616(((100, 11), extra))
    assert not manifest.covered_by((100, 11))
