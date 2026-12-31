"""Helper-certificate callees consume an authenticated body, never a template name.

A ``callee=None`` entry-domain record completed by ``helper_evidence`` only
certifies segment preservation on the returning path. Every consumed effect
is re-derived from the callee's own chain-bound surface:
``_deferred_declared_raw_callee_scope_8616`` re-runs the decoded-row,
target-binding, premise, boundary and import gates, then the returning cone
is simulated and must-met across its proven return exits. Records whose
certificate, callsite, target or scope cannot be re-authenticated refuse.
"""
from dataclasses import replace
from types import SimpleNamespace

import pytest

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsite8616,
    DecodedDirectCallsiteIndex8616,
    DecodedDirectCallsiteIndexStats8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616
from inertia.ir import entry_domain_call_preservation as edcp
from inertia.ir import real16_invocation_domain as owner
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr, IRValue, MemSpace
from inertia.ir.entry_domain_call_preservation import (
    EntryDomainCallPreservation8616,
    _RawCalleeRoute8616,
)
from inertia.semantics.compiler_helpers import (
    CompilerHelperEvidence8616,
    CompilerHelperEvidenceKind8616,
)

pytestmark = pytest.mark.decompiler


_CALLER_CODE = bytes.fromhex("e8fd0fc3")  # call 0x2000; ret


def _load_native_bytes_8616(addr: int, size: int) -> bytes:
    """Serve retained native bytes for the caller extent."""
    if addr >= 0x1000 and addr + size <= 0x1000 + len(_CALLER_CODE):
        return _CALLER_CODE[addr - 0x1000: addr - 0x1000 + size]
    return b""


def _decoded_block_8616(addr: int, code: bytes,
                        extents: tuple[tuple[int, int], ...]) -> object:
    """Mint the decoded-block surface bound-block authentication reads."""
    return SimpleNamespace(
        addr=addr, size=len(code), bytes=code,
        capstone=SimpleNamespace(insns=tuple(
            SimpleNamespace(address=head, size=size) for head, size in extents)),
    )


def _helper_world() -> tuple:
    """One caller CALL row plus the callee-less helper record bound to it."""
    project = SimpleNamespace(
        arch=Arch86_16(),
        loader=SimpleNamespace(
            memory=SimpleNamespace(load=_load_native_bytes_8616)),
    )
    call = IRInstr("CALL", None, (IRValue(MemSpace.CONST, const=0x2000, size=2),), addr=0x1000)
    caller = IRFunctionArtifact(0x1000, (IRBlock(0x1000, instrs=(call, IRInstr("RET", None, (), addr=0x1003))),))
    callsite_block = _decoded_block_8616(0x1000, _CALLER_CODE, ((0x1000, 3), (0x1003, 1)))
    callsite_block.capstone.insns[0].bytes = bytes.fromhex("e8fd0f")
    boundary = ExactFunctionRangeBoundary8616(
        project, 0x1000, 4, frozenset({0x1000}), frozenset({0x1000, 0x1003}), (),
        blocks=(callsite_block,))
    insn = SimpleNamespace(address=0x1000, size=3, bytes=bytes.fromhex("e8fd0f"))
    entry = DecodedDirectCallsite8616(0x1000, (insn,), 0, 0x1000, 0x2000)
    index = DecodedDirectCallsiteIndex8616({0x2000: (entry,)}, DecodedDirectCallsiteIndexStats8616(1, 1, 1, 1, 0))
    evidence = CompilerHelperEvidence8616(
        0x2000, "__chkstk", CompilerHelperEvidenceKind8616.STACK_PROBE, "chkstk", 5)
    record = EntryDomainCallPreservation8616(
        artifact=caller, boundary=boundary, block=caller.blocks[0], instruction=call,
        index=index, entry=entry, callee=None, binding=None,
        callsite_addr=0x1000, target_addr=0x2000, failure=None,
        raw_fact_count=1, normalized_fact_count=1, classified_fact_count=1,
        materialized_count=1, failure_count=0, helper_evidence=evidence)
    return project, caller, call, record, evidence


def _helper_certificate_live_8616(monkeypatch: pytest.MonkeyPatch, evidence: object) -> None:
    """Keep the record's fresh helper re-verification answerable."""
    monkeypatch.setattr(edcp, "_callsite_window_8616",
                        lambda project, entry: (0x100, 0x1000, (0x2000,)))
    import inertia.semantics.compiler_helpers as helpers
    monkeypatch.setattr(helpers, "identify_x86_16_compiler_helper_at_8616",
                        lambda project, target: evidence)


def _callee_world() -> tuple:
    """A two-block helper body whose single return row is an indirect JMP."""
    project = SimpleNamespace(arch=Arch86_16())
    ret = IRInstr("JMP", None, (IRValue(MemSpace.REG, name="cx", size=2),), addr=0x2005)
    callee = IRFunctionArtifact(
        0x2000, (
            IRBlock(0x2000, instrs=(IRInstr("MOV", IRValue(MemSpace.REG, name="ax", size=2),
                                            (IRValue(MemSpace.CONST, const=1, size=2),), addr=0x2000),)),
            IRBlock(0x2005, instrs=(ret,)),
        ))
    boundary = ExactFunctionRangeBoundary8616(
        project, 0x2000, 8, frozenset({0x2000, 0x2005}), frozenset({0x2000, 0x2005}), ())
    return callee, boundary


def _surface_scope_8616(callee: object, boundary: object) -> object:
    """A stand-in chain scope carrying the link's callee surface."""
    return SimpleNamespace(
        complete=True,
        chain=SimpleNamespace(callee_artifact=callee, callee_boundary=boundary),
    )


def _ctx(**fields: object) -> SimpleNamespace:
    """Path-census bookkeeping for a declared-entry derivation."""
    defaults: dict[str, object] = {
        "selector": 0x200, "image": SimpleNamespace(file_sha256=""),
        "boot": object(), "chain": None, "call_preservations": (),
        "entry_call_preservations": (), "consumed_call_boundaries": {},
        "entry_call_pool_consulted": False, "censused_callees": set(),
        "native_blocks": {}, "machine_bytes": {}, "manifest": [], "raw_facts": 0,
        "normalized_facts": 0, "classified_facts": 0, "materialized_facts": 0,
        "failures": [], "checked_stores": set(), "work_units": 0,
        "accounted_work_units": 0,
        "callsite_addr": 0x9000, "callsite_call_state": {}, "callsite_memory": None,
        "prefix_capture_requested": False, "callee_return_rows": (),
        "work_limit": owner._CENSUS_WORK_LIMIT_8616, "deadline": float("inf"),
        "service_consumptions": [], "environment_digest": "", "environment": None,
        "arena": None, "stop_block_addr": None, "declared_services": ()}
    defaults.update(fields)
    return SimpleNamespace(**defaults)


class _RouteStub8616:
    """Record and answer the deferred-scope derivation call."""

    def __init__(self, route: object, scope: object = None) -> None:
        self.route = route
        self.scope = scope
        self.calls: list[tuple] = []

    def __call__(self, project: object, artifact: object, boundary: object,
                 block: object, instruction: object, callsite: object,
                 callee_addr: object, records: object) -> tuple:
        self.calls.append((artifact, boundary, block, instruction, callsite, callee_addr, records))
        return None, self.route, self.scope


def _route_surface_8616(monkeypatch: pytest.MonkeyPatch,
                        callee: object, boundary: object) -> _RouteStub8616:
    """Route the real helper surface to the supplied authenticated surface.

    ``_helper_callee_surface_8616`` is a ``ccall`` entry point, so consumers
    cannot be intercepted at that name under the compiled module. Stubbing
    the cross-module deferred-scope seam works identically in source and
    native mode and still exercises every real surface gate.
    """
    class _Scope8616:
        complete = True

        def __init__(self) -> None:
            self.chain = SimpleNamespace(
                callee_artifact=callee, callee_boundary=boundary)

    monkeypatch.setattr(owner, "Real16InvocationDomain8616", _Scope8616)
    monkeypatch.setattr(owner, "Real16CallChainLink8616", SimpleNamespace)
    stub = _RouteStub8616(_RawCalleeRoute8616.SCOPED_BODY, _Scope8616())
    monkeypatch.setattr(edcp, "_deferred_declared_raw_callee_scope_8616", stub)
    return stub


def _route_refusal_8616(monkeypatch: pytest.MonkeyPatch) -> None:
    """Refuse the deferred-scope route so the real surface refuses."""
    monkeypatch.setattr(
        edcp, "_deferred_declared_raw_callee_scope_8616",
        _RouteStub8616(_RawCalleeRoute8616.REFUSED, None))


def test_surface_rejects_unauthenticated_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Foreign proof types and missing certificates never reach the route."""
    project, _artifact, _call, record, _evidence = _helper_world()
    stub = _RouteStub8616(_RawCalleeRoute8616.SCOPED_BODY)
    monkeypatch.setattr(edcp, "_deferred_declared_raw_callee_scope_8616", stub)
    ctx = _ctx(project=project)
    assert owner._helper_callee_surface_8616(ctx, SimpleNamespace()) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert owner._helper_callee_surface_8616(
        ctx, replace(record, helper_evidence=None)) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert owner._helper_callee_surface_8616(
        ctx, replace(record, target_addr=None)) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert owner._helper_callee_surface_8616(
        ctx, replace(record, entry=None)) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    far_entry = replace(record.entry, is_far=True)
    assert owner._helper_callee_surface_8616(
        ctx, replace(record, entry=far_entry)) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert stub.calls == []


def test_surface_rejects_refused_and_incomplete_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every non-scoped or incomplete derivation outcome refuses."""
    project, _artifact, _call, record, _evidence = _helper_world()
    ctx = _ctx(project=project)
    for route, scope in (
        (_RawCalleeRoute8616.REFUSED, None),
        (_RawCalleeRoute8616.UNIVERSAL_BODY, None),
        (_RawCalleeRoute8616.SCOPED_BODY, None),
        (_RawCalleeRoute8616.SCOPED_BODY, SimpleNamespace(complete=False)),
        (_RawCalleeRoute8616.SCOPED_BODY, _surface_scope_8616(None, None)),
    ):
        stub = _RouteStub8616(route, scope)
        monkeypatch.setattr(edcp, "_deferred_declared_raw_callee_scope_8616", stub)
        assert owner._helper_callee_surface_8616(ctx, record) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        assert len(stub.calls) == 1


def test_surface_returns_chain_bound_artifact(monkeypatch: pytest.MonkeyPatch) -> None:
    """A completed chain scope yields its authenticated callee surface."""
    project, artifact, call, record, _evidence = _helper_world()
    callee, callee_boundary = _callee_world()

    class _Scope8616:
        complete = True

        def __init__(self) -> None:
            self.chain = SimpleNamespace(callee_artifact=callee, callee_boundary=callee_boundary)

    monkeypatch.setattr(owner, "Real16InvocationDomain8616", _Scope8616)
    monkeypatch.setattr(owner, "Real16CallChainLink8616", SimpleNamespace)
    stub = _RouteStub8616(_RawCalleeRoute8616.SCOPED_BODY, _Scope8616())
    monkeypatch.setattr(edcp, "_deferred_declared_raw_callee_scope_8616", stub)
    ctx = _ctx(project=project)
    surface = owner._helper_callee_surface_8616(ctx, record)
    assert surface == (callee, callee_boundary, stub.scope)
    seen = stub.calls[0]
    assert seen[0] is artifact and seen[2] is artifact.blocks[0]
    assert seen[3] is call and seen[4] is record.entry and seen[5] == 0x2000


def test_helper_exits_simulate_only_proven_returns(monkeypatch: pytest.MonkeyPatch) -> None:
    """The returning cone's must-met exits are the only transported effects."""
    project, _artifact, _call, record, _evidence = _helper_world()
    callee, callee_boundary = _callee_world()
    returns = frozenset({0x2005})

    class _Continuation8616:
        proven_block_addrs = returns

    monkeypatch.setattr(
        "inertia.frontend.x86_16.frontend_near_return_continuation.NearReturnContinuationArtifact8616",
        _Continuation8616)
    _route_surface_8616(
        monkeypatch, callee,
        replace(callee_boundary, near_return_continuations=_Continuation8616()))
    feasible = []
    monkeypatch.setattr(owner, "_callee_feasible_scope_8616",
                        lambda ctx, art, ret, seed, *, helper_return: feasible.append(ret if helper_return else None) or ((0x2000, 0x2005), ()))
    seed = owner._PathState8616({"cs": 0x200, "sp": 0x80}, owner.PathMemory8616())
    exit_state = owner._PathState8616({"ax": 7, "cx": 0x3000}, owner.PathMemory8616())
    monkeypatch.setattr(owner, "_simulate_scope_8616",
                        lambda *args, **kwargs: {0x2005: exit_state})
    ctx = _ctx(project=project)
    derived = owner._helper_callee_exits_8616(ctx, record, seed)
    assert derived == (returns, {0x2005: exit_state})
    assert feasible == [returns]


def test_helper_exits_refuse_unproven_return_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    """No continuation or a non-JMP return terminal refuses, never guesses."""
    project, _artifact, _call, record, _evidence = _helper_world()
    callee, callee_boundary = _callee_world()
    ctx = _ctx(project=project)
    _route_surface_8616(monkeypatch, callee, callee_boundary)
    seed = owner._PathState8616({}, owner.PathMemory8616())
    # No proven continuation at all.
    assert owner._helper_callee_exits_8616(
        ctx, record, seed) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN

    class _EmptyContinuation8616:
        proven_block_addrs = frozenset()

    monkeypatch.setattr(
        "inertia.frontend.x86_16.frontend_near_return_continuation.NearReturnContinuationArtifact8616",
        _EmptyContinuation8616)
    _route_surface_8616(
        monkeypatch, callee,
        replace(callee_boundary, near_return_continuations=_EmptyContinuation8616()))
    assert owner._helper_callee_exits_8616(
        ctx, record, seed) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN

    class _Continuation8616:
        proven_block_addrs = frozenset({0x2005})

    monkeypatch.setattr(
        "inertia.frontend.x86_16.frontend_near_return_continuation.NearReturnContinuationArtifact8616",
        _Continuation8616)
    # The proven return block's terminal is not an indirect JMP.
    bad = IRFunctionArtifact(0x2000, (IRBlock(0x2005, instrs=(IRInstr("RET", None, (), addr=0x2005),)),))
    _route_surface_8616(
        monkeypatch, bad,
        replace(callee_boundary, near_return_continuations=_Continuation8616()))
    assert owner._helper_callee_exits_8616(
        ctx, record, seed) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN


def test_cross_call_consumes_helper_and_applies_returned_effects(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """The interior call transports only must-met callee exit state."""
    project, artifact, call, record, evidence = _helper_world()
    _helper_certificate_live_8616(monkeypatch, evidence)
    callee, callee_boundary = _callee_world()
    returns = frozenset({0x2005})

    class _Continuation8616:
        proven_block_addrs = returns

    monkeypatch.setattr(
        "inertia.frontend.x86_16.frontend_near_return_continuation.NearReturnContinuationArtifact8616",
        _Continuation8616)
    _route_surface_8616(
        monkeypatch, callee,
        replace(callee_boundary, near_return_continuations=_Continuation8616()))
    monkeypatch.setattr(owner, "_callee_feasible_scope_8616",
                        lambda ctx, art, ret, seed, *, helper_return: ((0x2000, 0x2005), ()))
    exit_memory = owner.PathMemory8616(known={0x4000: 0xAA})
    exit_state = owner._PathState8616({"ax": 7, "bx": 3}, exit_memory)
    monkeypatch.setattr(owner, "_simulate_scope_8616",
                        lambda *args, **kwargs: {0x2005: exit_state})
    ctx = _ctx(project=project, entry_call_preservations=(record,))
    registers = {"cs": 0x200, "ds": 0x300, "ax": 1, "sp": 0x80}
    memory = owner.PathMemory8616(known={0x4000: 0x00})
    assert owner._cross_call_8616(
        ctx, artifact, artifact.blocks[0], call, registers, memory) is None
    # Segments survive the helper call; AX takes the met return value, and
    # callee-produced memory replaces the caller's stale copy.
    assert registers["cs"] == 0x200 and registers["ds"] == 0x300
    assert registers["ax"] == 7 and registers["bx"] == 3
    assert "sp" not in registers


def test_cross_call_refuses_unauthenticated_helper_surface(
        monkeypatch: pytest.MonkeyPatch) -> None:
    """A helper record whose surface cannot be re-derived refuses effects."""
    project, artifact, call, record, evidence = _helper_world()
    _helper_certificate_live_8616(monkeypatch, evidence)
    _route_refusal_8616(monkeypatch)
    ctx = _ctx(project=project, entry_call_preservations=(record,))
    registers = {"cs": 0x200, "ax": 1, "sp": 0x80}
    memory = owner.PathMemory8616(known={0x4000: 0x00})
    assert owner._cross_call_8616(
        ctx, artifact, artifact.blocks[0], call, registers, memory
    ) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert registers["ax"] == 1


def test_helper_callee_bytes_follow_surface_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    """The byte census never admits a callee whose surface refused."""
    project, _artifact, _call, record, _evidence = _helper_world()
    ctx = _ctx(project=project)
    _route_refusal_8616(monkeypatch)
    assert owner._census_helper_callee_bytes_8616(
        ctx, record) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert ctx.censused_callees == set()


def test_reconcile_must_meets_explicit_return_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing or disagreeing return exits degrade, never keep stale state."""
    _project, _artifact, _call, record, evidence = _helper_world()
    _helper_certificate_live_8616(monkeypatch, evidence)
    left = owner._PathState8616({"ax": 7, "bx": 1}, owner.PathMemory8616(known={0x4000: 0xAA}))
    right = owner._PathState8616({"ax": 7, "bx": 2}, owner.PathMemory8616(known={0x4000: 0xAA}))
    registers = {"cs": 0x200, "ax": 0, "bx": 0, "sp": 0x80}
    memory = owner.PathMemory8616(known={0x4000: 0x00})
    # A declared-entry ctx is unnecessary: reconcile only meets exit states.
    assert owner._reconcile_call_exit_8616(
        record, None, (0x2005,), {0x2005: left}, registers, memory) is None
    assert registers["ax"] == 7 and registers["bx"] == 1 and registers["cs"] == 0x200
    assert "sp" not in registers
    # Disagreeing return exits transport only the agreed lanes.
    registers = {"cs": 0x200, "ax": 0, "bx": 0}
    memory = owner.PathMemory8616()
    assert owner._reconcile_call_exit_8616(
        record, None, (0x2005, 0x2006), {0x2005: left, 0x2006: right},
        registers, memory) is None
    assert registers["ax"] == 7 and "bx" not in registers
    # A return exit that never produced state yields no register effects.
    registers = {"cs": 0x200, "ax": 0}
    assert owner._reconcile_call_exit_8616(
        record, None, (0x2005, 0x2006), {0x2005: left},
        registers, owner.PathMemory8616()) is None
    assert "ax" not in registers


def test_reconcile_refuses_without_segment_preservation(monkeypatch: pytest.MonkeyPatch) -> None:
    """A proof whose certificate drops CS never reconciles caller state."""
    _project, _artifact, _call, record, evidence = _helper_world()
    _helper_certificate_live_8616(monkeypatch, evidence)
    monkeypatch.setattr(
        EntryDomainCallPreservation8616, "preserved_registers_for",
        lambda self, scope: ("ds", "es", "ss"))
    registers = {"cs": 0x200, "ax": 1}
    memory = owner.PathMemory8616()
    assert owner._reconcile_call_exit_8616(
        record, None, (0x2005,), {0x2005: owner._PathState8616({}, memory)},
        registers, memory) is owner.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
    assert registers["ax"] == 1


def test_helper_native_selection_preserves_return_predecessors():
    """Keep every alternative and loop on a return path, without changing the artifact."""
    blocks = (
        IRBlock(1, successor_addrs=(2, 3)),
        IRBlock(2, successor_addrs=(4, 5)),
        IRBlock(3, successor_addrs=(4,)),
        IRBlock(4, successor_addrs=(2, 6)),
        IRBlock(5, successor_addrs=(5,)),
        IRBlock(6),
    )
    artifact = IRFunctionArtifact(1, blocks)
    ctx = SimpleNamespace(work_units=0, helper_return_hints={})
    assert owner._helper_return_selection_8616(ctx, artifact, frozenset({6})) == frozenset({1, 2, 3, 4, 6})
    assert ctx.work_units >= len(blocks)
    assert artifact.blocks == blocks
    for exits in (frozenset(), frozenset({7}), frozenset({5, 6})):
        assert owner._helper_return_selection_8616(ctx, artifact, exits) is None
    for malformed in ((*blocks, blocks[0]), blocks[1:], (*blocks[:4], blocks[5])):
        assert owner._helper_return_selection_8616(ctx, IRFunctionArtifact(1, malformed), frozenset({6})) is None


def test_helper_return_scope_requires_complete_predecessor_closure():
    """A copied subset must contain every route to the exit, even via a cycle."""
    ctx = SimpleNamespace(work_units=0)
    predecessors = {1: (), 2: (1, 3), 3: (2,), 4: (2,), 5: (1,)}
    complete = frozenset(predecessors)
    rows = {1: IRBlock(1), 2: IRBlock(2), 3: IRBlock(3), 4: IRBlock(4)}
    select = owner._helper_return_scope_8616
    assert select(ctx, complete, predecessors, rows, 1, 4) == frozenset(rows)
    assert ctx.work_units >= len(rows)
    for missing in rows:
        partial = {key: value for key, value in rows.items() if key != missing}
        assert select(ctx, complete, predecessors, partial, 1, 4) == complete
    assert select(ctx, complete, predecessors, {**rows, 7: IRBlock(7)}, 1, 4) == complete


def test_scratch_helper_authenticates_once_per_live_crossing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Share one import inside a crossing, never across writes or later refusals."""
    from tests.ir.source_module import load_source_module

    live = load_source_module("inertia.ir.real16_invocation_domain")
    consumed = SimpleNamespace(proof=None, preserved_registers={"cs"}, scope=None, selector_scope=None)
    monkeypatch.setattr(live, "_consume_cross_call_boundary_8616", lambda *a: consumed)
    monkeypatch.setattr(live, "_selector_incoming_state_bound_8616", lambda *a: True)
    monkeypatch.setattr(live, "_call_scope_uses_owned_identity_8616", lambda *a: False)
    project, caller, call, proof, _ = _helper_world()
    consumed.proof = proof
    ctx = _ctx(project=project, entry_call_preservations=(proof,))
    state = live._PathState8616({"cs": 0x200}, live.PathMemory8616())
    callee, boundary = _callee_world()
    events = []
    current = True
    intact = True

    def authenticate(context, record):
        assert context is ctx and record is proof
        events.append("import")
        if not current:
            return live.Real16InvocationFailure8616.CALL_BOUNDARY_UNPROVEN
        return callee, boundary, None

    def census(context, body, bounds):
        assert body is callee and bounds is boundary
        events.append("census")

    def simulate(context, body, bounds, seed):
        assert body is callee and bounds is boundary and seed is state
        events.append("simulate")
        return frozenset({0x2005}), {0x2005: seed}

    monkeypatch.setattr(live, "_helper_callee_surface_8616", authenticate)
    monkeypatch.setattr(live, "_census_helper_surface_8616", census)
    monkeypatch.setattr(live, "_simulate_helper_surface_8616", simulate)
    monkeypatch.setattr(live, "_feasibility_code_unmodified_8616", lambda *a, **kw: intact)
    monkeypatch.setattr(live, "_feasibility_callsite_bytes_current_8616", lambda *a: True)
    monkeypatch.setattr(live, "_reconcile_call_exit_8616", lambda *a, **kw: events.append("meet"))

    def cross():
        return live._feasibility_call_effect_8616(ctx, caller, caller.blocks[0], call, state)

    assert cross()
    assert events == ["import", "census", "simulate", "meet"]
    events.clear()
    intact = False
    assert not cross()
    assert events == ["import", "census"]
    events.clear()
    intact, current = True, False
    assert not cross()
    assert events == ["import"]


def test_helper_copy_hint_reuses_only_identical_return_graphs() -> None:
    """Reimports can change instructions, edges, entry or continuation independently."""
    blocks = (IRBlock(1, successor_addrs=(2, 3)), IRBlock(2), IRBlock(3))
    ctx = SimpleNamespace(work_units=0, helper_return_hints={})

    def select(graph=blocks, head=1, terminal=2):
        return owner._helper_return_selection_8616(
            ctx, IRFunctionArtifact(head, graph), frozenset({terminal}),
        )

    assert select() == {1, 2}
    first = ctx.work_units
    changed_body = (replace(blocks[0], instrs=(IRInstr("MOV", None, ()),)), *blocks[1:])
    assert select(changed_body) == {1, 2}
    assert 0 < ctx.work_units - first < first
    assert select(terminal=3) == {1, 3}
    assert select(head=3) is None
    assert select() == {1, 2}
    assert select((*blocks[:2], IRBlock(3, successor_addrs=(2,)))) is None
    assert select((*blocks[:2], IRBlock(3, successor_addrs=(4,)))) is None
