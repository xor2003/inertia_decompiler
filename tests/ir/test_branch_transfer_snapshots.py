"""Branch observations from a pure transfer must equal fresh snapshot replay."""

import time
from dataclasses import replace

import pytest

from inertia.ir import real16_edge_feasibility8616 as owner
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr, IRValue, MemSpace
from inertia.ir.real16_path_memory8616 import PathMemory8616
from inertia.ir.ssa_function import build_x86_16_ir_predecessor_map
from tests.ir.test_x86_16_invocation_edge_refinement import _branch, _live_source_diamond, _value

pytestmark = pytest.mark.decompiler


def _run(artifact, *, pure=False, scheduled=False, work=10000, iterations=64, **kwargs):
    return owner.invocation_feasible_scope_8616(
        artifact=artifact,
        dangerous=frozenset(block.addr for block in artifact.blocks),
        predecessor_map=build_x86_16_ir_predecessor_map(artifact),
        head_addr=0, call_block_addr=40, callsite_addr=40,
        seed={"ax": 0, "cx": 0}, seed_memory=PathMemory8616(),
        apply_service=lambda *_: False, iteration_limit=iterations,
        deadline=time.monotonic() + 5, work_limit=work,
        branch_snapshot_replay=(owner.BranchSnapshotReplay8616.EXECUTABLE_EDGES if scheduled else
                                owner.BranchSnapshotReplay8616.PURE_TRANSFER
                                if pure else owner.BranchSnapshotReplay8616.OBSERVABLE),
        **kwargs,
    )


def _observations(result):
    # Early entry pruning changes how many branch observations are needed,
    # while these published proof results must remain identical.
    return (result.live_blocks, result.infeasible_edges,
            result.proven_edges, result.converged, result.call_cut)


def _long_branch(register: str = "bx"):
    rows = tuple(IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2),
                        (_value(i),), size=2, addr=i) for i in range(30))
    return IRFunctionArtifact(0, (
        IRBlock(0, (*rows, _branch(30, register, 0, 35)), successor_addrs=(35, 40)),
        IRBlock(35, (IRInstr("NOP", None, (), addr=35),), successor_addrs=(40,)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))


def test_pure_branch_transfer_fits_budget_without_reexecuting_rows():
    artifact = _long_branch()
    baseline = _run(artifact)
    actual = _run(artifact, pure=True, work=45)
    assert actual.converged
    assert _observations(actual) == _observations(baseline)
    assert actual.work_units < baseline.work_units
    assert not _run(artifact, work=45).converged


def test_refinement_uses_latest_round_branch_states():
    artifact = _live_source_diamond()
    baseline = _run(artifact)
    actual = _run(artifact, pure=True)
    assert _observations(actual) == _observations(baseline)
    assert actual.infeasible_edges == ((0, 20), (20, 30))
    assert 0 < actual.evaluated_cjmps <= baseline.evaluated_cjmps


@pytest.mark.parametrize("budget", [0, 1, 8, 20])
def test_incomplete_transfer_never_publishes_provisional_branches(budget):
    result = _run(_long_branch(), pure=True, work=budget)
    assert not result.converged
    assert not result.infeasible_edges


def test_unconverged_fixpoint_cannot_publish_collected_branch():
    result = _run(_live_source_diamond(), pure=True, iterations=1)
    assert not result.converged
    assert not result.infeasible_edges


def test_observable_call_handler_keeps_fresh_replay():
    artifact = IRFunctionArtifact(0, (
        IRBlock(0, (IRInstr("CALL", None, (_value(100),), addr=0),
                    _branch(1, "ax", 1, 35)), successor_addrs=(35, 40)),
        IRBlock(35, (IRInstr("NOP", None, (), addr=35),), successor_addrs=(40,)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))
    calls = []

    def apply_call(instruction, registers, memory):
        calls.append(instruction.addr)
        return False

    baseline = _run(artifact, apply_call=apply_call)
    expected_calls = len(calls)
    calls.clear()
    actual = _run(artifact, pure=True, apply_call=apply_call)
    assert len(calls) == expected_calls and expected_calls >= 2
    assert actual == baseline


def test_native_callee_keeps_identical_effects_with_less_charged_work(tmp_path, monkeypatch):
    from inertia.ir import real16_invocation_domain as domain
    from tests.ir.test_callee_local_feasibility import SHARED, native, world

    ctx, proof = world(tmp_path, bytes.fromhex("b80000") * 20 + SHARED)
    baseline_ctx = replace(ctx, work_units=0, accounted_work_units=0,
                           raw_facts=set(), normalized_facts=set(), classified_facts=set(),
                           materialized_facts=set(), checked_stores=0, failures=0)
    ctx.work_units = ctx.accounted_work_units = 0
    seed = domain._PathState8616(
        {"cs": native.LOAD_SEGMENT, "ss": native.LOAD_SEGMENT + 0x10, "esp": 0x100},
        PathMemory8616(),
    )
    actual = domain._simulate_callee_8616(ctx, proof, seed)
    assert isinstance(actual, dict), actual
    feasible = domain.invocation_feasible_scope_8616

    def fresh_replay(**kwargs):
        kwargs["branch_snapshot_replay"] = owner.BranchSnapshotReplay8616.OBSERVABLE
        return feasible(**kwargs)

    monkeypatch.setattr(domain, "invocation_feasible_scope_8616", fresh_replay)
    baseline = domain._simulate_callee_8616(baseline_ctx, proof, seed)
    assert actual == baseline
    assert ctx.raw_facts == ctx.normalized_facts == ctx.classified_facts == ctx.materialized_facts
    assert ctx.raw_facts == baseline_ctx.raw_facts
    assert ctx.failures == baseline_ctx.failures == 0
    assert ctx.work_units < baseline_ctx.work_units


def _guarded_expensive_loop():
    """Entry guards exclude a large error loop without assuming loop state."""
    expensive = tuple(IRInstr("NOP", None, (), addr=20) for _ in range(200))
    return IRFunctionArtifact(0, (
        IRBlock(0, (_branch(0, "cx", 0, 10),), successor_addrs=(10, 20)),
        IRBlock(10, (_branch(10, "ax", 0, 40),), successor_addrs=(20, 40)),
        IRBlock(20, (*expensive, IRInstr("JMP", None, (_value(20),), addr=20)),
                successor_addrs=(20,)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))


def test_pure_entry_chain_excludes_expensive_dead_loop_before_fixpoint():
    """Two stable entry guards need not transfer their unreachable error loop."""
    artifact = _guarded_expensive_loop()
    baseline = _run(artifact)
    assert baseline.converged
    assert baseline.live_blocks == frozenset({0, 10, 40})
    actual = _run(artifact, pure=True, work=100)
    assert actual.converged
    assert _observations(actual) == _observations(baseline)
    assert actual.work_units < 100


def test_completed_entry_pruning_does_not_repeat_the_same_fixpoint(monkeypatch, request):
    """A round already run on its final pruned CFG needs no identical retry."""
    import sys

    from tests.ir.source_module import load_source_module

    monkeypatch.setattr(request.module, "owner", load_source_module(owner.__name__))

    artifact = _guarded_expensive_loop()
    calls = []
    code = owner._kb_fixpoint_8616.__code__

    def profile(frame, event, _argument):
        if event == "call" and frame.f_code is code:
            calls.append(1)

    previous = sys.getprofile()
    sys.setprofile(profile)
    try:
        actual = _run(artifact, pure=True)
    finally:
        sys.setprofile(previous)
    assert _observations(actual) == _observations(_run(artifact))
    assert calls == [1]


@pytest.mark.parametrize("work", [0, 1, 8, 20])
def test_entry_chain_exhaustion_never_publishes_early_edges(work):
    """Partial prefix/cone evaluation cannot publish its provisional guards."""
    actual = _run(_guarded_expensive_loop(), pure=True, work=work)
    assert not actual.converged
    assert not actual.infeasible_edges


def test_entry_chain_backedge_requires_the_original_must_meet():
    """An initially true entry condition can change on a reachable backedge."""
    artifact = _guarded_expensive_loop()
    head = artifact.blocks[0]
    changing = IRBlock(20, (
        IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2), (_value(1),), addr=20),
    ), successor_addrs=(0, 40))
    # The second guard must allow the changing block on the first lap.
    maybe = IRBlock(10, (_branch(10, "bx", 0, 40),), successor_addrs=(20, 40))
    loop = replace(artifact, blocks=(head, maybe, changing, artifact.blocks[3]))
    baseline = _run(loop)
    actual = _run(loop, pure=True)
    assert _observations(actual) == _observations(baseline)
    assert (0, 20) not in actual.infeasible_edges


@pytest.mark.parametrize("producer,method", [
    (owner._BranchTransferCollector8616, "__init__"),
    (owner._BranchTransferCollector8616, "__call__"),
    (owner._BranchTransferObservation8616, "__init__"),
    (owner, "_kb_entry_chain_edges_8616"),
    (owner, "_kb_entry_chain_scope_8616"),
])
def test_replaced_collector_keeps_native_callee_on_fresh_replay(tmp_path, monkeypatch, producer, method):
    from inertia.ir import real16_invocation_domain as domain
    from tests.ir.test_callee_local_feasibility import SHARED, native, world

    ctx, proof = world(tmp_path, SHARED)

    def untrusted(*_args, **_kwargs):
        raise AssertionError("A changed observation producer cannot authorize pure replay")

    if producer is owner._BranchTransferCollector8616:
        class ChangedCollector(producer):
            pass

        monkeypatch.setattr(owner, "_BranchTransferCollector8616", ChangedCollector)
        producer = ChangedCollector
    monkeypatch.setattr(producer, method, untrusted)
    seed = domain._PathState8616(
        {"cs": native.LOAD_SEGMENT, "ss": native.LOAD_SEGMENT + 0x10, "esp": 0x100, "ax": 0},
        PathMemory8616(),
    )
    actual = domain._simulate_callee_8616(ctx, proof, seed)
    assert isinstance(actual, dict), actual
    assert actual[proof.callee.return_block_addrs[0]].registers["ax"] == 1


def test_interior_loop_header_skips_unreachable_expensive_body():
    """A back edge below the entry must earn reachability before entering its meet."""
    expensive = tuple(IRInstr("NOP", None, (), addr=20) for _ in range(200))
    artifact = IRFunctionArtifact(0, (
        IRBlock(0, (IRInstr("JMP", None, (_value(10),), addr=0),), successor_addrs=(10,)),
        IRBlock(10, (_branch(10, "ax", 0, 40),), successor_addrs=(20, 40)),
        IRBlock(20, (*expensive, IRInstr("JMP", None, (_value(10),), addr=20)), successor_addrs=(10,)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))
    result = _run(artifact, pure=True, work=100)
    assert result.converged
    assert result.live_blocks == frozenset({0, 10, 40})
    assert (10, 20) in result.infeasible_edges


@pytest.mark.parametrize("scheduled", [False, True])
def test_retained_terminal_branch_with_inert_repeat_matches_fresh_replay(scheduled: bool) -> None:
    """A callback-free branch can reuse its last converged integer edge observation."""
    artifact = _long_branch()
    hooks = {"apply_repeat": lambda *_: owner.RepeatedStoreStatus8616.NOT_APPLICABLE,
             "repeat_consult_noop": lambda _: True}
    full = _run(artifact, scheduled=scheduled, **hooks)
    reused = _run(artifact, scheduled=scheduled, retain_pure_terminal=True, **hooks)
    assert full.converged and reused.converged
    assert _observations(reused) == _observations(full)
    assert reused.evaluated_cjmps == full.evaluated_cjmps
    assert reused.work_units < full.work_units


@pytest.mark.parametrize("scheduled", [False, True])
def test_declined_repeat_replays_terminal_branch(scheduled: bool) -> None:
    """The presence of an observable repeat hook preserves its original visit schedule."""
    artifact = _long_branch()
    def observed(retain):
        visits = []
        def hook(block, *_):
            visits.append(block.addr)
            return owner.RepeatedStoreStatus8616.NOT_APPLICABLE
        result = _run(artifact, scheduled=scheduled, retain_pure_terminal=retain, apply_repeat=hook,
                      repeat_consult_noop=lambda _: False)
        assert result.converged
        return visits, _observations(result)
    assert observed(True) == observed(False)


def test_scheduled_calls_require_a_live_edge_and_a_confirmed_snapshot():
    """An unreachable CALL contributes no effects, while the same reachable CALL still runs."""
    artifact = _live_source_diamond()
    live = list(artifact.blocks)
    assert isinstance(live[3], IRBlock)
    live[3] = replace(live[3], instrs=(IRInstr("CALL", None, (_value(100),), addr=30),))
    artifact = replace(artifact, blocks=tuple(live))
    calls = []

    def apply_call(instruction, registers, memory):
        calls.append(instruction.addr)
        return False

    baseline = _run(artifact, apply_call=apply_call)
    assert 30 in calls
    calls.clear()
    actual = _run(artifact, scheduled=True, apply_call=apply_call)
    assert _observations(actual) == _observations(baseline)
    assert not calls
    assert actual.work_units < baseline.work_units
    blocks = list(artifact.blocks)
    assert isinstance(blocks[0], IRBlock)
    blocks[0] = replace(blocks[0], instrs=(*blocks[0].instrs[:-1], _branch(1, "bx", 0, 10)))
    uncertain = _run(replace(artifact, blocks=tuple(blocks)), scheduled=True, apply_call=apply_call)
    assert 30 in uncertain.live_blocks and 30 in calls


def test_scheduled_edge_requires_agreement_after_callback():
    """A differing call result on the snapshot walk invalidates the withheld edge."""
    artifact = IRFunctionArtifact(0, (
        IRBlock(0, (IRInstr("CALL", None, (_value(100),), addr=0),
                    _branch(1, "ax", 1, 35)), successor_addrs=(35, 40)),
        IRBlock(35, (IRInstr("NOP", None, (), addr=35),), successor_addrs=(40,)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))
    calls = []

    def change_answer(instruction, registers, memory):
        registers["ax"] = int(bool(calls))
        calls.append(instruction.addr)
        return True

    actual = _run(artifact, scheduled=True, apply_call=change_answer)
    assert len(calls) >= 2
    assert not actual.converged and not actual.infeasible_edges
    assert actual.live_blocks == frozenset({0, 35, 40})


def test_scheduled_withheld_edge_still_needs_independent_replay() -> None:
    """A branch used to withhold a meet input cannot certify its own decision."""
    artifact = _long_branch("ax")
    hooks = {"apply_repeat": lambda *_: owner.RepeatedStoreStatus8616.NOT_APPLICABLE,
             "repeat_consult_noop": lambda _: True}
    full = _run(artifact, scheduled=True, **hooks)
    reused = _run(artifact, scheduled=True, retain_pure_terminal=True, **hooks)
    assert full.converged and (0, 40) in full.infeasible_edges
    assert _observations(reused) == _observations(full)
    assert reused.work_units == full.work_units


@pytest.mark.parametrize("mode", ["stable", "observable", "changed", "store"])
def test_terminal_load_rechecks_the_read_before_reusing_branch(mode):
    """Only skip pure branch arithmetic after a current read of the same memory."""
    base = _long_branch()
    tmp = IRValue(MemSpace.TMP, source_tmp=1, size=2)
    load = IRInstr("LOAD", tmp, (_value(0),), size=2, addr=28)
    move = IRInstr("MOV", IRValue(MemSpace.REG, name="bx", size=2), (tmp,), size=2, addr=29)
    before = (IRInstr("STORE", None, (_value(0), _value(1)), size=2, addr=27),) if mode == "store" else ()
    head = base.blocks[0]
    rows = (*head.instrs[:-3], *before, load, move, head.instrs[-1])
    artifact = replace(base, blocks=(replace(head, instrs=rows), *base.blocks[1:]))

    def run(retain):
        reads = []

        def read(instruction, span, _memory):
            reads.append((instruction.addr, span))
            return 1 if mode == "changed" and len(reads) > 1 else 0

        result = _run(
            artifact, read_load=read, retain_pure_terminal=retain,
            apply_repeat=lambda *_: owner.RepeatedStoreStatus8616.NOT_APPLICABLE,
            repeat_consult_noop=lambda _: True, load_reader_readonly=lambda: mode != "observable",
        )
        return result, reads

    fresh, baseline = run(False)
    reused, reads = run(True)
    assert baseline and reads[:2] == baseline[:2]
    assert _observations(reused) == _observations(fresh)
    if mode == "stable":
        assert reused.work_units < fresh.work_units
    elif mode == "changed":
        # The first replay falls back. Later rounds may reuse the new answer.
        assert len(reads) > len(baseline)
        assert (0, 35) in reused.infeasible_edges
    else:
        assert reused.work_units >= fresh.work_units
    if mode == "observable":
        assert reads == baseline
