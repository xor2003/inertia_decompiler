"""Loop backedge must-meet must overwrite provisional branch snapshots."""

import pytest

from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr, IRValue, MemSpace
from inertia.ir.real16_path_memory8616 import PathMemory8616
from tests.ir.test_branch_transfer_snapshots import _observations, _run
from tests.ir.test_x86_16_invocation_edge_refinement import _branch, _value

pytestmark = pytest.mark.decompiler


def _inner_branch_loop(back_value: int) -> IRFunctionArtifact:
    """Block 20's branch first transfers on the forward predecessor alone."""
    return IRFunctionArtifact(0, (
        IRBlock(0, (IRInstr("JMP", None, (_value(10),), addr=0),),
                successor_addrs=(10,)),
        IRBlock(10, (IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2),
                             (_value(0),), size=2, addr=10),),
                successor_addrs=(20,)),
        IRBlock(20, (_branch(20, "cx", 0, 40),), successor_addrs=(30, 40)),
        IRBlock(30, (IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2),
                             (_value(back_value),), size=2, addr=30),),
                successor_addrs=(20,)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))


def test_pure_transfer_loop_never_publishes_provisional_pruning():
    """Backedge must-meet revokes the first-iteration branch observation."""
    from dataclasses import replace

    original = _inner_branch_loop(1)
    assert _run(original, pure=True).infeasible_edges == ((20, 30),)
    # An unknown second guard makes the changing backedge executable.
    branch = IRBlock(20, (_branch(20, "cx", 0, 25),), successor_addrs=(25, 30))
    guard = IRBlock(25, (_branch(25, "bx", 0, 40),), successor_addrs=(30, 40))
    artifact = replace(original, blocks=(*original.blocks[:2], branch, guard, *original.blocks[3:]))
    baseline = _run(artifact)
    assert baseline.converged
    assert baseline.evaluated_cjmps == 2
    assert not baseline.infeasible_edges
    actual = _run(artifact, pure=True)
    assert _observations(actual) == _observations(baseline)


def test_pure_transfer_loop_agreeing_backedge_keeps_pruning():
    """A backedge that agrees with the forward value proves the pruning real."""
    artifact = _inner_branch_loop(0)
    baseline = _run(artifact)
    actual = _run(artifact, pure=True)
    assert baseline.converged
    assert baseline.infeasible_edges == ((20, 30),)
    assert baseline.live_blocks == frozenset({0, 10, 20, 40})
    assert _observations(actual) == _observations(baseline)


def test_pure_transfer_head_seed_revoked_by_backedge():
    """The head's own seed cannot outlive a disagreeing backedge write."""
    artifact = IRFunctionArtifact(0, (
        IRBlock(0, (_branch(0, "cx", 0, 30),), successor_addrs=(10, 30)),
        IRBlock(10, (IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2),
                             (_value(1),), size=2, addr=10),),
                successor_addrs=(0,)),
        IRBlock(30, (_branch(30, "bx", 0, 40),), successor_addrs=(10, 40)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))
    baseline = _run(artifact)
    actual = _run(artifact, pure=True)
    assert baseline.converged
    assert not baseline.infeasible_edges
    assert _observations(actual) == _observations(baseline)


def test_observable_load_reader_keeps_fresh_snapshot_replay():
    """A hooked LOAD under OBSERVABLE replay falls back to fresh snapshots."""
    load = IRInstr("LOAD", IRValue(MemSpace.TMP, source_tmp=1, size=2),
                   (_value(0x200),), size=2, addr=0)
    artifact = IRFunctionArtifact(0, (
        IRBlock(0, (load, _branch(1, "cx", 0, 40)), successor_addrs=(10, 40)),
        IRBlock(10, (IRInstr("NOP", None, (), addr=10),), successor_addrs=(40,)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))
    reads: list[int] = []

    def read_load(instruction: IRInstr, _span: tuple[int, int] | None,
                  _memory: PathMemory8616) -> int | None:
        """Count every consultation; the fixpoint alone cannot reach three."""
        reads.append(instruction.addr)
        return None

    baseline = _run(artifact, read_load=read_load)
    expected = len(reads)
    reads.clear()
    actual = _run(artifact, pure=True, read_load=read_load)
    assert len(reads) == expected and expected >= 3
    assert actual == baseline


def test_loop_pruning_requires_final_load_observation() -> None:
    """A changing LOAD callback cannot certify a provisionally skipped backedge."""
    captured = IRValue(MemSpace.TMP, source_tmp=1, size=2)
    load = IRInstr("LOAD", captured, (_value(0x200),), size=2, addr=0)
    copy = IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2), (captured,), size=2, addr=0)
    artifact = IRFunctionArtifact(0, (
        IRBlock(0, (load, copy, _branch(1, "cx", 0, 40)), successor_addrs=(10, 40)),
        IRBlock(10, (), successor_addrs=(0,)),
        IRBlock(40, (IRInstr("RET", None, (), addr=40),)),
    ))
    reads = []

    def read_load(*_args):
        reads.append(None)
        return int(len(reads) > 1)

    result = _run(artifact, read_load=read_load)
    assert len(reads) >= 2
    assert not result.infeasible_edges
    assert result.live_blocks == frozenset((0, 10, 40))


@pytest.mark.parametrize("variant", ["valid", "interior_entry", "bypass", "write", "call", "stop", "budget"])
def test_read_only_natural_loop_requires_one_header_exit(variant):
    """Keep a second incoming edge, side effect or incomplete walk outside the replay."""
    from dataclasses import replace

    from inertia.ir.real16_guarded_loop8616 import guarded_loops_8616

    blocks = {block.addr: block for block in _inner_branch_loop(1).blocks}
    if variant == "interior_entry":
        blocks[0] = replace(blocks[0], successor_addrs=(10, 30))
    if variant == "bypass":
        blocks[30] = replace(blocks[30], successor_addrs=(20, 40))
    if variant in {"write", "call"}:
        effect = replace(blocks[30].instrs[0], op="STORE" if variant == "write" else "CALL")
        blocks[30] = replace(blocks[30], instrs=(effect,))
    budget = [0 if variant == "budget" else 100]
    loops = guarded_loops_8616(blocks, set(blocks), 0, 30 if variant == "stop" else 40, (), budget)
    if variant == "valid":
        assert len(loops) == 1
        loop = loops[0]
        assert (loop.header, loop.predecessor, loop.destination) == (20, 10, 40)
        assert loop.members == {20, 30}
    else:
        assert not loops


@pytest.mark.parametrize("reserved", [{20}, {30}, {10}, {40}])
def test_unavailable_loop_members_do_not_hide_adjacent_guards(reserved):
    """Reserve owned members, but allow another loop to share an exterior input or exit."""
    from inertia.ir.real16_guarded_loop8616 import guarded_loops_8616

    blocks = {block.addr: block for block in _inner_branch_loop(1).blocks}
    budget = [100]
    loops = guarded_loops_8616(blocks, set(blocks), 0, 40, (), budget, unavailable_members=reserved)
    if reserved & {20, 30}:
        assert not loops
        if 20 in reserved:
            assert budget == [100 - len(blocks)]
    else:
        assert [loop.members for loop in loops] == [{20, 30}]


def test_guard_discovery_cost_is_independent_of_reserved_header_width():
    """A service loop already owns the header even when it contains many read-only rows."""
    from dataclasses import replace
    from types import SimpleNamespace

    from inertia.ir.real16_comparison_loop8616 import loop_replays_8616
    from inertia.ir.real16_service_loop8616 import ServiceLoop8616

    service = ServiceLoop8616(frozenset({20, 30}), 20, 10, 30, 30, (20, 40))
    costs = []
    for width in (1, 64):
        blocks = {block.addr: block for block in _inner_branch_loop(1).blocks}
        blocks[20] = replace(blocks[20], instrs=blocks[10].instrs * width + blocks[20].instrs)
        blocks[30] = replace(blocks[30], instrs=(IRInstr("CALL", None, (), addr=30),))
        ctx = SimpleNamespace(work_units=0, work_limit=20000, stop_block_addr=40, machine_bytes={})
        assert not loop_replays_8616(ctx, blocks, set(blocks), 0, 40, (), service)
        costs.append(ctx.work_units)
    assert costs[0] == costs[1]


@pytest.mark.parametrize("cut", [False, True])
def test_loop_discovery_filters_each_edge_once_per_scope(cut: bool) -> None:
    """An acyclic comparison and a LOOP share only this invocation's admitted edges."""
    from collections import Counter
    from types import SimpleNamespace

    from inertia.ir.real16_comparison_loop8616 import loop_replays_8616

    probes = Counter()

    class Excluded(set):
        def __contains__(self, edge):
            probes[edge] += 1
            return super().__contains__(edge)

    blocks = {block.addr: block for block in _inner_branch_loop(1).blocks}
    machine = {10: b"\xf3\xa6", 20: b"\xe2\xfe", 30: b"\x90"}
    ctx = SimpleNamespace(work_units=0, work_limit=20000, stop_block_addr=40, machine_bytes=machine)
    excluded = Excluded({(30, 20)} if cut else ())
    loops = loop_replays_8616(ctx, blocks, set(blocks), 0, 40, excluded, None)
    assert [replay.region.members for replay in loops] == ([] if cut else [{20, 30}])
    assert probes == Counter((a, b) for a, block in blocks.items() for b in block.successor_addrs)


def test_loop_graph_charges_both_walks_on_reuse() -> None:
    """Only construction is shared. Every candidate still owes both edge walks."""
    from types import SimpleNamespace

    from inertia.ir.real16_comparison_loop8616 import _LoopGraph8616

    blocks = {block.addr: block for block in _inner_branch_loop(1).blocks}
    ctx = SimpleNamespace(work_units=0)
    graph = _LoopGraph8616(ctx, blocks, set(blocks), {(30, 20)})
    edges = sum(len(block.successor_addrs) for block in blocks.values())
    forward, reverse, members = graph.for_component(20)
    assert members == {20}
    assert ctx.work_units == len(blocks) + 2 * edges + 1
    assert forward[30] == [] and reverse[20] == [10]
    graph.for_component(20)
    assert ctx.work_units == len(blocks) + 3 * edges + 2


def test_component_reverse_walk_stays_inside_forward_closure() -> None:
    """An incoming path outside the cycle cannot lead back to a descendant."""
    from types import SimpleNamespace

    from inertia.ir.real16_comparison_loop8616 import _LoopGraph8616

    blocks = {block.addr: block for block in _inner_branch_loop(1).blocks}
    ctx = SimpleNamespace(work_units=0)
    graph = _LoopGraph8616(ctx, blocks, set(blocks), ())
    _, _, members = graph.for_component(20)
    assert members == {20, 30}
    assert ctx.work_units == len(blocks) + 2 * 5 + 3  # inspect 10->20, 30->20 and 20->30


@pytest.mark.parametrize("bridge", [False, True])
@pytest.mark.parametrize("ax", [0, 1, None])
def test_deferred_branch_requires_the_same_edge_before_propagating_registers(tmp_path, ax, bridge):
    """Reject a stale or unknown edge before using even a known predecessor write."""
    from inertia.ir import real16_edge_feasibility8616 as edge
    from inertia.ir.real16_service_loop8616 import ServiceLoop8616
    from tests.ir.test_callee_local_feasibility import SHARED, world

    ctx, _ = world(tmp_path, SHARED)
    prior = IRBlock(10, (
        IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2), (_value(1),), size=2, addr=10),
        _branch(11, "ax", 0, 20),
    ), successor_addrs=(20, 30))
    middle = IRBlock(20, (
        IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2), (_value(2),), size=2, addr=20),
    ), successor_addrs=(25,))
    addr = 25 if bridge else 20
    current = IRBlock(addr, (_branch(addr, "cx", 2 if bridge else 1, 30),), successor_addrs=(30, 40))
    artifact = IRFunctionArtifact(10, (prior, middle, current) if bridge else (prior, current))
    loop = ServiceLoop8616(frozenset({10, 20, addr, 30}), 10, 0, 30, 31, (addr, 40), pure_branches={10: prior})
    seed = {} if ax is None else {"ax": ax}
    bits = edge._KbPathState8616(edge._kb_seed_state_8616(seed), PathMemory8616())
    _, selected, pending = loop._advance_branch(ctx, artifact, prior, bits, (20,), ())
    assert selected == (20,) and pending == (prior,)
    if bridge:
        _, selected, pending = loop._advance_branch(ctx, artifact, middle, bits, None, pending)
        assert tuple(selected) == (25,) and pending == (prior, middle)
    _, successors, pending = loop._advance_branch(ctx, artifact, current, bits, None, pending)
    assert not pending
    assert tuple(successors) == ((30,) if ax == 0 else ())
