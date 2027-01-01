"""Root-only infeasible edges must filter register and memory predecessor joins."""
import time
from types import SimpleNamespace

import pytest

import inertia.ir.real16_invocation_domain as domain
import tests.ir.test_x86_16_declared_resize_boundary as native
from inertia.ir.core import IRBlock, IRFunctionArtifact
from inertia.ir.real16_path_memory8616 import PathMemory8616


@pytest.mark.parametrize("unknown", [False, True])
def test_native_live_predecessor_diamond(unknown: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    """Impossible direct edge cannot poison the live shared resize block."""
    from inertia.ir import real16_comparison_loop8616 as loops

    def unexpected(*args: object) -> None:
        pytest.fail("forward-only diamond requested cycle discovery")

    monkeypatch.setattr(loops, "loop_replays_8616", unexpected)

    setup = "648b1e0005" if unknown else "bb8000"
    caller = bytes.fromhex("b80001 8ec0 b8004a " + setup + " 83fb40 7203 bb4000 cd21 e80100 c3")
    delta = 2 if unknown else 0
    env = native._environment()
    boot = native._boot(caller, env)
    project, _, coverage = native._world(boot, len(caller))
    int_addr = native.MODULE_BASE + 19 + delta
    relation = native._resize_relation(env, int_addr)
    premise = native._resize_premise(project, coverage, int_addr + 2, boot, (relation,))
    edge = (native.MODULE_BASE, int_addr)
    if unknown:
        assert not premise.complete
        assert edge not in premise.infeasible_edges
    else:
        assert edge in premise.infeasible_edges
        assert premise.complete
        assert len(premise.service_consumptions) == 1
        assert premise.service_consumptions[0].answer_bx == 0x40


@pytest.mark.parametrize("filtered", [False, True])
def test_scope_filter_is_explicit_and_meets_memory(
    monkeypatch: pytest.MonkeyPatch, filtered: bool,
) -> None:
    """Ambient root evidence cannot leak into an unfiltered nested scope."""
    from tests.ir.source_module import load_source_module

    # This unit spy replaces a direct Cython call. Keep the production owner installed.
    scope_owner = load_source_module("inertia.ir.real16_invocation_domain")
    head, other, shared = 0x1000, 0x1003, 0x1006
    artifact = IRFunctionArtifact(head, (
        IRBlock(head, successor_addrs=(other, shared)),
        IRBlock(other, successor_addrs=(shared,)), IRBlock(shared),
    ))
    impossible = frozenset({(head, shared)})
    ctx = SimpleNamespace(deadline=time.monotonic() + 5, callsite_addr=123,
                          stop_block_addr=shared,
                          edge_feasibility=SimpleNamespace(infeasible_edges=tuple(impossible)))
    seed = scope_owner._PathState8616({}, PathMemory8616())

    def block_exit(ctx: object, artifact: object, block: IRBlock,
                   entry: scope_owner._PathState8616, *, stop_after: int | None,
                   preheader: scope_owner._PreheaderGuard8616 | None = None) -> scope_owner._PathState8616:
        assert preheader is None
        state = scope_owner._PathState8616(dict(entry.registers), entry.memory.copy())
        if block.addr in (head, other):
            value = 0x80 if block.addr == head else 0x40
            state.registers["bx"] = value
            state.memory.apply_write(0x2000, 1, bytes([value]))
        return state

    monkeypatch.setattr(scope_owner, "_simulate_path_block_8616", block_exit)
    kwargs = {"infeasible_edges": impossible} if filtered else {}
    result = scope_owner._simulate_scope_8616(
        ctx, artifact, frozenset({head, other, shared}), head, seed,
        stop_after=None, callsite_addr=None, **kwargs,
    )
    assert isinstance(result, dict)
    joined = result[shared]
    if filtered:
        assert joined.registers["bx"] == 0x40
        assert joined.memory.known[0x2000] == 0x40
        assert not joined.memory.unknown
    else:
        assert "bx" not in joined.registers
        assert 0x2000 not in joined.memory.known
        assert 0x2000 in joined.memory.unknown
    assert ctx.callsite_addr == 123


def test_retreating_edges_include_self_and_ignore_external_targets() -> None:
    """Collect potential cycles in the same pass as ordinary IR predecessors."""
    from inertia.ir.ssa_function import build_x86_16_ir_predecessor_map

    artifact = IRFunctionArtifact(10, (
        IRBlock(10, successor_addrs=(0, 20)), IRBlock(20, successor_addrs=(10, 20)),
    ))
    edges: list[tuple[int, int]] = []
    preds = build_x86_16_ir_predecessor_map(artifact, retreating_edges=edges)
    assert preds == build_x86_16_ir_predecessor_map(artifact) == {10: (20,), 20: (10, 20)}
    assert edges == [(20, 10), (20, 20)]


def test_retreating_edges_only_require_replay_in_the_live_scope() -> None:
    """Back edges in a later region or proved infeasible cannot close a live cycle."""
    edges = [(20, 10), (30, 30)]
    assert not domain._scope_may_cycle_8616(edges, {10, 20}, {(20, 10)})
    assert not domain._scope_may_cycle_8616(edges, {20}, set())
    assert domain._scope_may_cycle_8616(edges, {10, 20}, set())
    assert domain._scope_may_cycle_8616(edges, {30}, {(20, 10)})
