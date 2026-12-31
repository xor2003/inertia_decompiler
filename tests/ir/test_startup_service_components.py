"""Bound startup service discovery without losing cyclic or ambiguous calls."""

from types import SimpleNamespace

from inertia.frontend.x86_16.interrupt_contract import interrupt_core_addr_8616
from inertia.ir.core import IRBlock, IRInstr, IRValue, MemSpace
from inertia.ir.real16_service_loop8616 import _startup_loop


def _scan(edges, services, excluded=()):
    target = IRValue(MemSpace.CONST, const=interrupt_core_addr_8616(0x21), size=2)
    blocks = {}
    predecessors = {a: [] for a in edges}
    for a, successors in edges.items():
        rows = (IRInstr("STORE", None, (), addr=a),)
        if a in services:
            rows += (IRInstr("CALL", None, (target,), addr=a),)
        blocks[a] = IRBlock(a, rows, successor_addrs=successors)
        for successor in successors:
            predecessors[successor].append(a)
    ctx = SimpleNamespace(work_units=0)
    result = _startup_loop(ctx, blocks, set(blocks), 0, set(excluded), predecessors)
    return result, ctx.work_units


def test_linear_services_before_loop_take_linear_work():
    """A run of noncyclic queries cannot keep walking the entire remaining CFG."""
    edges = {a: (a + 1,) for a in range(32)}
    edges.update({32: (33,), 33: (32, 34), 34: ()})
    loop, work = _scan(edges, set(range(33)))
    assert loop.members == {32, 33}
    assert loop.outgoing == (33, 34)
    assert work < 5 * len(edges)


def test_excluded_back_edge_and_multiple_cycles_refuse():
    edges = {0: (1,), 1: (1, 2), 2: (2, 3), 3: ()}
    assert _scan(edges, {0, 1, 2})[0] is None
    assert _scan(edges, {0, 1, 2}, {(1, 1)})[0].members == {2}
    assert _scan(edges, {0, 1, 2}, {(1, 1), (2, 2)})[0] is None


def test_head_cycle_cannot_hide_later_lower_address_back_edge():
    edges = {0: (3,), 3: (0, 1), 1: (2,), 2: (1, 4), 4: ()}
    loop, _ = _scan(edges, {0, 1, 3})
    assert loop.members == {1, 2}
