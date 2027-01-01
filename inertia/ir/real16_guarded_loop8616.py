"""Exit-sensitive data flow for single-entry, read-only natural loops.

Layer: IR (invocation/control proof).
Owns typed Value, Address, Condition, instruction facts, and lossless normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.

Responsibility: recover the transfer on a loop's unique outgoing edge
without publishing the first visit's branch decisions as global facts.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from inertia.ir.core import IRBlock, IRInstr
from inertia.ir.real16_path_memory8616 import PathMemory8616

if TYPE_CHECKING:
    from inertia.ir import real16_edge_feasibility8616 as edge


@dataclass(frozen=True)
class GuardedLoop8616:
    """One checked single-entry region with only a header exit."""

    header: int
    predecessor: int
    destination: int
    members: frozenset[int]


@dataclass(frozen=True)
class GuardedWalkBudget8616:
    """Reserve ordinary convergence work before attempting optional loop precision.

    At most one quarter of the remaining work is offered to a walk. A scalar
    visit can require a fresh native binding, a scalar transfer and a known-bits
    transfer. Use that upper estimate for admission only. The owning census
    still charges the actual work, including an abandoned attempt.
    """

    reserve: int
    visits: int

    @staticmethod
    def start(remaining: int, visits: int) -> GuardedWalkBudget8616:
        """Freeze this attempt's allowance. Never refill it at back edges."""
        return GuardedWalkBudget8616(remaining - max(remaining, 0) // 4, visits)

    def admits(self, index: int, block: IRBlock, remaining: int) -> bool:
        """Decline the next whole visit before it would encroach on the reserve."""
        estimate = 3 * (1 + len(block.instrs) + len(block.successor_addrs))
        return index < self.visits and remaining - self.reserve >= estimate


def _read_only_8616(block: IRBlock, budget: list[int]) -> bool:
    """Admit scalar effects, ordinary loads and at most one terminal guard."""
    rows = block.instrs
    budget[0] -= len(rows) + 1
    if budget[0] < 0 or not rows:
        return False
    if len(block.successor_addrs) != (2 if rows[-1].op == "CJMP" else 1):
        return False
    for index, row in enumerate(rows):
        if row.op in ("STORE", "CALL", "RET") or (row.op == "CJMP" and index != len(rows) - 1):
            return False
    return True


def _backward_body_8616(
    blocks: Mapping[int, IRBlock],
    predecessors: Mapping[int, Collection[int]],
    header: int,
    latch: int,
    boundaries: Collection[int],
    budget: list[int],
) -> frozenset[int] | None:
    """Trace one back edge to its header, stopping before any exterior input."""
    if tuple(blocks[latch].successor_addrs) != (header,):
        return None
    seen = {header}
    pending = [latch]
    while pending:
        addr = pending.pop()
        if addr in seen:
            continue
        if addr in boundaries or not _read_only_8616(blocks[addr], budget):
            return None
        incoming = predecessors.get(addr, ())
        budget[0] -= len(incoming)
        if not incoming or budget[0] < 0:
            return None
        seen.add(addr)
        pending.extend(incoming)
    if not any(header in predecessors.get(a, ()) for a in seen if a != header):
        return None
    if any(b not in seen for a in seen if a != header for b in blocks[a].successor_addrs):
        return None
    return frozenset(seen)


def guarded_loops_8616(
    blocks: Mapping[int, IRBlock],
    scope: Collection[int],
    head: int,
    stop: int | None,
    excluded: Collection[tuple[int, int]],
    budget: list[int],
    *, unavailable_members: Collection[int] = (),
) -> tuple[GuardedLoop8616, ...]:
    """Retain all CFG edges but exclude already owned blocks from new loop bodies."""
    predecessors: dict[int, list[int]] = {}
    for addr in scope:
        budget[0] -= 1
        if budget[0] < 0:
            return ()
        for target in blocks[addr].successor_addrs:
            if target in scope and (addr, target) not in excluded:
                predecessors.setdefault(target, []).append(addr)
    return guarded_from_predecessors_8616(blocks, scope, head, stop, predecessors, budget, unavailable_members)


def guarded_from_predecessors_8616(
    blocks: Mapping[int, IRBlock], scope: Collection[int], head: int, stop: int | None,
    predecessors: Mapping[int, list[int]], budget: list[int], unavailable_members: Collection[int],
) -> tuple[GuardedLoop8616, ...]:
    """Discover guarded regions from the current scope's already filtered incoming edges."""
    boundaries = {head} if stop is None else {head, stop}
    boundaries.update(unavailable_members)
    regions: list[GuardedLoop8616] = []
    for header, incoming in sorted(predecessors.items()):
        if (
            header in boundaries or len(incoming) != 2 or len(blocks[header].successor_addrs) != 2
            or not _read_only_8616(blocks[header], budget)
        ):
            continue
        for latch, predecessor in (incoming, incoming[::-1]):
            members = _backward_body_8616(blocks, predecessors, header, latch, boundaries, budget)
            if members is None or predecessor in members:
                continue
            outgoing = set(blocks[header].successor_addrs) - members
            if len(outgoing) == 1 and outgoing.issubset(scope):
                regions.append(GuardedLoop8616(header, predecessor, outgoing.pop(), members))
                break
    return tuple(regions)


def _no_service_8616(_row: IRInstr, _registers: dict[str, int], _memory: PathMemory8616) -> bool:
    """A read-only scalar region never grants service authority."""
    return False


@dataclass
class GuardedExit8616:
    """Reuse a completed local walk only for its current exterior input."""

    loop: GuardedLoop8616
    incoming: edge._KbPathState8616 | None = None
    escaping: edge._KbPathState8616 | None = None

    def replay(
        self,
        blocks: Mapping[int, IRBlock],
        entry: edge._KbPathState8616,
        read_load: Callable[[IRInstr, tuple[int, int] | None, PathMemory8616], int | None] | None,
        repeat_noop: Callable[[IRBlock], bool],
        load_readonly: Callable[[], bool],
        budget: list[int],
        deadline: float,
        iteration_limit: int,
    ) -> edge._KbPathState8616 | None:
        """Return only the exiting visit, leaving normal transfer snapshots untouched."""
        from inertia.ir import real16_edge_feasibility8616 as edge

        if not load_readonly() or not all(repeat_noop(blocks[addr]) for addr in self.loop.members):
            return None
        if self.incoming == entry:
            return self.escaping
        self.incoming, self.escaping = entry, None
        at = self.loop.header
        state = entry
        visited: set[int] = set()
        allowance = GuardedWalkBudget8616.start(budget[0], iteration_limit * len(self.loop.members))
        for index in range(allowance.visits):
            if not allowance.admits(index, blocks[at], budget[0]):
                return None
            budget[0] -= 1
            if budget[0] < 0 or time.monotonic() > deadline:
                return None
            block = blocks[at]
            visited.add(at)
            observations: dict[int, edge._BranchTransferObservation8616] = {}
            state = edge._kb_block_exit_8616(
                block, state, _no_service_8616, stop_after=None,
                sink=edge._branch_transfer_collector_8616(observations, block, budget),
                budget=budget, read_load=read_load,
            )
            denied = observations[at].infeasible_edges
            successors = [target for target in block.successor_addrs if (at, target) not in denied]
            if len(successors) != 1:
                return None
            at = successors[0]
            if at == self.loop.destination:
                if visited == self.loop.members and budget[0] >= 0 and time.monotonic() <= deadline:
                    self.escaping = state
                return self.escaping
        return None

@dataclass
class GuardedExitPlan8616:
    """Project just the loop's actual exit onto the destination's predecessor meet."""

    regions: tuple[GuardedExit8616, ...]
    blocks: Mapping[int, IRBlock]
    read_load: Callable[[IRInstr, tuple[int, int] | None, PathMemory8616], int | None] | None
    repeat_noop: Callable[[IRBlock], bool]
    load_readonly: Callable[[], bool]
    budget: list[int]
    deadline: float
    iteration_limit: int

    def incoming(
        self, destination: int, predecessors: Collection[int],
        exits: Mapping[int, edge._KbPathState8616],
    ) -> Mapping[int, edge._KbPathState8616]:
        """Replace no other predecessor, even when it shares the loop's destination."""
        incoming = exits
        for replay in self.regions:
            region = replay.loop
            if region.destination != destination or region.header not in predecessors:
                continue
            exterior = exits.get(region.predecessor)
            if exterior is None:
                continue
            escaping = replay.replay(
                self.blocks, exterior, self.read_load, self.repeat_noop, self.load_readonly,
                self.budget, self.deadline, self.iteration_limit,
            )
            if escaping is not None:
                incoming = {p: incoming[p] for p in predecessors if p in incoming}
                incoming[region.header] = escaping
        return incoming


def guarded_exit_plan_8616(
    blocks: Mapping[int, IRBlock],
    scope: Collection[int],
    head: int,
    stop: int,
    excluded: Collection[tuple[int, int]],
    budget: list[int],
    deadline: float,
    iteration_limit: int,
    *,
    executable: bool,
    read_load: Callable[[IRInstr, tuple[int, int] | None, PathMemory8616], int | None] | None,
    repeat_noop: Callable[[IRBlock], bool] | None,
    load_readonly: Callable[[], bool] | None,
) -> GuardedExitPlan8616 | None:
    """Require both current read-only hook contracts before scheduling local replay."""
    if not executable or load_readonly is None or repeat_noop is None:
        return None
    regions = guarded_loops_8616(blocks, scope, head, stop, excluded, budget)
    if not regions:
        return None
    return GuardedExitPlan8616(
        tuple(GuardedExit8616(region) for region in regions), blocks,
        read_load, repeat_noop, load_readonly, budget, deadline, iteration_limit,
    )
