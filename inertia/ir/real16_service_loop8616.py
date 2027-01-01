"""Layer: IR.
Responsibility: prove the visits of a single-entry loop containing a queried DOS service and indexed writes.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import cast

from inertia.frontend.real16_kvikdos_startup import startup_policy
from inertia.ir import real16_edge_feasibility8616 as edge
from inertia.ir import real16_invocation_domain as domain
from inertia.ir.core import IRBlock, IRFunctionArtifact
from inertia.ir.real16_comparison_loop8616 import _branch_successors, _reachable
from inertia.ir.real16_declared_interrupt8616 import (
    DECLARED_DOS_VECTOR_8616,
    DeclaredDeviceInfoConsumption8616,
    DeclaredInterruptService8616,
)


@dataclass(slots=True)
class ServiceLoop8616:
    """Single-entry component with an authenticated interrupt and at most one outgoing in-scope edge."""

    members: frozenset[int]
    header: int
    predecessor: int
    service_block: int
    site: int
    outgoing: tuple[int, int] | None
    escaping: domain._PathState8616 | None = None
    entry: domain._PathState8616 | None = None
    visited: set[int] = field(default_factory=set)
    pure_branches: dict[int, IRBlock] = field(default_factory=dict)

    def simulate(
        self, ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact,
        blocks: Mapping[int, IRBlock], exits: dict[int, domain._PathState8616],
        excluded: Collection[tuple[int, int]],
    ) -> domain.Real16InvocationFailure8616 | bool:
        """Publish per-block must states after every branch has one proved successor."""
        incoming = exits.get(self.predecessor)
        if incoming is None or incoming == self.entry:
            return False
        if self.entry is not None:
            return domain.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
        exact = incoming
        bits = edge._KbPathState8616(edge._kb_seed_state_8616(exact.registers, exact.direction), exact.memory.copy())
        address = self.header
        states: dict[int, domain._PathState8616] = {}
        pending: tuple[IRBlock, ...] = ()
        while address in self.members:
            ctx.work_units += 1
            failure = domain._census_resource_failure_8616(ctx)
            if failure is not None:
                return failure
            block = blocks[address]
            before = len(ctx.service_consumptions)
            guard = self._terminal_guard(block, exact)
            transferred = domain._simulate_path_block_8616(
                ctx, artifact, block, exact, stop_after=None, preheader=guard,
            )
            if isinstance(transferred, domain.Real16InvocationFailure8616):
                return transferred
            if address == self.service_block:
                projected = self._return_bits(ctx, block, before, transferred)
                if projected is None:
                    return domain.Real16InvocationFailure8616.DECLARED_SERVICE_UNPROVEN
                bits = projected
                successors = block.successor_addrs
            else:
                observed = self._observed_edge(block, guard, exact, transferred)
                bits, successors, pending = self._advance_branch(ctx, artifact, block, bits, observed, pending)
            if len(successors) != 1 or (address, successors[0]) in excluded:
                return domain._census_resource_failure_8616(ctx) or domain.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
            previous = states.get(address)
            states[address] = transferred if previous is None else domain._meet_path_state_8616((previous, transferred))
            source = address
            exact, address = transferred, successors[0]
        return self._publish_exit(exits, states, incoming, exact, source, address)

    def _publish_exit(
        self, exits: dict[int, domain._PathState8616], states: dict[int, domain._PathState8616],
        incoming: domain._PathState8616, exact: domain._PathState8616, source: int, address: int,
    ) -> domain.Real16InvocationFailure8616 | bool:
        """Commit the visit summary only after the service and exit are proved."""
        if not self._accepts_exit(states, source, address):
            return domain.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
        self.entry = incoming
        self.escaping = exact
        self.visited = set(states)
        exits.update(states)
        return True


    def _accepts_exit(self, states: Mapping[int, domain._PathState8616], source: int, target: int) -> bool:
        """Require a visit to the interrupt and agreement with the sole in-scope exit."""
        return self.service_block in states and (self.outgoing is None or self.outgoing == (source, target))

    def _advance_branch(
        self, ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock,
        bits: edge._KbPathState8616, observed: tuple[int] | None, pending: tuple[IRBlock, ...],
    ) -> tuple[edge._KbPathState8616, Sequence[int], tuple[IRBlock, ...]]:
        """Delay bit replay of a proven branch and one straight-line successor.

        Scalar execution still performs every access. A reset or exit needs
        no predecessor bits. Otherwise replay both transfers in order and
        verify each edge before consuming their resulting state.
        """
        if observed is not None and (observed[0] == self.service_block or observed[0] not in self.members):
            return bits, observed, ()
        if (len(pending) == 1 and len(block.successor_addrs) == 1
                and block.instrs and block.instrs[-1].op != "CJMP"):
            # The service-body scan excludes internal branches and calls.
            ctx.work_units += 1
            return bits, block.successor_addrs, (*pending, block)
        for index, predecessor in enumerate(pending):
            target = pending[index + 1] if index + 1 < len(pending) else block
            bits, prior = _branch_successors(ctx, artifact, predecessor, bits, None)
            if prior != [target.addr] or domain._census_resource_failure_8616(ctx) is not None:
                return bits, (), ()
        if observed is not None and self.pure_branches.get(block.addr) is block:
            ctx.work_units += 1
            return bits, observed, (block,)
        bits, successors = _branch_successors(ctx, artifact, block, bits, None)
        return bits, successors, ()

    def _terminal_guard(
        self, block: IRBlock, entry: domain._PathState8616,
    ) -> domain._PreheaderGuard8616 | None:
        """Observe a terminal choice or a branch whose bit transfer can be deferred."""
        if (block.addr == self.service_block or len(block.successor_addrs) != 2
                or not block.instrs or block.instrs[-1].op != "CJMP"):
            return None
        if self.pure_branches.get(block.addr) is not block and any(
            addr in self.members and addr != self.service_block for addr in block.successor_addrs
        ):
            return None
        return domain._PreheaderGuard8616(block, entry)

    def _observed_edge(
        self, block: IRBlock, guard: domain._PreheaderGuard8616 | None,
        entry: domain._PathState8616, outgoing: domain._PathState8616,
    ) -> tuple[int] | None:
        """Require this exact transfer and a proven successor."""
        if guard is None or guard.enters(block, entry, outgoing, self.service_block) is None:
            return None
        target = guard.successor
        if target is None or (target != self.service_block and target in self.members
                              and self.pure_branches.get(block.addr) is not block):
            return None
        return (target,)

    def _return_bits(
        self, ctx: domain._PathCensusContext8616, block: IRBlock, before: int, state: domain._PathState8616,
    ) -> edge._KbPathState8616 | None:
        """Project CF and the scalar return directly from the authenticated device receipt."""
        if len(ctx.service_consumptions) != before + 1 or len(block.successor_addrs) != 1:
            return None
        receipt = ctx.service_consumptions[-1]
        if not isinstance(receipt, DeclaredDeviceInfoConsumption8616) or receipt.callsite_addr != self.site:
            return None
        regs = edge._kb_seed_state_8616(state.registers, state.direction)
        mask, value = edge._kb_read_register_8616("eflags", regs) or (0, 0)
        edge._kb_write_register_8616("eflags", 4, (mask | 1, value & ~1), regs)
        return edge._KbPathState8616(regs, state.memory.copy())

    def predecessor_exits(
        self, target: int, predecessors: Sequence[int], exits: dict[int, domain._PathState8616],
    ) -> dict[int, domain._PathState8616]:
        """Transport only the state from the visit which actually left the loop."""
        if self.outgoing is None or target != self.outgoing[1] or self.escaping is None:
            return exits
        incoming = {p: exits[p] for p in predecessors if p in exits}
        if self.outgoing[0] in predecessors:
            incoming[self.outgoing[0]] = self.escaping
        return incoming


def _service_component(
    ctx: domain._PathCensusContext8616, start: int, blocks: Mapping[int, IRBlock],
    predecessors: Mapping[int, Sequence[int]], scope: Collection[int], excluded: Collection[tuple[int, int]],
) -> tuple[frozenset[int], set[tuple[int, int]], set[tuple[int, int]]] | None:
    """Find the service component within its forward closure and collect its boundary edges."""
    reverse: dict[int, list[int]] = {}
    todo = [start]
    while todo:
        addr = todo.pop()
        if addr in reverse:
            continue
        preds = predecessors.get(addr, ())
        successors = blocks[addr].successor_addrs
        ctx.work_units += 1 + len(preds) + len(successors)
        reverse[addr] = [p for p in preds if p in scope and (p, addr) not in excluded]
        todo.extend(b for b in successors if b in scope and (addr, b) not in excluded)
    interior_reverse = {a: [p for p in preds if p in reverse] for a, preds in reverse.items()}
    ctx.work_units += sum(1 + 2 * len(preds) for preds in reverse.values())
    members = frozenset(_reachable(start, interior_reverse))
    if len(members) == 1 and start not in reverse[start]:
        return None
    incoming = {(p, a) for a in members for p in reverse[a] if p not in members}
    outgoing = {(p, a) for a in reverse if a not in members for p in reverse[a] if p in members}
    return members, incoming, outgoing


def queried_service_loop_8616(
    ctx: domain._PathCensusContext8616, blocks: Mapping[int, IRBlock], scope: Collection[int],
    head: int, site: int, excluded: Collection[tuple[int, int]], predecessors: Mapping[int, Sequence[int]],
) -> ServiceLoop8616 | None:
    """Locate a cyclic component by its declared service and its admitted incoming and outgoing edges."""
    sites = {relation.callsite_addr for relation in cast(Collection[object], ctx.declared_services)
             if isinstance(relation, DeclaredInterruptService8616) and relation.caller_addr == head
             and relation.function == domain.DEVICE_INFO_FUNCTION}
    if not sites:
        if startup_policy(ctx.environment) is None:
            return None
        return _startup_loop(ctx, blocks, scope, head, excluded, predecessors)
    if site in sites:
        start = ctx.stop_block_addr
        if start is None or start not in scope:
            return None
    else:
        ctx.work_units += len(scope)
        candidates = [(a, blocks[a].instrs[-1].addr) for a in scope if blocks[a].instrs
                      and blocks[a].instrs[-1].op == "CALL" and blocks[a].instrs[-1].addr in sites]
        if len(candidates) != 1:
            return None
        start, selected_site = candidates[0]
        if selected_site is None:
            return None
        site = selected_site
    return _candidate_loop(ctx, blocks, scope, head, start, site, excluded, predecessors)


def _startup_loop(
    ctx: domain._PathCensusContext8616, blocks: Mapping[int, IRBlock], scope: Collection[int],
    head: int, excluded: Collection[tuple[int, int]], predecessors: Mapping[int, Sequence[int]],
) -> ServiceLoop8616 | None:
    """Find a unique cyclic DOS interrupt without guessing the runtime AX or handle."""
    ctx.work_units += len(scope)
    # A valid component excludes the entry and each member needs an
    # admitted predecessor inside it. Propagate only proved exclusions.
    # An unseen predecessor (including a back edge) requires the full walk.
    outside = {head}
    result = None
    for addr in sorted(scope):
        if not blocks[addr].instrs:
            continue
        call = blocks[addr].instrs[-1]
        if call.op != "CALL" or call.addr is None:
            continue
        if domain.interrupt_call_vector_8616(call) != DECLARED_DOS_VECTOR_8616:
            continue
        if addr == head:
            continue
        preds = predecessors.get(addr, ())
        ctx.work_units += len(preds)
        if all(p in outside or p not in scope or (p, addr) in excluded for p in preds):
            outside.add(addr)
            continue
        candidate = _candidate_loop(ctx, blocks, scope, head, addr, call.addr, excluded, predecessors)
        if candidate is None:
            continue
        if result is not None:
            return None
        result = candidate
    return result


def _candidate_loop(
    ctx: domain._PathCensusContext8616, blocks: Mapping[int, IRBlock], scope: Collection[int],
    head: int, start: int, site: int, excluded: Collection[tuple[int, int]], predecessors: Mapping[int, Sequence[int]],
) -> ServiceLoop8616 | None:
    """Check only loop shape here. Every visit still needs a live device receipt."""
    component = _service_component(ctx, start, blocks, predecessors, scope, excluded)
    if component is None:
        return None
    members, incoming, outgoing = component
    if head in members or len(incoming) != 1 or len(outgoing) > 1:
        return None
    pure: dict[int, IRBlock] = {}
    if not _has_service_loop_body(ctx, blocks, members, start, site, pure):
        return None
    predecessor, header = incoming.pop()
    return ServiceLoop8616(members, header, predecessor, start, site, next(iter(outgoing), None), pure_branches=pure)


def _has_service_loop_body(
    ctx: domain._PathCensusContext8616, blocks: Mapping[int, IRBlock],
    members: Collection[int], start: int, site: int, pure: dict[int, IRBlock],
) -> bool:
    """Require writes and a single terminal call row with no unmodeled interior branches."""
    writes = False
    for a in members:
        block = blocks[a]
        ctx.work_units += len(block.instrs)
        register_only = True
        for row in block.instrs:
            register_only &= row.op not in ("LOAD", "STORE", "CALL")
            if row.op == "CALL" and (a != start or row.addr != site or row is not block.instrs[-1]):
                return False
            if row.op == "RET" or (row.op == "CJMP" and row is not block.instrs[-1]):
                return False
            writes |= row.op == "STORE"
        if register_only and block.instrs and block.instrs[-1].op == "CJMP":
            pure[a] = block
    return writes
