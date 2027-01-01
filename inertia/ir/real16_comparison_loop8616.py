"""Exit-sensitive state for bounded comparison, counted and read-only loops.

Layer: IR (invocation/control proof).
Owns typed Value, Address, Condition, instruction facts, and lossless normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.

Responsibility: preserve visit-specific state in bounded comparison and counted loops.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING, cast

from inertia.frontend.x86_16.frontend_repeated_compare8616 import repeated_comparison_encoding_8616
from inertia.ir import real16_edge_feasibility8616 as edge
from inertia.ir import real16_invocation_domain as domain
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.real16_guarded_loop8616 import GuardedWalkBudget8616, guarded_from_predecessors_8616, guarded_loops_8616
from inertia.ir.real16_path_memory8616 import PathMemory8616, path_load_value_8616
from inertia.ir.real16_repeated_compare8616 import RepeatedComparisonEffect8616
from inertia.ir.real16_repeated_store8616 import RepeatedStoreStatus8616

if TYPE_CHECKING:
    from inertia.ir.real16_service_loop8616 import ServiceLoop8616


@dataclass(frozen=True, slots=True)
class ComparisonLoop8616:
    """A cyclic component with one admitted incoming edge and its outgoing in-scope edges."""

    members: frozenset[int]
    predecessor: int
    header: int
    outgoing: frozenset[tuple[int, int]]
    counted: bool = False
    visit_limit: int | None = None
    copy_cycle: bool = False


@dataclass(frozen=True, slots=True)
class ComparisonLoopExit8616:
    """Must exits by block, plus the exact state that took the outgoing edge."""

    states: dict[int, domain._PathState8616]
    escaping: domain._PathState8616
    taken: tuple[int, int]


def _reachable(start: int, adjacency: Mapping[int, Sequence[int]]) -> set[int]:
    """Collect the finite graph closure; its traversal is charged by the caller."""
    seen = {start}
    todo = [start]
    while todo:
        for target in adjacency[todo.pop()]:
            if target not in seen:
                seen.add(target)
                todo.append(target)
    return seen


@dataclass(slots=True)
class _LoopGraph8616:
    """Lazy adjacency shared only by the candidates of one replay discovery."""

    ctx: domain._PathCensusContext8616
    blocks: Mapping[int, IRBlock]
    scope: Collection[int]
    excluded: Collection[tuple[int, int]]
    adjacency: tuple[dict[int, list[int]], dict[int, list[int]]] | None = None
    edge_count: int = 0

    def for_component(self, start: int) -> tuple[dict[int, list[int]], dict[int, list[int]], frozenset[int]]:
        """Charge construction once, then each forward walk and the restricted reverse walk."""
        if self.adjacency is None:
            forward: dict[int, list[int]] = {a: [] for a in self.scope}
            reverse: dict[int, list[int]] = {a: [] for a in self.scope}
            for a in self.scope:
                successors = self.blocks[a].successor_addrs
                self.edge_count += len(successors)
                for b in successors:
                    if b in forward and (a, b) not in self.excluded:
                        forward[a].append(b)
                        reverse[b].append(a)
            self.ctx.work_units += len(forward) + self.edge_count
            self.adjacency = (forward, reverse)
        forward, reverse = self.adjacency
        self.ctx.work_units += self.edge_count
        descendants = _reachable(start, forward)
        # Every vertex on a return path from a descendant is reachable
        # from start. Do not expand ancestors outside that closure.
        members = {start}
        todo = [start]
        while todo:
            incoming = reverse[todo.pop()]
            self.ctx.work_units += len(incoming)
            for predecessor in incoming:
                if predecessor in descendants and predecessor not in members:
                    members.add(predecessor)
                    todo.append(predecessor)
        return forward, reverse, frozenset(members)


def comparison_loop_8616(
    graph: _LoopGraph8616, head: int, stop: int,
) -> ComparisonLoop8616 | None:
    """Find the comparison's component from admitted CFG edges, without pruning any edge."""
    start = min((a for a in graph.scope if repeated_comparison_encoding_8616(graph.ctx.machine_bytes.get(a, b""))), default=None)
    if start is None:
        return None
    return _loop_component_8616(graph, head, stop, start, counted=False)


def counted_loop_8616(
    graph: _LoopGraph8616, head: int, stop: int, owned: Sequence[Collection[int]],
) -> ComparisonLoop8616 | None:
    """Prefer a native LOOP, then try a writable self-loop with the same exact preflight.

    A proved single outer iteration can remove the LOOP back edge while
    leaving an inner copying block cyclic. Only an isolated component
    with a unique admitted entry and exit may use the fallback.
    """
    ctx, blocks, scope, excluded = graph.ctx, graph.blocks, graph.scope, graph.excluded
    self_edges: list[int] = []
    attempted = None
    for addr in sorted(scope):
        ctx.work_units += 1
        rows = blocks[addr].instrs
        if not rows or rows[-1].op != "CJMP" or any(addr in members for members in owned):
            continue
        branch_site = rows[-1].addr
        if branch_site is None:
            continue
        if addr in blocks[addr].successor_addrs and (addr, addr) not in excluded:
            self_edges.append(addr)
        encoding = ctx.machine_bytes.get(branch_site, b"")
        if attempted is None and len(encoding) == 2 and encoding[0] == 0xe2 and encoding[1] >= 0x80:
            attempted = addr
            region = _loop_component_8616(graph, head, stop, addr, counted=True)
            if region is not None:
                return region
    self_loop = _first_writable_self_edge_8616(graph, self_edges)
    if self_loop is None or self_loop == attempted:
        return None
    region = _loop_component_8616(graph, head, stop, self_loop, counted=True)
    return region if region is not None and len(region.members) == 1 else None


def _first_writable_self_edge_8616(graph: _LoopGraph8616, candidates: Sequence[int]) -> int | None:
    """Inspect fallback stores in the original order only after native LOOP admission misses."""
    for addr in candidates:
        rows = graph.blocks[addr].instrs
        graph.ctx.work_units += len(rows)
        if any(row.op == "STORE" for row in rows):
            return addr
    return None


def _loop_component_8616(
    graph: _LoopGraph8616, head: int, stop: int, start: int, *, counted: bool,
) -> ComparisonLoop8616 | None:
    """Derive a single-entry cyclic region from the already admitted machine graph."""
    ctx, blocks = graph.ctx, graph.blocks
    forward, reverse, members = graph.for_component(start)
    if head in members or (len(members) == 1 and start not in forward[start]):
        return None
    entering = {(p, a) for a in members for p in reverse[a] if p not in members}
    leaving = {(a, b) for a in members for b in forward[a] if b not in members}
    if len(entering) != 1:
        return None
    copies: set[int] = set()
    if counted:
        if len(leaving) != 1 or ctx.stop_block_addr in members:
            return None
        if not all(_counted_member_8616(ctx, blocks[a], copies) for a in sorted(members)):
            return None
    elif not all(_read_only_member(ctx, blocks[a], stop) for a in sorted(members)):
        return None
    predecessor, header = entering.pop()
    return ComparisonLoop8616(members, predecessor, header, frozenset(leaving), counted, copy_cycle=bool(copies))


def _counted_member_8616(ctx: domain._PathCensusContext8616, block: IRBlock, copies: set[int]) -> bool:
    """Require scalar rows and a terminal branch; loads must precede this block's stores."""
    loaded = stored = False
    ctx.work_units += len(block.instrs)
    for index, row in enumerate(block.instrs):
        if row.addr is None or row.addr not in ctx.machine_bytes or row.op in ("CALL", "RET"):
            return False
        if row.op == "LOAD" and stored:
            return False
        if row.op == "CJMP" and index != len(block.instrs) - 1:
            return False
        loaded |= row.op == "LOAD"
        stored |= row.op == "STORE"
    if loaded and stored and block.addr in block.successor_addrs:
        copies.add(block.addr)
    return True


def _read_only_member(ctx: domain._PathCensusContext8616, block: IRBlock, stop: int) -> bool:
    """Require every row through the loop transfer to be admitted and free of writes and calls."""
    rows = block.instrs
    ctx.work_units += len(rows)
    if domain.native_repeated_store_8616(ctx.project, block, ctx.machine_bytes.get(block.addr, b"")) is not None:
        return False
    if any(row.op == "CJMP" for row in rows[:-1]):
        encoded = ctx.machine_bytes.get(block.addr, b"")
        if not repeated_comparison_encoding_8616(encoded) or not domain.repeated_store_candidate_shape_8616(block, encoded):
            return False
        # This charged walk proves only the frozen block's repeat shape.
        # Execution still decodes the current bytes and binds the native twin.
        ctx.comparison_shapes[id(block), encoded] = block
    return all(
        row.addr is not None and row.addr in ctx.machine_bytes and row.op not in ("STORE", "CALL", "RET")
        and (block.addr != ctx.stop_block_addr or row.addr <= stop)
        for row in rows
    )


def _no_service(_row: IRInstr, _registers: dict[str, int], _memory: PathMemory8616) -> bool:
    """No declared service or call is admitted within a read-only component."""
    return False


@dataclass(frozen=True, slots=True)
class _CountedVisit8616:
    """One private branch proof and every memory observation behind its register result."""

    address: int
    successor: int
    registers: edge._KbRegs8616
    reads: tuple[tuple[IRInstr, tuple[int, int] | None, int | None], ...]

    def matches(self, ctx: domain._PathCensusContext8616, memory: PathMemory8616) -> bool:
        """Check loads against exact incoming memory. Counted members load before storing."""
        ctx.work_units += len(self.reads)
        return all(
            path_load_value_8616(row, span, memory, ctx.initial_memory) == value
            for row, span, value in self.reads
        )


def _project_comparison_8616(
    ctx: domain._PathCensusContext8616, block: IRBlock, bits: edge._KbPathState8616,
    effect: RepeatedComparisonEffect8616,
) -> tuple[edge._KbPathState8616, list[int]]:
    """Project an authenticated scalar comparison onto its unique fallthrough."""
    encoded = ctx.machine_bytes.get(block.addr, b"")
    ctx.work_units += 1 + len(block.successor_addrs)
    if (not repeated_comparison_encoding_8616(encoded)
            or block.successor_addrs != (block.addr + len(encoded),)):
        return bits, []
    ctx.work_units += len(bits.registers) + bits.memory.copy_work_units_8616()
    remaining = ctx.work_limit - ctx.work_units
    if remaining < 0:
        return bits, []
    allowance = [remaining]
    exit_bits = edge._kb_repeat_exit_8616(
        block, dict(bits.registers), bits.memory.copy(), allowance, None, effect,
    )
    ctx.work_units += remaining - allowance[0]
    if exit_bits is None or allowance[0] < 0:
        return bits, []
    return exit_bits, list(block.successor_addrs)


def _branch_successors(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock, bits: edge._KbPathState8616,
    effect: RepeatedComparisonEffect8616 | None,
    reads: list[tuple[IRInstr, tuple[int, int] | None, int | None]] | None = None,
) -> tuple[edge._KbPathState8616, list[int]]:
    """Evaluate the bound block's typed control condition under the current visit state."""
    if effect is not None:
        return _project_comparison_8616(ctx, block, bits, effect)
    comparison_proved = True

    def repeat(block: IRBlock, regs: dict[str, int], mem: PathMemory8616, df: bool | None
               ) -> RepeatedStoreStatus8616 | RepeatedComparisonEffect8616:
        nonlocal comparison_proved
        encoded = ctx.machine_bytes.get(block.addr, b"")
        if not repeated_comparison_encoding_8616(encoded):
            return RepeatedStoreStatus8616.NOT_APPLICABLE
        status, _ = domain._apply_repeated_comparison_8616(ctx, artifact, block, encoded, regs, mem, df)
        comparison_proved = isinstance(status, RepeatedComparisonEffect8616)
        return status

    def load(row: IRInstr, span: tuple[int, int] | None, mem: PathMemory8616) -> int | None:
        # The scalar transfer above binds the complete native block before
        # the known-bits transfer queries its LOAD rows.
        encoded = None if row.addr is None else ctx.machine_bytes.get(row.addr)
        if encoded is None or not domain._address_domain16_8616(encoded):
            return None
        value = path_load_value_8616(row, span, mem, ctx.initial_memory)
        if reads is not None:
            reads.append((row, span, value))
        return value

    before = ctx.work_limit - ctx.work_units
    budget = [before]
    selected: list[int | None] = []

    def branch(row: IRInstr, regs: edge._KbRegs8616, tmps: edge._KbTmps8616) -> None:
        """Use only the terminal CJMP's typed guard to select between two successors."""
        selected.append(edge._cjmp_live_successor_8616(row, block.successor_addrs, regs, tmps))

    bits = edge._kb_block_exit_8616(
        block, bits, _no_service, stop_after=None, sink=branch,
        budget=budget, read_load=load, apply_repeat=repeat,
    )
    ctx.work_units += before - budget[0] + len(block.successor_addrs)
    return bits, _selected_edges_8616(block, comparison_proved, selected)


def _selected_edges_8616(block: IRBlock, comparison_proved: bool, selected: list[int | None]) -> list[int]:
    """Keep a unique successor only when the comparison and terminal choice are proven."""
    if not comparison_proved:
        return []
    if len(block.successor_addrs) == 1:
        return list(block.successor_addrs)
    if len(selected) == 1 and selected[0] is not None and selected[0] in block.successor_addrs:
        return [selected[0]]
    return []


def _counted_visits_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, blocks: Mapping[int, IRBlock],
    loop: ComparisonLoop8616, entry: domain._PathState8616, excluded: Collection[tuple[int, int]],
) -> tuple[_CountedVisit8616, ...] | domain.Real16InvocationFailure8616 | None:
    """Preflight the entire itinerary on private known bits before recording any store."""
    bits = edge._KbPathState8616(edge._kb_seed_state_8616(entry.registers, entry.direction), entry.memory.copy())
    visits: list[_CountedVisit8616] = []
    address = loop.header
    while address in loop.members and len(visits) < domain._PATH_STATE_ITERATION_LIMIT_8616:
        failure = domain._bind_path_block_before_transfer_8616(ctx, artifact, blocks[address], None)
        if failure is not None:
            return failure
        reads: list[tuple[IRInstr, tuple[int, int] | None, int | None]] = []
        bits, successors = _branch_successors(ctx, artifact, blocks[address], bits, None, reads)
        failure = domain._census_resource_failure_8616(ctx)
        if failure is not None:
            return failure
        if len(successors) != 1 or (address, successors[0]) in excluded:
            return None
        visits.append(_CountedVisit8616(address, successors[0], bits.registers, tuple(reads)))
        address = successors[0]
    if not visits or (visits[-1].address, address) not in loop.outgoing or {v.address for v in visits} != loop.members:
        return None
    return tuple(visits)


def _scalar_visit_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock,
    entry: domain._PathState8616,
) -> tuple[domain._PathState8616, int] | None:
    """Use the bound scalar transfer's own known bits for its terminal branch."""
    if not block.instrs:
        return None
    prefix = domain._prepare_ordinary_path_block_8616(ctx, artifact, block, entry, None)
    if not isinstance(prefix, domain.FusedCallerPrefix8616):
        return None
    transfer = domain._resume_path_block_8616(ctx, artifact, block, prefix, None)
    if isinstance(transfer, domain.Real16InvocationFailure8616):
        return None
    ctx.work_units += len(block.successor_addrs)
    terminal = block.instrs[-1]
    selected: list[int | None] = []
    if terminal.op == "CJMP":
        selected.append(edge._cjmp_live_successor_8616(
            terminal, block.successor_addrs, prefix.direction.registers, prefix.direction.tmps,
        ))
    successors = _selected_edges_8616(block, True, selected)
    return (transfer, successors[0]) if len(successors) == 1 else None


def _scalar_itinerary_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, blocks: Mapping[int, IRBlock],
    loop: ComparisonLoop8616, exact: domain._PathState8616, excluded: Collection[tuple[int, int]],
) -> ComparisonLoopExit8616 | None:
    """Accumulate only private states until every member and the unique exit are proven."""
    address = loop.header
    states: dict[int, domain._PathState8616] = {}
    for _ in range(domain._PATH_STATE_ITERATION_LIMIT_8616):
        ctx.work_units += 1
        if domain._census_resource_failure_8616(ctx) is not None:
            return None
        visit = _scalar_visit_8616(ctx, artifact, blocks[address], exact)
        if visit is None or (address, visit[1]) in excluded:
            return None
        exact, successor = visit
        prior = states.get(address)
        states[address] = exact if prior is None else domain._meet_path_state_8616((prior, exact))
        if successor not in loop.members:
            if states.keys() == loop.members and (address, successor) in loop.outgoing:
                return ComparisonLoopExit8616(states, exact, (address, successor))
            return None
        address = successor
    return None


def _private_copy_walk_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, blocks: Mapping[int, IRBlock],
    loop: ComparisonLoop8616, entry: domain._PathState8616, excluded: Collection[tuple[int, int]],
) -> ComparisonLoopExit8616 | domain.Real16InvocationFailure8616 | None:
    """Stage scalar evidence in a call-free counted component. Charge even abandoned work."""
    scratch = replace(
        ctx, raw_facts=set(), normalized_facts=set(), classified_facts=set(), materialized_facts=set(),
        scratch_writes=[] if ctx.scratch_writes is not None else None, first_failure_site=None, budget_site=None,
    )
    result = _scalar_itinerary_8616(scratch, artifact, blocks, loop, entry, excluded)
    # Charge the ledger publication once per distinct row, including revisited blocks.
    ctx.work_units = scratch.work_units
    if result is not None:
        ctx.work_units += len(cast(set[tuple[int, int]], scratch.raw_facts))
    ctx.accounted_work_units = scratch.accounted_work_units
    failure = domain._census_resource_failure_8616(ctx)
    if failure is not None:
        ctx.budget_site = scratch.budget_site
        return failure
    if result is None:
        return None
    for target, source in (
        (ctx.raw_facts, scratch.raw_facts), (ctx.normalized_facts, scratch.normalized_facts),
        (ctx.classified_facts, scratch.classified_facts), (ctx.materialized_facts, scratch.materialized_facts),
    ):
        cast(set[tuple[int, int]], target).update(cast(set[tuple[int, int]], source))
    ctx.checked_stores = scratch.checked_stores
    if ctx.scratch_writes is not None and scratch.scratch_writes is not None:
        ctx.scratch_writes.extend(scratch.scratch_writes)
    return result


def walk_comparison_loop_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, blocks: Mapping[int, IRBlock],
    loop: ComparisonLoop8616, entry: domain._PathState8616, excluded: Collection[tuple[int, int]],
) -> ComparisonLoopExit8616 | domain.Real16InvocationFailure8616 | None:
    """Preflight writable loops before committing any evidence from their scalar transfer."""
    if loop.counted and loop.copy_cycle:
        private = _private_copy_walk_8616(ctx, artifact, blocks, loop, entry, excluded)
        if private is not None:
            return private
    visits = _counted_visits_8616(ctx, artifact, blocks, loop, entry, excluded) if loop.counted else None
    if isinstance(visits, domain.Real16InvocationFailure8616):
        return visits
    if loop.counted and visits is None:
        return domain._census_resource_failure_8616(ctx)
    return _walk_visits_8616(ctx, artifact, blocks, loop, entry, excluded, visits)


def _replay_branch_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock,
    bits: edge._KbPathState8616, effects: list[RepeatedComparisonEffect8616],
    visits: tuple[_CountedVisit8616, ...] | None, step: int, reuse: bool,
    exact: domain._PathState8616, transfer: domain._PathState8616,
) -> tuple[edge._KbPathState8616, list[int], bool] | domain.Real16InvocationFailure8616:
    """Reuse only the prefix where all scalar branch inputs still agree."""
    address = block.addr
    visit = None
    if visits is not None:
        if step > len(visits) or visits[step - 1].address != address:
            return domain.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
        visit = visits[step - 1]
    # The two walks start with identical register bits. Once memory
    # diverges or a repeat supplies extra inputs, recompute the suffix
    # even if the same edge survives with different register bits.
    if (reuse and visit is not None and not effects
            and not repeated_comparison_encoding_8616(ctx.machine_bytes.get(address, b""))
            and visit.matches(ctx, exact.memory)):
        bits = edge._KbPathState8616(visit.registers, transfer.memory)
        successors = [visit.successor]
    else:
        reuse = False
        bits, successors = _branch_successors(ctx, artifact, block, bits, effects[0] if effects else None)
    failure = domain._census_resource_failure_8616(ctx)
    if failure is not None:
        return failure
    if visit is not None:
        if successors != [visit.successor]:
            return domain.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
        bits = edge._KbPathState8616(bits.registers, transfer.memory.copy())
    return bits, successors, reuse


def _walk_visits_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, blocks: Mapping[int, IRBlock],
    loop: ComparisonLoop8616, entry: domain._PathState8616, excluded: Collection[tuple[int, int]],
    visits: tuple[_CountedVisit8616, ...] | None,
) -> ComparisonLoopExit8616 | domain.Real16InvocationFailure8616 | None:
    """Bind every visited row and require the same exact successor at each counted step."""
    exact = entry
    bits = edge._KbPathState8616(edge._kb_seed_state_8616(entry.registers, entry.direction), entry.memory.copy())
    states: dict[int, domain._PathState8616] = {}
    address = loop.header

    reuse = visits is not None
    step = 0
    allowance = (
        GuardedWalkBudget8616.start(ctx.work_limit - ctx.work_units, loop.visit_limit)
        if loop.visit_limit is not None else None
    )
    while address in loop.members:
        # Optional read-only scans have no count witness. Match the known-bits
        # walk and leave ordinary convergence available after a long prefix.
        if allowance is not None and not allowance.admits(step, blocks[address], ctx.work_limit - ctx.work_units):
            return None
        step += 1
        ctx.work_units += 1
        failure = domain._census_resource_failure_8616(ctx)
        if failure is not None:
            return failure
        block = blocks[address]
        effects: list[RepeatedComparisonEffect8616] = []
        transfer = domain._simulate_path_block_8616(
            ctx, artifact, block, exact, stop_after=None, comparison_effects=effects,
        )
        if isinstance(transfer, domain.Real16InvocationFailure8616):
            return transfer
        replay = _replay_branch_8616(ctx, artifact, block, bits, effects, visits, step, reuse, exact, transfer)
        if isinstance(replay, domain.Real16InvocationFailure8616):
            return replay
        bits, successors, reuse = replay
        if len(successors) != 1 or (address, successors[0]) in excluded:
            return None
        exact = transfer
        prior = states.get(address)
        states[address] = exact if prior is None else domain._meet_path_state_8616((prior, exact))
        previous, address = address, successors[0]
    if states.keys() != loop.members or (loop.outgoing and (previous, address) not in loop.outgoing):
        return None
    return ComparisonLoopExit8616(states, exact, (previous, address))


class ComparisonLoopStep8616(Enum):
    """Whether ordinary scope iteration still owes this block a transfer."""

    ORDINARY = "ordinary"
    HANDLED = "handled"
    CHANGED = "changed"


def _predecessor_enters_8616(
    ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, block: IRBlock,
    entry: domain._PathState8616 | None, header: int,
) -> bool | domain.Real16InvocationFailure8616:
    """Prove the preheader's exact conditional edge from its current input and bound rows."""
    if entry is None or len(block.successor_addrs) != 2 or not block.instrs or block.instrs[-1].op != "CJMP":
        return False
    ctx.work_units += len(block.instrs)
    if any(row.op in ("CALL", "CJMP", "RET") for row in block.instrs[:-1]):
        return False
    failure = domain._bind_path_block_before_transfer_8616(ctx, artifact, block, None)
    if failure is not None:
        return failure
    bits = edge._KbPathState8616(edge._kb_seed_state_8616(entry.registers, entry.direction), entry.memory.copy())
    _, successors = _branch_successors(ctx, artifact, block, bits, None)
    return domain._census_resource_failure_8616(ctx) or successors == [header]


@dataclass(slots=True)
class ComparisonLoopReplay8616:
    """Cache a completed component only for its current exterior input."""

    region: ComparisonLoop8616
    entry: domain._PathState8616 | None = None
    result: ComparisonLoopExit8616 | None = None

    predecessor_entry: domain._PathState8616 | None = None
    enters_loop: bool = False
    preheader: domain._PreheaderGuard8616 | None = None

    def update(
        self, ctx: domain._PathCensusContext8616, artifact: IRFunctionArtifact, blocks: Mapping[int, IRBlock],
        exits: dict[int, domain._PathState8616], excluded: Collection[tuple[int, int]],
        entries: Mapping[int, domain._PathState8616] | None = None,
    ) -> ComparisonLoopStep8616 | domain.Real16InvocationFailure8616:
        """Re-evaluate when the exterior predecessor changes and publish atomically."""
        incoming = exits.get(self.region.predecessor)
        if incoming is None:
            return ComparisonLoopStep8616.HANDLED
        guard_entry = entries.get(self.region.predecessor) if self.region.counted and entries is not None else None
        if incoming == self.entry and guard_entry == self.predecessor_entry:
            return ComparisonLoopStep8616.ORDINARY if self.result is None else ComparisonLoopStep8616.HANDLED
        candidate = walk_comparison_loop_8616(ctx, artifact, blocks, self.region, incoming, excluded)
        if isinstance(candidate, domain.Real16InvocationFailure8616):
            return candidate
        if self.result is not None:
            if candidate is None or candidate.taken != self.result.taken:
                return domain.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
        elif self.entry is not None and candidate is not None and len(self.region.outgoing) > 1:
            # Ordinary simulation already published states for competing exits.
            return domain.Real16InvocationFailure8616.PATH_EFFECT_UNPROVEN
        enters = False
        if candidate is not None and guard_entry is not None:
            block = blocks[self.region.predecessor]
            observed = None if self.preheader is None else self.preheader.enters(block, guard_entry, incoming, self.region.header)
            enters = (_predecessor_enters_8616(ctx, artifact, block, guard_entry, self.region.header)
                      if observed is None else observed)
            if isinstance(enters, domain.Real16InvocationFailure8616):
                return enters
        self.predecessor_entry, self.enters_loop = guard_entry, enters
        self.entry, self.result = incoming, candidate
        if candidate is None:
            return ComparisonLoopStep8616.ORDINARY
        exits.update(candidate.states)
        return ComparisonLoopStep8616.CHANGED

    def predecessor_exits(
        self, addr: int, predecessors: Sequence[int], exits: dict[int, domain._PathState8616],
    ) -> dict[int, domain._PathState8616]:
        """Use only the exiting visit for the exterior successor's must meet."""
        if self.result is None or not any(p in self.region.members for p in predecessors):
            return exits
        incoming = {p: exits[p] for p in predecessors if p in exits and p not in self.region.members}
        if self.enters_loop:
            incoming.pop(self.region.predecessor, None)
        source, target = self.result.taken
        if target == addr and source in predecessors:
            incoming[source] = self.result.escaping
        return incoming

    def excluded_blocks(
        self, ctx: domain._PathCensusContext8616, blocks: Mapping[int, IRBlock],
        scope: Collection[int], head: int, excluded: Collection[tuple[int, int]],
    ) -> set[int]:
        """Prove which formerly reachable blocks lose every path after exact loop replay."""
        if self.result is None or len(self.region.outgoing) < 2:
            return set()
        denied = self.region.outgoing.difference((self.result.taken,))
        admitted: dict[int, list[int]] = {}
        refined: dict[int, list[int]] = {}
        for source in scope:
            successors = blocks[source].successor_addrs
            ctx.work_units += 3 * (1 + len(successors))
            admitted[source] = [b for b in successors if b in scope and (source, b) not in excluded]
            refined[source] = [b for b in admitted[source] if (source, b) not in denied]
        return _reachable(head, admitted) - _reachable(head, refined)


def loop_replays_8616(
    ctx: domain._PathCensusContext8616, blocks: Mapping[int, IRBlock], scope: Collection[int],
    head: int, stop: int, excluded: Collection[tuple[int, int]], service: ServiceLoop8616 | None,
) -> tuple[ComparisonLoopReplay8616, ...]:
    """Keep independent loop replays whose external entries use ordinary predecessor state."""
    graph = _LoopGraph8616(ctx, blocks, scope, excluded)
    comparison = comparison_loop_8616(graph, head, stop)
    replays = () if comparison is None else (ComparisonLoopReplay8616(comparison),)
    owned = [region.members for region in (comparison, service) if region is not None]
    counted = counted_loop_8616(graph, head, stop, owned)
    existing = [region for region in (comparison, service) if region is not None]
    if counted is not None and _independent_8616(counted, existing):
        existing.append(counted)
        replays = (*replays, ComparisonLoopReplay8616(counted))
    remaining = ctx.work_limit - ctx.work_units
    budget = [remaining]
    # Independence forbids any existing member or entry predecessor
    # inside another region. Keep exterior edges for the final check.
    reserved: set[int] = set()
    for region in existing:
        budget[0] -= len(region.members) + 1
        reserved.update(region.members)
        reserved.add(region.predecessor)
    if graph.adjacency is None:
        scans = guarded_loops_8616(
            blocks, scope, head, ctx.stop_block_addr, excluded, budget, unavailable_members=reserved,
        )
    else:
        scans = guarded_from_predecessors_8616(
            blocks, scope, head, ctx.stop_block_addr, graph.adjacency[1], budget, reserved,
        )
    ctx.work_units += remaining - budget[0]
    for scan in scans:
        candidate = ComparisonLoop8616(
            scan.members, scan.predecessor, scan.header, frozenset(((scan.header, scan.destination),)),
            visit_limit=domain._PATH_STATE_ITERATION_LIMIT_8616 * len(scan.members),
        )
        if _independent_8616(candidate, existing) and all(
            _read_only_member(ctx, blocks[a], stop) for a in sorted(candidate.members)
        ):
            existing.append(candidate)
            replays = (*replays, ComparisonLoopReplay8616(candidate))
    return replays


def _independent_8616(
    candidate: ComparisonLoop8616, existing: Sequence[ComparisonLoop8616 | ServiceLoop8616],
) -> bool:
    """Never feed another replay from the must state of an interior block."""
    return all(
        candidate.members.isdisjoint(other.members)
        and other.predecessor not in candidate.members
        and candidate.predecessor not in other.members
        for other in existing
    )
