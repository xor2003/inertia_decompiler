"""Layer: IR.
Responsibility: replay a guarded near switch for every bounded index under
the memory reached by one declared path or an abstract entry guard.
Only the observed path establishes reachability. An abstract proof binds
the guarded transfer to explicit segment, stack and table premises.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import StrEnum

from inertia.frontend.x86_16.declared_function_entry import DeclaredFunctionEntryAdmission8616
from inertia.frontend.x86_16.frontend_capstone_block import DirectCapstoneBlock8616
from inertia.frontend.x86_16.frontend_switch_inventory import (
    SwitchGuard8616,
    SwitchInventory8616,
    SwitchInventoryFailure8616,
    _rows,
    collect_switch_inventory_8616,
)

from . import invocation_indirect_target as indirect
from . import real16_invocation_domain as census
from .core import IRFunctionArtifact
from .real16_initial_memory8616 import InvocationInitialMemory8616
from .real16_path_memory8616 import path_memory_initial_8616
from .segment_call_preservation import segment_call_dependency_traversal_scope_8616


class SwitchFailure8616(StrEnum):
    """First failed obligation while checking the complete index domain."""

    AUTHORITY = "declared_authority_unproved"
    INVENTORY = "switch_inventory_unproved"
    PREFIX = "dispatch_prefix_unproved"
    TRANSFER = "dispatch_transfer_unproved"
    TARGET_UNKNOWN = "dispatch_target_unknown"
    TARGET_MISMATCH = "dispatch_target_mismatch"
    RESOURCE = "dispatch_resource_exhausted"
    GRAPH = "switch_graph_unproved"
    STALE = "dispatch_inputs_changed"


@dataclass(frozen=True)
class SwitchAssessment8616:
    """Conditional ordered targets or a refusal without any usable partial list."""

    failure: SwitchFailure8616 | None
    raw_fact_count: int
    normalized_fact_count: int
    classified_fact_count: int
    materialized_count: int
    failure_count: int
    guard: SwitchGuard8616 | None = None
    table_addr: int | None = None
    targets: tuple[int, ...] = ()
    failed_index: int | None = None
    graph: GuardedSwitchGraph8616 | None = None
    observed_index: int | None = None
    entry_registers: tuple[tuple[str, int], ...] = ()
    inventory_failure: SwitchInventoryFailure8616 | None = None
    resource_failure: census.Real16InvocationFailure8616 | None = None
    transfer_failure: census.Real16InvocationFailure8616 | None = None
    # Table-index words at the terminal jump, in table order. Empty unless injective.
    dispatch_keys: tuple[int, ...] = ()


@dataclass(frozen=True)
class GuardedSwitchGraph8616:
    """Conditional decoding graph bound to a raw native body, never a singleton invocation.

    Duplicate indices live in the ordered assessment targets. Each successor
    occurs once here. Relative jumps needing a CS proof stay explicit.
    """

    head: int
    source_digest: str
    block_sizes: tuple[tuple[int, int], ...]
    successors: tuple[tuple[int, tuple[int, ...]], ...]
    pending_relative: tuple[int, ...]
    bound_relative: tuple[tuple[int, int], ...] = ()


def _pending_control(
    artifact: IRFunctionArtifact, guard: SwitchGuard8616,
) -> tuple[int, ...] | None:
    """Require exactly the bound indirect terminal and retain relative-window obligations."""
    from .vex_import import IRImportRefusalReason8616
    from .vex_terminal_jump import TerminalJumpRefusalReason8616

    relative: list[int] = []
    dispatches = 0
    for block in artifact.blocks:
        if not block.instrs:
            return None
        terminal = block.instrs[-1]
        if block.addr == guard.dispatch_addr:
            if (terminal.op != "JMP" or terminal.addr != guard.instruction_addr
                    or terminal.origin is None or not terminal.origin.is_block_next):
                return None
            dispatches += 1
            if len(block.refusals) != 1 or block.refusals[0].kind != IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING:
                return None
        elif block.refusals:
            if (terminal.op != "JMP" or len(block.refusals) != 1
                    or block.refusals[0].kind != TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED):
                return None
            relative.append(block.addr)
    if dispatches != 1 or tuple(r for b in artifact.blocks for r in b.refusals) != artifact.refusals:
        return None
    return tuple(sorted(relative))


def _bind_default(
    ctx: census._PathCensusContext8616, artifact: IRFunctionArtifact, guard: SwitchGuard8616,
    graph: GuardedSwitchGraph8616,
) -> GuardedSwitchGraph8616:
    """Carry CS across a unique guard exit only as far as its first relative jump."""
    from .entry_jump_domain import _instruction_gate_8616

    addr = guard.default_addr
    if addr not in graph.pending_relative:
        return graph
    incoming = tuple(source for source, targets in graph.successors if addr in targets)
    if incoming != (guard.guard_addr,):
        return graph
    block = next(b for b in artifact.blocks if b.addr == addr)
    # The terminal has its own exact word-transfer proof. All earlier
    # effects must preserve CS without borrowing a call summary.
    if any(_instruction_gate_8616(block, addr, i == len(block.instrs) - 1, row, (addr,)) is not None
           for i, row in enumerate(block.instrs)):
        return graph
    native = indirect._native_block(ctx.project, addr)
    if native is None:
        return graph
    fresh, pending = indirect._discovery_block(native)
    if pending or not fresh.instrs or fresh.instrs[-1].addr != block.instrs[-1].addr:
        return graph
    target = indirect._return_path_jump_8616(ctx, native, fresh)
    if target is None or block.successor_addrs != (target,):
        return graph
    return replace(graph, pending_relative=tuple(a for a in graph.pending_relative if a != addr),
                   bound_relative=((addr, target),))


def _bind_graph(
    ctx: census._PathCensusContext8616, admission: DeclaredFunctionEntryAdmission8616, inventory: SwitchInventory8616,
    result: SwitchAssessment8616,
) -> GuardedSwitchGraph8616 | None:
    """Import every arm independently of the observed path and compare the two partitions."""
    from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616

    from .entry_jump_domain import _source_digest_8616
    from .vex_import import raw_x86_16_function_bundle_8616, raw_x86_16_import_bundle_for_artifact_8616

    project = ctx.project
    spec = admission.spec
    head = (spec.entry_segment << 4) + spec.entry_offset
    guard = inventory.guard
    edges = inventory.inventory.conditional_edges
    if guard is None or head != spec.range_start or tuple(edge.target_addr for edge in edges) != result.targets:
        return None
    boundary = exact_function_range_boundary_8616(project, head, spec.range_end, conditional_edges=edges)
    if boundary is None or boundary.successor_edges != inventory.inventory.successor_edges:
        return None
    artifact = raw_x86_16_function_bundle_8616(project, boundary).artifact
    pending = _pending_control(artifact, guard)
    if pending is None or raw_x86_16_import_bundle_for_artifact_8616(project, boundary, artifact) is None:
        return None
    sizes = tuple(sorted((b.addr, b.size) for b in boundary.blocks if isinstance(b, DirectCapstoneBlock8616)))
    successors = tuple(sorted((b.addr, tuple(sorted(b.successor_addrs))) for b in artifact.blocks))
    actual = tuple((source, target) for source, targets in successors for target in targets)
    if (tuple(a for a, _ in sizes) != tuple(sorted(boundary.block_addrs_set))
            or tuple(a for a, _ in successors) != tuple(a for a, _ in sizes)
            or actual != tuple(sorted(boundary.successor_edges))):
        return None
    digest = _source_digest_8616(head, artifact.blocks)
    if not isinstance(digest, str):
        return None
    graph = GuardedSwitchGraph8616(head, digest, sizes, successors, pending)
    return _bind_default(ctx, artifact, guard, graph)


def _refusal(
    reason: SwitchFailure8616, inventory: SwitchInventory8616 | None = None, index: int | None = None,
    resource: census.Real16InvocationFailure8616 | None = None,
    transfer: census.Real16InvocationFailure8616 | None = None,
) -> SwitchAssessment8616:
    """Keep the failing index and input count. Classify only a sealed inventory."""
    if inventory is None:
        return SwitchAssessment8616(reason, 0, 0, 0, 0, 1)
    return SwitchAssessment8616(
        reason, len(inventory.words), index or 0, 0, 0, 1, inventory.guard, inventory.table_addr,
        failed_index=index, inventory_failure=inventory.failure, resource_failure=resource, transfer_failure=transfer,
    )


def _assess_reached_dispatch(
    ctx: census._PathCensusContext8616, seed: census._PathState8616, head: int,
    inventory: SwitchInventory8616, guard: SwitchGuard8616, admission: DeclaredFunctionEntryAdmission8616,
) -> SwitchAssessment8616:
    """Require a concrete guarded index and preserve the path memory at dispatch."""
    path = indirect._walk_to_stop_8616(ctx, head, seed, admission)
    resource = census._census_resource_failure_8616(ctx)
    if resource is not None:
        return _refusal(SwitchFailure8616.RESOURCE, inventory, resource=resource)
    if isinstance(path, census.Real16InvocationFailure8616):
        return _refusal(SwitchFailure8616.PREFIX, inventory, transfer=path)
    if path is None or path.predecessor != guard.guard_addr or path.block.addr != guard.dispatch_addr:
        return _refusal(SwitchFailure8616.PREFIX, inventory)
    block = path.block
    observed = path.state.registers.get(guard.index.value)
    if (path.state.registers.get("cs") != ctx.selector or observed is None
            or not 0 <= observed < len(inventory.words) or block.instrs[-1].addr != guard.instruction_addr):
        return _refusal(SwitchFailure8616.PREFIX, inventory)
    return _evaluate_indices(ctx, path, head, inventory, guard, observed)


def _arm_bytes_current(
    project: object, admission: DeclaredFunctionEntryAdmission8616, inventory: SwitchInventory8616,
) -> bool:
    """Check the entire loaded extent, including arms absent from the observed path."""
    spec = admission.spec
    data = census._loaded_bytes_8616(project, spec.range_start, spec.range_end - spec.range_start)
    if not isinstance(data, bytes) or hashlib.sha256(data).hexdigest() != spec.native_sha256:
        return False
    for block in inventory.inventory.blocks:
        if not isinstance(block, DirectCapstoneBlock8616):
            return False
        offset = block.addr - spec.range_start
        if offset < 0 or block.bytes != data[offset:offset + block.size]:
            return False
    return True


def _guard_bytes(inventory: SwitchInventory8616, guard: SwitchGuard8616) -> dict[int, bytes]:
    """Bind both native blocks to the exact partition used to decode the unsigned guard."""
    return {
        row.address: row.bytes
        for block in inventory.inventory.blocks
        if isinstance(block, DirectCapstoneBlock8616) and block.addr in (guard.guard_addr, guard.dispatch_addr)
        for row in _rows(block)
    }


def _abstract_bytes_current(
    ctx: census._PathCensusContext8616, seed: census._PathState8616, guard: SwitchGuard8616,
    before: SwitchInventory8616, after: SwitchInventory8616,
) -> bool:
    """Rebind both guard blocks, the walked prefix and any helper outside the declared extent."""
    required = _guard_bytes(before, guard)
    if not required or required != _guard_bytes(after, guard) or not required.items() <= ctx.machine_bytes.items():
        return False
    for addr, data in ctx.machine_bytes.items():
        if any(addr + offset in seed.memory.known for offset in range(len(data))):
            return False
        if census._loaded_bytes_8616(ctx.project, addr, len(data)) != data:
            return False
    return True


def _assess_entry_guard(
    ctx: census._PathCensusContext8616, seed: census._PathState8616, head: int,
    inventory: SwitchInventory8616, guard: SwitchGuard8616, admission: DeclaredFunctionEntryAdmission8616,
) -> SwitchAssessment8616:
    """Verify dispatch at the first arrival after a proved entry prefix.

    Drop all input data except the authenticated table and stack coordinates.
    The guard is the only predecessor. Its post-state covers
    each initial arrival. Neither guard exit is claimed reachable.
    """
    table = inventory.table_addr
    initial = ctx.initial_memory
    if table is None or initial is None:
        return _refusal(SwitchFailure8616.PREFIX, inventory)
    data = b"".join(word.to_bytes(2, "little") for word in inventory.words)
    if any(initial.byte_at(table + i) != byte for i, byte in enumerate(data)):
        return _refusal(SwitchFailure8616.TARGET_UNKNOWN, inventory)
    registers = {key: seed.registers[key] for key in ("cs", "ss", "sp")}
    ctx.initial_memory = InvocationInitialMemory8616(((table, data),), write_ranges=initial.write_ranges)
    state = census._PathState8616(registers.copy(), path_memory_initial_8616())
    reached = indirect._walk_to_stop_8616(
        ctx, head, state, admission, stop_at_return=True, stop_before=guard.guard_addr,
    )
    resource = census._census_resource_failure_8616(ctx)
    if resource is not None:
        return _refusal(SwitchFailure8616.RESOURCE, inventory, resource=resource)
    if isinstance(reached, census.Real16InvocationFailure8616):
        return _refusal(SwitchFailure8616.PREFIX, inventory, transfer=reached)
    if reached is None or reached.block.addr != guard.guard_addr or reached.block.instrs[-1].op != "CJMP":
        return _refusal(SwitchFailure8616.PREFIX, inventory)
    last = indirect._discovery_step_8616(ctx, guard.dispatch_addr, admission, False)
    if last is None or not last[1] or last[0].instrs[-1].addr != guard.instruction_addr:
        return _refusal(SwitchFailure8616.PREFIX, inventory)
    block, state = reached.block, reached.state
    transfer = indirect._transfer_discovery_block(ctx, IRFunctionArtifact(head, (block,)), block, state)
    resource = census._census_resource_failure_8616(ctx)
    if resource is not None:
        return _refusal(SwitchFailure8616.RESOURCE, inventory, resource=resource)
    if isinstance(transfer, census.Real16InvocationFailure8616):
        return _refusal(SwitchFailure8616.PREFIX, inventory, transfer=transfer)
    if (transfer is None or transfer[1].registers.get("cs") != ctx.selector
            or transfer[1].memory.tainted or ctx.failures):
        return _refusal(SwitchFailure8616.PREFIX, inventory)
    path = indirect._DiscoveryStop8616(guard.guard_addr, last[0], transfer[1], {})
    result = _evaluate_indices(ctx, path, head, inventory, guard, None)
    return result if result.failure is not None else replace(result, entry_registers=tuple(registers.items()))


def _evaluate_indices(
    ctx: census._PathCensusContext8616, path: indirect._DiscoveryStop8616, head: int,
    inventory: SwitchInventory8616, guard: SwitchGuard8616, observed: int | None,
) -> SwitchAssessment8616:
    """Replay each index independently against the same reached memory."""
    block = path.block
    stores = ctx.checked_stores
    artifact = IRFunctionArtifact(head, (block,))
    targets: list[int] = []
    keys: list[int] = []
    for index, word in enumerate(inventory.words):
        registers = {"cs": ctx.selector, guard.index.value: index}
        state = census._PathState8616(registers, path.state.memory.copy())
        result = indirect._transfer_discovery_block(ctx, artifact, block, state)
        resource = census._census_resource_failure_8616(ctx)
        if resource is not None:
            return _refusal(SwitchFailure8616.RESOURCE, inventory, index, resource)
        if isinstance(result, census.Real16InvocationFailure8616):
            return _refusal(SwitchFailure8616.TRANSFER, inventory, index, transfer=result)
        if result is None or ctx.checked_stores != stores or ctx.failures:
            return _refusal(SwitchFailure8616.TRANSFER, inventory, index)
        target = indirect._target(block, result[0])
        if target is None:
            return _refusal(SwitchFailure8616.TARGET_UNKNOWN, inventory, index)
        if target != (ctx.selector << 4) + word:
            return _refusal(SwitchFailure8616.TARGET_MISMATCH, inventory, index)
        targets.append(target)
        key = result[1].registers.get(guard.table_index.value)
        if key is not None and 0 <= key <= 0xFFFF:
            keys.append(key)
    if ctx.classified_facts != ctx.materialized_facts:
        return _refusal(SwitchFailure8616.TRANSFER, inventory)
    count = len(targets)
    return SwitchAssessment8616(None, count, count, count, count, 0, guard, inventory.table_addr, tuple(targets),
                                observed_index=observed,
                                dispatch_keys=tuple(keys) if len(set(keys)) == count else ())


def _inventory(project: object, admission: DeclaredFunctionEntryAdmission8616) -> SwitchInventory8616:
    """Use the declaration's actual entry, extent and segment for the decoding hypothesis."""
    spec = admission.spec
    return collect_switch_inventory_8616(
        project, entry=(spec.entry_segment << 4) + spec.entry_offset,
        region_start=spec.range_start, region_end=spec.range_end, selector=spec.entry_segment,
    )


def _with_control_graph(
    ctx: census._PathCensusContext8616, admission: DeclaredFunctionEntryAdmission8616,
    inventory: SwitchInventory8616, result: SwitchAssessment8616,
) -> SwitchAssessment8616:
    """Publish all ordered slots with their native graph or withhold both together."""
    if not _arm_bytes_current(ctx.project, admission, inventory):
        return _refusal(SwitchFailure8616.STALE, inventory)
    graph = _bind_graph(ctx, admission, inventory, result)
    resource = census._census_resource_failure_8616(ctx)
    if resource is not None:
        return _refusal(SwitchFailure8616.RESOURCE, inventory, resource=resource)
    if graph is None:
        return _refusal(SwitchFailure8616.GRAPH, inventory)
    return replace(result, graph=graph)


def assess_declared_switch_8616(
    project: object, admission: DeclaredFunctionEntryAdmission8616, *,
    boot: object, boot_recompute: Callable[[object], object] | None, abstract_guard: bool = False,
) -> SwitchAssessment8616:
    """Check the transfer for each guarded value and reauthenticate before publication."""
    with segment_call_dependency_traversal_scope_8616():
        prepared = indirect._declared_discovery_context_8616(project, admission, boot, boot_recompute)
        if prepared is None:
            return _refusal(SwitchFailure8616.AUTHORITY)
        ctx, seed, authority = prepared
        inventory = _inventory(project, admission)
        if inventory.failure is not None or inventory.guard is None:
            return _refusal(SwitchFailure8616.INVENTORY, inventory)
        head = (ctx.selector << 4) + admission.spec.entry_offset
        assess = _assess_entry_guard if abstract_guard else _assess_reached_dispatch
        result = assess(ctx, seed, head, inventory, inventory.guard, admission)
        if result.failure is not None:
            return result
        if abstract_guard:
            result = _with_control_graph(ctx, admission, inventory, result)
            if result.failure is not None:
                return result
        current = _inventory(project, admission)
        if abstract_guard and not _abstract_bytes_current(ctx, seed, inventory.guard, inventory, current):
            return _refusal(SwitchFailure8616.STALE, inventory)
        if (current != inventory
                or not indirect._producers_current()
                or indirect._declared_seed_authority_8616(project, admission, boot, boot_recompute) != authority):
            return _refusal(SwitchFailure8616.STALE, inventory)
        if abstract_guard and not _arm_bytes_current(project, admission, current):
            return _refusal(SwitchFailure8616.STALE, inventory)
        resource = census._census_resource_failure_8616(ctx)
        if resource is not None:
            return _refusal(SwitchFailure8616.RESOURCE, inventory, resource=resource)
        return result


def assess_declared_switch_head_8616(
    project: object, head: int, *, abstract_guard: bool = False,
) -> SwitchAssessment8616:
    """Resolve a declared head without inferring an admission from executable bytes."""
    from inertia.ir.declared_entry_pipeline import _declared_source_8616
    from inertia.ir.entry_domain_call_preservation import _function_entry_for_head_8616

    source = _declared_source_8616(project, head)
    if source is None or (admission := _function_entry_for_head_8616(source, head)) is None:
        return _refusal(SwitchFailure8616.AUTHORITY)
    return assess_declared_switch_8616(
        project, admission, boot=source.boot, boot_recompute=source.boot_recompute, abstract_guard=abstract_guard,
    )
