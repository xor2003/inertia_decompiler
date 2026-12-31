"""Layer: IR.
Responsibility: replay a guarded near switch for every bounded index under
explicit declared memory. This checks the indexed transfer only. It does
not prove a caller reaches the guard or preserves the table before use.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from inertia.frontend.x86_16.declared_function_entry import DeclaredFunctionEntryAdmission8616
from inertia.frontend.x86_16.frontend_switch_inventory import (
    SwitchGuard8616,
    SwitchInventory8616,
    SwitchInventoryFailure8616,
    collect_switch_inventory_8616,
)

from . import invocation_indirect_target as indirect
from . import real16_invocation_domain as census
from .core import IRFunctionArtifact
from .segment_call_preservation import segment_call_dependency_traversal_scope_8616


class SwitchFailure8616(StrEnum):
    """First failed obligation while checking the complete index domain."""

    AUTHORITY = "declared_authority_unproved"
    INVENTORY = "switch_inventory_unproved"
    TRANSFER = "dispatch_transfer_unproved"
    TARGET_UNKNOWN = "dispatch_target_unknown"
    TARGET_MISMATCH = "dispatch_target_mismatch"
    RESOURCE = "dispatch_resource_exhausted"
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
    inventory_failure: SwitchInventoryFailure8616 | None = None
    resource_failure: census.Real16InvocationFailure8616 | None = None


def _refusal(
    reason: SwitchFailure8616, inventory: SwitchInventory8616 | None = None, index: int | None = None,
    resource: census.Real16InvocationFailure8616 | None = None,
) -> SwitchAssessment8616:
    """Keep the failing index and input count. Classify only a sealed inventory."""
    if inventory is None:
        return SwitchAssessment8616(reason, 0, 0, 0, 0, 1)
    return SwitchAssessment8616(
        reason, len(inventory.words), index or 0, 0, 0, 1, inventory.guard, inventory.table_addr,
        failed_index=index, inventory_failure=inventory.failure, resource_failure=resource,
    )


def _evaluate_indices(
    ctx: census._PathCensusContext8616, seed: census._PathState8616, head: int,
    inventory: SwitchInventory8616, guard: SwitchGuard8616,
) -> SwitchAssessment8616:
    """Execute the same native block with independent index values and no other GP facts."""
    native = indirect._native_block(ctx.project, guard.dispatch_addr)
    if native is None:
        return _refusal(SwitchFailure8616.TRANSFER, inventory)
    block, pending = indirect._discovery_block(native)
    if (not pending or not indirect._supported_block(block)
            or block.addr != guard.dispatch_addr or block.instrs[-1].addr != guard.instruction_addr):
        return _refusal(SwitchFailure8616.TRANSFER, inventory)
    artifact = IRFunctionArtifact(head, (block,))
    targets: list[int] = []
    for index, word in enumerate(inventory.words):
        registers = {"cs": ctx.selector, guard.index.value: index}
        state = census._PathState8616(registers, seed.memory.copy())
        result = indirect._transfer_discovery_block(ctx, artifact, block, state)
        resource = census._census_resource_failure_8616(ctx)
        if resource is not None:
            return _refusal(SwitchFailure8616.RESOURCE, inventory, index, resource)
        if result is None or ctx.checked_stores or ctx.failures:
            return _refusal(SwitchFailure8616.TRANSFER, inventory, index)
        target = indirect._target(block, result[0])
        if target is None:
            return _refusal(SwitchFailure8616.TARGET_UNKNOWN, inventory, index)
        if target != (ctx.selector << 4) + word:
            return _refusal(SwitchFailure8616.TARGET_MISMATCH, inventory, index)
        targets.append(target)
    if ctx.classified_facts != ctx.materialized_facts:
        return _refusal(SwitchFailure8616.TRANSFER, inventory)
    count = len(targets)
    return SwitchAssessment8616(None, count, count, count, count, 0, guard, inventory.table_addr, tuple(targets))


def _inventory(project: object, admission: DeclaredFunctionEntryAdmission8616) -> SwitchInventory8616:
    """Use the declaration's actual entry, extent and segment for the decoding hypothesis."""
    spec = admission.spec
    return collect_switch_inventory_8616(
        project, entry=(spec.entry_segment << 4) + spec.entry_offset,
        region_start=spec.range_start, region_end=spec.range_end, selector=spec.entry_segment,
    )


def assess_declared_switch_8616(
    project: object, admission: DeclaredFunctionEntryAdmission8616, *,
    boot: object, boot_recompute: Callable[[object], object] | None,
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
        result = _evaluate_indices(ctx, seed, (ctx.selector << 4) + admission.spec.entry_offset, inventory, inventory.guard)
        if result.failure is not None:
            return result
        current = _inventory(project, admission)
        if (current != inventory
                or not indirect._producers_current()
                or indirect._declared_seed_authority_8616(project, admission, boot, boot_recompute) != authority):
            return _refusal(SwitchFailure8616.STALE, inventory)
        resource = census._census_resource_failure_8616(ctx)
        if resource is not None:
            return _refusal(SwitchFailure8616.RESOURCE, inventory, resource=resource)
        return result


def assess_declared_switch_head_8616(project: object, head: int) -> SwitchAssessment8616:
    """Resolve a declared head without inferring an admission from executable bytes."""
    from inertia.ir.declared_entry_pipeline import _declared_source_8616
    from inertia.ir.entry_domain_call_preservation import _function_entry_for_head_8616

    source = _declared_source_8616(project, head)
    if source is None or (admission := _function_entry_for_head_8616(source, head)) is None:
        return _refusal(SwitchFailure8616.AUTHORITY)
    return assess_declared_switch_8616(project, admission, boot=source.boot, boot_recompute=source.boot_recompute)
