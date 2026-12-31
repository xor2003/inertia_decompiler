"""Layer: IR.
Responsibility: replay a single declared near-call path through a checked RET.
Results describe one concrete entry and never authorize a universal call summary.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from inertia.frontend.x86_16.declared_function_entry import (
    DeclaredEntryReturnKind8616,
    DeclaredFunctionEntryAdmission8616,
)

from . import invocation_indirect_target as indirect
from . import real16_invocation_domain as census
from . import real16_nested_return as nested
from .core import IRFunctionArtifact
from .segment_call_preservation import segment_call_dependency_traversal_scope_8616


class ReturnFailure8616(StrEnum):
    """Earliest failed contract of a declared near return."""

    AUTHORITY = "return_entry_unproved"
    PATH = "return_path_unproved"
    FRAME = "return_frame_unproved"
    TRANSFER = "return_transfer_unproved"
    STALE = "return_input_changed"
    RESOURCE = "return_resource_exhausted"


@dataclass(frozen=True)
class ReturnReplay8616:
    """Conditional register facts at one near continuation, never partial on refusal."""

    failure: ReturnFailure8616 | None
    raw_fact_count: int = 1
    normalized_fact_count: int = 0
    classified_fact_count: int = 0
    materialized_count: int = 0
    failure_count: int = 1
    cause: census.Real16InvocationFailure8616 | None = None
    callsite: int | None = None
    continuation: int | None = None
    return_site: int | None = None
    registers: tuple[tuple[str, int], ...] = ()
    checked_stores: int = 0


def _failure(
    ctx: census._PathCensusContext8616, reason: ReturnFailure8616, cause: object = None,
) -> ReturnReplay8616:
    """Prefer resource exhaustion to a semantic refusal when a limit fired."""
    limit = census._census_resource_failure_8616(ctx)
    if limit is not None:
        return ReturnReplay8616(ReturnFailure8616.RESOURCE, cause=limit)
    return ReturnReplay8616(reason, cause=cause if isinstance(cause, census.Real16InvocationFailure8616) else None)


def _replay(
    ctx: census._PathCensusContext8616, seed: census._PathState8616, admission: DeclaredFunctionEntryAdmission8616,
    *, continuation: int | None = None, call_handler: indirect._CallHandler8616 | None = None,
) -> tuple[ReturnReplay8616, census._PathState8616 | None]:
    """Check both the pushed IP at entry and the RET read after the actual stores."""
    spec = admission.spec
    boundary = spec.return_boundary
    if boundary.kind is not DeclaredEntryReturnKind8616.NEAR or (continuation is None and boundary.offset < 3):
        return ReturnReplay8616(ReturnFailure8616.FRAME), None
    base = ctx.selector << 4
    head = base + spec.entry_offset
    if continuation is None:
        continuation = base + boundary.offset
    site = continuation - 3
    encoded = census._loaded_bytes_8616(ctx.project, site, 3)
    if not isinstance(encoded, bytes):
        return _failure(ctx, ReturnFailure8616.FRAME), None
    path = indirect._walk_to_stop_8616(ctx, head, seed, admission, stop_at_return=True, call_handler=call_handler)
    if not isinstance(path, indirect._DiscoveryStop8616):
        return _failure(ctx, ReturnFailure8616.PATH, path), None
    block = path.block
    artifact = IRFunctionArtifact(head, (block,))
    frame = nested.bound_near_frame_8616(ctx, artifact, site, encoded, continuation, seed.registers, seed.memory)
    if frame is None:
        return _failure(ctx, ReturnFailure8616.FRAME), None
    ctx.nested_leaf_frame = frame
    transfer = indirect._transfer_discovery_block(ctx, artifact, block, path.state)
    if not isinstance(transfer, tuple):
        return _failure(ctx, ReturnFailure8616.TRANSFER, transfer), None
    terminal = block.instrs[-1].addr
    if (ctx.machine_bytes.get(terminal) != b"\xc3" or ctx.failures
            or ctx.classified_facts != ctx.materialized_facts):
        return _failure(ctx, ReturnFailure8616.TRANSFER), None
    if census._loaded_bytes_8616(ctx.project, site, 3) != encoded:
        return _failure(ctx, ReturnFailure8616.STALE), None
    # The path transfer retains internal IP temporaries. The authenticated
    # continuation above is the sole externally visible control coordinate.
    registers = tuple(sorted((k, v) for k, v in transfer[1].registers.items() if k not in ("ip", "eip")))
    return ReturnReplay8616(None, 1, 1, 1, 1, 0, callsite=site, continuation=continuation,
                            return_site=terminal, registers=registers, checked_stores=ctx.checked_stores), transfer[1]


def replay_declared_return_8616(
    project: object, admission: DeclaredFunctionEntryAdmission8616, *, boot: object,
    boot_recompute: Callable[[object], object] | None,
) -> ReturnReplay8616:
    """Seal one observed path against the loaded bytes and its original authority."""
    with segment_call_dependency_traversal_scope_8616():
        prepared = indirect._declared_discovery_context_8616(project, admission, boot, boot_recompute)
        if prepared is None:
            return ReturnReplay8616(ReturnFailure8616.AUTHORITY)
        ctx, seed, authority = prepared
        result, _ = _replay(ctx, seed, admission)
        if result.failure is not None:
            return result
        for addr, data in ctx.machine_bytes.items():
            if census._loaded_bytes_8616(project, addr, len(data)) != data:
                return _failure(ctx, ReturnFailure8616.STALE)
        if (not indirect._producers_current()
                or indirect._declared_seed_authority_8616(project, admission, boot, boot_recompute) != authority):
            return _failure(ctx, ReturnFailure8616.STALE)
        if census._census_resource_failure_8616(ctx) is not None:
            return _failure(ctx, ReturnFailure8616.RESOURCE)
        return result


def replay_declared_return_head_8616(project: object, head: int) -> ReturnReplay8616:
    """Use only an installed or explicitly requested declaration for this head."""
    from .declared_entry_pipeline import _declared_source_8616
    from .entry_domain_call_preservation import _function_entry_for_head_8616

    source = _declared_source_8616(project, head)
    if source is None or (admission := _function_entry_for_head_8616(source, head)) is None:
        return ReturnReplay8616(ReturnFailure8616.AUTHORITY)
    return replay_declared_return_8616(project, admission, boot=source.boot, boot_recompute=source.boot_recompute)
