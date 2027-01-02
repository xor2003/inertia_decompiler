# cython: language_level=3, infer_types=True
"""Rescue policy of the call-stack-input gate for callers of scoped callees.

Layer: Types/Lowering.
Responsibility: when the universal position proof refuses a declared-lane
caller, build the scoped call-input overlay from the declared entry's
retained call records — binding every record whose callee closed under an
invocation domain — retain it on that caller's codegen, and resolve it again
for every later consumer (the gate, capture revalidation, validators and
replays). The rescue is opt-in and bounded: it runs only under an explicitly
configured cooperative budget, every consumer refuses once that budget is
spent, and one caller is attempted once per solved source. The raw caller
artifact is never changed and no scoped evidence is projected through the
universal proof.
Dynamic boundary: the third-party angr codegen attachments are read through
getattr; every owned contract below is inspected directly.
Consumes alias, widening, and typed facts
Do not recover semantics from COD, source, assembly, or rendered C text
"""
from __future__ import annotations

import dataclasses
import os
import time
from collections.abc import Iterable
from dataclasses import field
from enum import StrEnum
from typing import Protocol, cast

import cython

from inertia.alias.scoped_call_stack_context import (
    ScopedCallEntryBinding8616,
    ScopedCallStackContext8616,
    prove_scoped_call_stack_context_8616,
)
from inertia.ir.core import IRFunctionArtifact
from inertia.ir.declared_entry_pipeline import DeclaredEntryPipeline8616, GuardedBootEntry8616
from inertia.ir.direct_evidence_deadline import deadline_reached_8616
from inertia.ir.entry_domain_call_preservation import EntryDomainCallPreservation8616
from inertia.ir.real16_invocation_domain import (
    DeclaredFunctionEntryLink8616,
    Real16CallChainLink8616,
    Real16InvocationDomain8616,
    same_real16_entry_scope_8616,
)
from inertia.ir.ssa_function import SSAFunctionArtifact
from inertia.semantics.call_return_segment import ReturnSegmentFrame8616
from inertia.semantics.call_stack_effect_pipeline import CallSemanticProjection8616
from inertia.semantics.callsite_summary import callsite_summary_inventory_8616
from inertia.semantics.scoped_call_stack_coordinates import (
    prove_scoped_call_stack_coordinates_8616,
)

__all__ = [
    "ScopedCallRescueAttempt8616",
    "ScopedCallRescueStatus8616",
    "ScopedCallStackOverlay8616",
    "build_scoped_call_overlay_8616",
    "effective_scoped_call_inputs_8616",
    "rescue_budget_seconds_8616",
    "rescue_scoped_call_overlay_8616",
    "retain_scoped_call_overlay_8616",
    "retain_scoped_call_rescue_attempt_8616",
    "retained_scoped_call_overlay_8616",
    "retained_scoped_call_rescue_attempt_8616",
]

#: Names the cooperative budget, in seconds, a declared-lane caller may spend
#: on the rescue. Unset or non-positive keeps the rescue off: every scoped
#: re-validation re-proves the callee body, so on real callers the rescue
#: costs far more than a function budget holds (measured 2026-11-28 on
#: SIMPLE@bc31 main: 113 s to plan five calls, 105 s to capture).
_RESCUE_BUDGET_VARIABLE = "INERTIA_SCOPED_CALL_RESCUE_BUDGET"


class _OverlayCodegenBoundary8616(Protocol):
    """Typed optional attachments on the third-party angr codegen object."""

    project: object
    _inertia_declared_entry_pipeline_8616: DeclaredEntryPipeline8616 | GuardedBootEntry8616 | None
    _inertia_call_semantic_projection_8616: CallSemanticProjection8616 | None
    _inertia_vex_ir_function_ssa: SSAFunctionArtifact | None
    _inertia_scoped_call_stack_overlay_8616: ScopedCallStackOverlay8616 | None
    _inertia_scoped_call_rescue_attempt_8616: ScopedCallRescueAttempt8616 | None


class ScopedCallRescueStatus8616(StrEnum):
    """How one caller's unsuccessful rescue attempt ended."""

    REFUSED = "refused"
    EXPIRED = "expired"


@dataclasses.dataclass(frozen=True, )
class ScopedCallStackOverlay8616:
    """One caller's retained rescue overlay.

    ``context`` binds the calls whose callee effect is proven only under a
    callee invocation domain and admits the remaining calls under the
    universal-transfer policy; ``caller_scope`` is the declared entry domain
    every binding shares provenance with; ``solved_artifact`` is the caller
    artifact the overlay was built for, so a regenerated source cannot reuse
    it silently. The context's deadline is the rescue budget: past it the
    overlay resolves to nothing for every consumer.
    """

    context: ScopedCallStackContext8616 = field(compare=False, repr=False)
    caller_scope: Real16InvocationDomain8616 = field(compare=False, repr=False)
    solved_artifact: IRFunctionArtifact = field(compare=False, repr=False)

    @property
    def bound_callsites(self) -> tuple[cython.longlong, ...]:
        """List the callsites proven through a scoped carrier, lowest address first."""
        return tuple(sorted(
            binding.callsite_addr for binding in iter(self.context.bindings)
            if binding.callsite_addr is not None
        ))


@dataclasses.dataclass(frozen=True, )
class ScopedCallRescueAttempt8616:
    """One caller's finished, unsuccessful rescue attempt.

    Retained on the codegen so neither a refused nor an expired rescue is
    attempted again for the same solved source: the records and the budget
    are the same, so a retry could only spend the budget twice.
    """

    solved_artifact: IRFunctionArtifact = field(compare=False, repr=False)
    status: ScopedCallRescueStatus8616
    failure: object = field(default=None, compare=False, repr=False)


def rescue_budget_seconds_8616() -> cython.double:
    """Read the cooperative budget a rescue may spend, in seconds.

    ``0.0`` keeps the rescue off. The value is the whole share one caller's
    rescue receives across the gate, capture revalidation, validators and
    replays; a malformed value is an operator error and is raised as such.
    """
    raw = os.environ.get(_RESCUE_BUDGET_VARIABLE)
    if raw is None:
        return 0.0
    try:
        budget = float(raw)
    except ValueError as error:
        raise ValueError(
            f"{_RESCUE_BUDGET_VARIABLE} must be a positive number of seconds"
        ) from error
    if budget <= 0.0 or budget != budget or budget == float("inf"):
        return 0.0
    return budget


def _record_binding_8616(
    codegen: object, record: EntryDomainCallPreservation8616, inventory: object,
) -> tuple[ScopedCallEntryBinding8616 | None, IRFunctionArtifact | None, cython.bint]:
    """Bind one scoped call record: ``(binding, chain-bound artifact, refused)``.

    A record with a universal closure or without a callee is legitimately
    unbound and returns no refusal. A scoped closure that cannot bind — a
    chain without a parent, a missing inventory entry or a refused carrier —
    is a refusal: its call's effect is known only in scope.
    """
    closure = record.callee
    callee_scope = None if closure is None else closure.state.invocation_scope
    if closure is None or callee_scope is None:
        return None, None, False
    link = callee_scope.chain
    parent = None if type(link) is not Real16CallChainLink8616 else link.parent
    summary = inventory.get(record.callsite_addr)
    if parent is None or summary is None:
        return None, None, True
    carrier = prove_scoped_call_stack_coordinates_8616(
        cast(_OverlayCodegenBoundary8616, codegen).project, summary,
        instruction=record.instruction, block=record.block,
        return_frame=ReturnSegmentFrame8616(callsite_addr=record.callsite_addr),
        caller_scope=parent, callee_scope=callee_scope,
        coverage=closure.coverage,
        call_preservations=closure.state.call_preservations,
    )
    if (carrier.failure is not None or carrier.coordinates is None
            or carrier.effect is None):
        return None, None, True
    return (ScopedCallEntryBinding8616(carrier, parent, callee_scope),
            link.callsite_artifact, False)


def _solves_chain_bound_caller_8616(
    codegen: object, source: IRFunctionArtifact,
    chain_artifact: IRFunctionArtifact, chain_projection: CallSemanticProjection8616 | None,
) -> cython.bint:
    """Return whether ``source`` is the chain-bound caller or its retained projection's output."""
    projection: object
    ssa: object
    if source is chain_artifact:
        return True
    projection = chain_projection
    if type(projection) is not CallSemanticProjection8616:
        return False
    ssa = getattr(
        cast(_OverlayCodegenBoundary8616, codegen),
        "_inertia_vex_ir_function_ssa", None,
    )
    retained = cast(CallSemanticProjection8616, projection)
    return bool(
        retained.source_ir is chain_artifact
        and type(ssa) is SSAFunctionArtifact
        and retained.matches_codegen(source, ssa)
    )


def build_scoped_call_overlay_8616(
    codegen: object, source: IRFunctionArtifact, records: Iterable[EntryDomainCallPreservation8616], *,
    caller_scope: object,
    chain_projection: CallSemanticProjection8616 | None,
    deadline: float | None = None,
) -> ScopedCallStackOverlay8616 | None:
    """Build the overlay for ``source`` from a declared entry's call records, or ``None``.

    Every record whose callee closed under an invocation domain must bind —
    one record that cannot bind refuses the overlay instead of leaving a
    call whose effect is known only in scope to an unproven path. Records
    with a universal closure or without a callee stay unbound; the context's
    universal-transfer policy admits them only while their own transfer is
    proven by universal effect fields. The solved artifact must be the
    artifact the callee chains bound or the retained projection's output of
    it. Absent bindings, an incomplete inventory, a foreign artifact or an
    elapsed ``deadline`` all return ``None``: the universal refusal then
    stands unchanged.
    """
    bindings: list[ScopedCallEntryBinding8616] = []
    chain_artifact: IRFunctionArtifact | None = None
    inventory = callsite_summary_inventory_8616(codegen)
    binding: object
    record: object
    bound: object
    refused: object
    if type(caller_scope) is not Real16InvocationDomain8616 or caller_scope.failure is not None:
        return None
    for record in iter(records):
        if deadline_reached_8616(deadline):
            return None
        if type(record) is not EntryDomainCallPreservation8616 or record.failure is not None:
            return None
        binding, bound, refused = _record_binding_8616(codegen, record, inventory)
        if refused or (binding is not None and not same_real16_entry_scope_8616(
            caller_scope, binding.caller_scope,
        )):
            return None
        if binding is None:
            continue
        chain_artifact = bound if chain_artifact is None else chain_artifact
        bindings.append(binding)
    if not bindings or chain_artifact is None:
        return None
    if not _solves_chain_bound_caller_8616(codegen, source, chain_artifact, chain_projection):
        return None
    context = prove_scoped_call_stack_context_8616(
        tuple(bindings), chain_artifact=chain_artifact,
        chain_projection=chain_projection, universal_transfers=True,
        deadline=deadline,
    )
    if context is None or context.expired_8616:
        return None
    return ScopedCallStackOverlay8616(context, caller_scope, source)


def retain_scoped_call_overlay_8616(codegen: object, overlay: ScopedCallStackOverlay8616) -> None:
    """Retain one caller's overlay on its codegen for every later consumer."""
    cast(_OverlayCodegenBoundary8616, codegen)._inertia_scoped_call_stack_overlay_8616 = overlay


def retain_scoped_call_rescue_attempt_8616(
    codegen: object, attempt: ScopedCallRescueAttempt8616,
) -> None:
    """Retain one caller's unsuccessful rescue attempt so nothing retries it."""
    cast(_OverlayCodegenBoundary8616, codegen)._inertia_scoped_call_rescue_attempt_8616 = attempt


def scoped_call_source_expired_8616(
    codegen: object, source: IRFunctionArtifact | None = None,
) -> bool:
    """Report deadline exhaustion only for the exact retained IR generation."""
    from .call_stack_input_contracts import current_call_stack_source_8616

    overlay = getattr(
        cast(_OverlayCodegenBoundary8616, codegen),
        "_inertia_scoped_call_stack_overlay_8616", None,
    )
    if type(overlay) is not ScopedCallStackOverlay8616:
        return False
    if source is None:
        source = current_call_stack_source_8616(codegen)
    return overlay.solved_artifact is source and overlay.context.expired_8616


def scoped_call_source_replaced_8616(codegen: object) -> bool:
    """Detect a superseded source without admitting its overlay as live evidence."""
    from .call_stack_input_contracts import current_call_stack_source_8616

    overlay = getattr(
        cast(_OverlayCodegenBoundary8616, codegen),
        "_inertia_scoped_call_stack_overlay_8616", None,
    )
    if type(overlay) is not ScopedCallStackOverlay8616:
        return False
    source = current_call_stack_source_8616(codegen)
    return source is not None and overlay.solved_artifact is not source


def retained_scoped_call_overlay_8616(
    codegen: object, source: IRFunctionArtifact | None = None,
) -> ScopedCallStackOverlay8616 | None:
    """Return the overlay this codegen retained, only while it names ``source`` and is in budget.

    A caller regenerated onto another artifact, an overlay whose deadline
    elapsed, or any codegen without a retained overlay, resolves to ``None``
    and stays on the universal path.
    """
    overlay = getattr(
        cast(_OverlayCodegenBoundary8616, codegen),
        "_inertia_scoped_call_stack_overlay_8616", None,
    )
    if type(overlay) is not ScopedCallStackOverlay8616:
        return None
    if source is not None and overlay.solved_artifact is not source:
        return None
    if overlay.context.expired_8616:
        return None
    return overlay


def retained_scoped_call_rescue_attempt_8616(
    codegen: object, source: IRFunctionArtifact,
) -> ScopedCallRescueAttempt8616 | None:
    """Return the unsuccessful rescue attempt this codegen retained for ``source``."""
    attempt = getattr(
        cast(_OverlayCodegenBoundary8616, codegen),
        "_inertia_scoped_call_rescue_attempt_8616", None,
    )
    if type(attempt) is not ScopedCallRescueAttempt8616 or attempt.solved_artifact is not source:
        return None
    return attempt


def rescue_scoped_call_overlay_8616(
    codegen: object, source: IRFunctionArtifact, *, budget: cython.double,
) -> ScopedCallStackOverlay8616 | None:
    """Build the rescue overlay a declared-lane codegen retains the records for.

    Only a proven conditional declared entry supplies records; any other
    codegen has no scoped evidence to rescue with and keeps the universal
    outcome. The projection the codegen exposes authenticates a solved
    artifact derived from the chain-bound one. The attempt gets ``budget``
    seconds on the monotonic clock; a caller whose rescue already ended
    unsuccessfully is not attempted again. An inventory that is not
    populated yet is not an attempt: the gate is called again once it is.
    """
    deadline: cython.double
    inventory: object
    overlay: object
    status: object
    if budget <= 0.0 or retained_scoped_call_rescue_attempt_8616(codegen, source) is not None:
        return None
    # Current codegen attachments are the third-party boundary; owned
    # contracts below are inspected directly, never reconstructed.
    boundary = cast(_OverlayCodegenBoundary8616, codegen)
    if scoped_call_source_expired_8616(codegen, source):
        retain_scoped_call_rescue_attempt_8616(codegen, ScopedCallRescueAttempt8616(
            source, ScopedCallRescueStatus8616.EXPIRED))
        return None
    pipeline = getattr(
        boundary, "_inertia_declared_entry_pipeline_8616", None,
    )
    if type(pipeline) is not DeclaredEntryPipeline8616:
        return None
    deadline = time.monotonic() + budget
    # Binding each retained CALL and checking the complete set form one
    # proof request. No admission survives into planning or validation.
    from inertia.ir.native_import_surface_cache import native_import_request_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616():
        overlay = build_scoped_call_overlay_8616(
            codegen, source, pipeline.view.proof.call_preservations,
            caller_scope=pipeline.scope,
            chain_projection=getattr(
                boundary, "_inertia_call_semantic_projection_8616", None,
            ),  # Dynamic boundary: third-party angr codegen attachment
            deadline=deadline,
        )
    if overlay is not None:
        return overlay
    inventory = callsite_summary_inventory_8616(codegen)
    if not inventory:
        return None
    status = (ScopedCallRescueStatus8616.EXPIRED if deadline_reached_8616(deadline)
              else ScopedCallRescueStatus8616.REFUSED)
    retain_scoped_call_rescue_attempt_8616(codegen, ScopedCallRescueAttempt8616(source, status))
    return None


def _reproject_retained_overlay(
    codegen: object, source: IRFunctionArtifact,
) -> ScopedCallStackOverlay8616 | None:
    """Recheck live bindings or independently rescue a different projection after expiry."""
    boundary = cast(_OverlayCodegenBoundary8616, codegen)
    retained = getattr(boundary, "_inertia_scoped_call_stack_overlay_8616", None)
    if type(retained) is not ScopedCallStackOverlay8616 or not retained.context.bindings:
        return None
    context = retained.context
    chain = context.chain_artifact
    pipeline = getattr(boundary, "_inertia_declared_entry_pipeline_8616", None)
    if type(pipeline) is not DeclaredEntryPipeline8616 or pipeline.scope is not retained.caller_scope:
        return None
    projection = getattr(boundary, "_inertia_call_semantic_projection_8616", None)
    if chain is None or source is chain or not _solves_chain_bound_caller_8616(codegen, source, chain, projection):
        return None
    if context.expired_8616:
        # The old publication only identifies a regeneration. Never extend its
        # deadline or carry a binding across it. A new solve needs its own budget.
        if source is retained.solved_artifact or projection is context.chain_projection:
            return None
        rebuilt = rescue_scoped_call_overlay_8616(codegen, source, budget=rescue_budget_seconds_8616())
        if rebuilt is not None:
            retain_scoped_call_overlay_8616(codegen, rebuilt)
        return rebuilt
    fresh = dataclasses.replace(context, chain_projection=projection)
    if fresh.call_deltas_for(retained.caller_scope, source) is None:
        return None
    overlay = ScopedCallStackOverlay8616(fresh, retained.caller_scope, source)
    retain_scoped_call_overlay_8616(codegen, overlay)
    return overlay


def _guarded_overlay(
    codegen: object, source: IRFunctionArtifact, entry: GuardedBootEntry8616,
) -> ScopedCallStackOverlay8616 | None:
    """Project the proved return balance onto this codegen's semantic artifact only."""
    boundary = cast(_OverlayCodegenBoundary8616, codegen)
    projection = getattr(boundary, "_inertia_call_semantic_projection_8616", None)
    raw = entry.bundle.artifact
    if not entry.source_current(boundary.project) or not _solves_chain_bound_caller_8616(codegen, source, raw, projection):
        return None
    context = ScopedCallStackContext8616(
        chain_artifact=raw, chain_projection=projection, universal_transfers=True, guarded_entry=entry,
    )
    if context.call_deltas_for(entry.scope, source) is None:
        return None
    overlay = ScopedCallStackOverlay8616(context, entry.scope, source)
    retain_scoped_call_overlay_8616(codegen, overlay)
    return overlay


def _entry_overlay(codegen: object, source: IRFunctionArtifact) -> ScopedCallStackOverlay8616 | None:
    """Consume a declared or launch-proven replay only on its own caller."""
    boundary = cast(_OverlayCodegenBoundary8616, codegen)
    pipeline = getattr(boundary, "_inertia_declared_entry_pipeline_8616", None)
    if type(pipeline) is GuardedBootEntry8616:
        return _guarded_overlay(codegen, source, pipeline)
    if type(pipeline) is not DeclaredEntryPipeline8616:
        return None
    scope = pipeline.selector_scope
    chain = pipeline.scope.chain
    if (scope is None or scope.path_binding is None or scope.root_link is not chain):
        return None
    if (not isinstance(chain, DeclaredFunctionEntryLink8616)
            or scope.project is not boundary.project or pipeline.scope.failure is not None):
        return None
    projection = getattr(boundary, "_inertia_call_semantic_projection_8616", None)
    if not _solves_chain_bound_caller_8616(codegen, source, chain.artifact, projection):
        return None
    calls = tuple(edge for record in pipeline.view.proof.call_preservations
                  if (edge := record.selector_projection) is not None and edge.scope is scope
                  and scope.path_binding.balanced_near_call(edge.callsite_addr, edge.target_addr, edge.next_addr))
    if not calls:
        return None
    context = ScopedCallStackContext8616(
        chain_artifact=chain.artifact, chain_projection=projection, universal_transfers=True,
        declared_caller=pipeline.scope, declared_calls=calls,
    )
    if context.call_deltas_for(pipeline.scope, source) is None:
        return None
    overlay = ScopedCallStackOverlay8616(context, pipeline.scope, source)
    retain_scoped_call_overlay_8616(codegen, overlay)
    return overlay


def effective_scoped_call_inputs_8616(
    codegen: object, source: IRFunctionArtifact,
    scoped_context: ScopedCallStackContext8616 | None,
    scoped_caller_scope: Real16InvocationDomain8616 | None,
) -> tuple[ScopedCallStackContext8616 | None, Real16InvocationDomain8616 | None]:
    """Keep explicit complete inputs; otherwise reuse the overlay retained for ``source``.

    Every consumer of the entry-SP capture — the call-input gate, the
    numeric SP-return lowerer and capture revalidation — resolves its scoped
    inputs through here, so a caller that needed the rescue keeps proving
    under the one overlay its codegen retained. Any other codegen, a
    regenerated source the overlay does not name, or an overlay whose budget
    elapsed stays universal.
    """
    overlay: object
    if (type(scoped_context) is ScopedCallStackContext8616
            and type(scoped_caller_scope) is Real16InvocationDomain8616):
        return scoped_context, scoped_caller_scope
    overlay = retained_scoped_call_overlay_8616(codegen, source)
    if overlay is None and scoped_context is None and scoped_caller_scope is None:
        overlay = _reproject_retained_overlay(codegen, source) or _entry_overlay(codegen, source)
    if overlay is None:
        return None, None
    return overlay.context, overlay.caller_scope
