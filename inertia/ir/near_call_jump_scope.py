# cython: language_level=3, infer_types=True
"""Conditional CALL census for an explicitly scoped entry-jump proof.

Layer: IR.
Responsibility: authenticate native near-call entry and every conditional
callee-preservation dependency without publishing universal preservation.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""
from __future__ import annotations
import typing
import cython

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from inertia.frontend.x86_16.frontend_direct_callsite_index import DirectCallTargetResolver8616
from inertia.frontend.x86_16.near_call_entry_context import (
    NativeNearCallEntry8616,
    _live_call_encoding_8616,
    consume_native_near_call_entry_8616,
)
from inertia.semantics.compiler_helpers import (
    CompilerHelperEvidence8616,
    identify_x86_16_compiler_helper_at_8616,
)
from inertia.semantics.conditional_near_call_target import (
    _derive_final_scoped_theorem_8616,
    _rebind_raw_root_8616,
)

from .core import IRFunctionArtifact
from .direct_evidence_deadline import direct_evidence_deadline_expired_8616
from .near_call_preservation import (
    ConditionalCalleeSelectorDomain8616,
    ConditionalNearCallPreservation8616,
    ScopedCalleeEvidence8616,
    _body_window_8616,
    _capture_caller_facts_8616,
    _consume_scoped_census_step_8616,
    _DetachedCallerFacts8616,
    _helper_callee_8616,
    _scoped_callee_8616,
    _ScopedCensusStepStatus8616,
    _SharedCallerGraph8616,
    _stale_caller_facts_8616,
)
from .raw_boot_native_surface_cache import _native_surface_key_8616
from .source_graph_binding import (
    SourceGraphSerializationError8616,
    canonical_source_graph_8616,
    capture_immutable_source_graph_facts_8616,
)
import dataclasses
import operator
import builtins

if TYPE_CHECKING:
    from .scoped_function_ir_view import ScopedFunctionIRView8616


@dataclasses.dataclass(frozen=True, )
class NearCallJumpScope8616:
    """Explicit conditional entry and complete caller CALL census.

    Neither construction nor serialization authenticates this record. The
    jump proof establishes entry CS identity inductively; the retained
    context remains a premise of every resulting admission and application.
    The scope holds for the selectors of ``near_call_scope_selector_domain_8616``:
    its entry interval cut by the window that fetches the caller's whole
    body and by every step's own callee domain. A jump proof under the
    scope holds each pending transfer across this domain — and not across
    every selector that fetches it — because the window that fetches the
    whole body already covers every transfer inside the function.
    """

    project: object
    artifact: IRFunctionArtifact
    context: NativeNearCallEntry8616
    direct_target_resolver: DirectCallTargetResolver8616
    preservations: tuple[ConditionalNearCallPreservation8616, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialize conditional premises without claiming universal proof."""
        domain = near_call_scope_selector_domain_8616(self)
        return {
            "conditional_only": True,
            "context": self.context.to_dict(),
            "selector_domain": None if domain is None else domain.to_dict(),
            "preservations": [record.to_dict() for record in iter(self.preservations)],
        }


@cython.ccall
def near_call_scope_selector_domain_8616(
    scope: NearCallJumpScope8616,
) -> ConditionalCalleeSelectorDomain8616 | None:
    """Return the selectors every step of the scope is proven for, or ``None``.

    The scope's domain is its entry interval cut by the window that fetches
    the caller's whole body (``_body_window_8616``) and by each step's own
    callee domain, read from the retained context and steps without proving
    them. ``None`` when a step carries no domain or no selector remains:
    the scope then proves its caller for no selector.
    """
    domain: object
    low, high = scope.context.selector_low, scope.context.selector_high
    if type(low) is not int or type(high) is not int:
        return None
    body = _body_window_8616(scope.context.boundary)
    if body is None:
        return None
    low, high = max(low, body[0]), min(high, body[1])
    if low > high:
        return None
    for step in scope.preservations:
        domain = step.callee_domain
        if type(domain) is not ConditionalCalleeSelectorDomain8616:
            return None
        retained = typing.cast(ConditionalCalleeSelectorDomain8616, domain)
        low, high = max(low, retained.selector_low), min(high, retained.selector_high)
        if low > high:
            return None
    return ConditionalCalleeSelectorDomain8616(low, high)


@cython.ccall
def _shared_caller_graph_8616(
    artifact: IRFunctionArtifact,
) -> _SharedCallerGraph8616 | None:
    """Detach the caller's immutable source graph once for the whole census.

    A typed serialization refusal is already evidence drift and cannot
    authorize a partial census.
    """
    try:
        return _SharedCallerGraph8616(
            artifact=artifact,
            graph=capture_immutable_source_graph_facts_8616(
                artifact.function_addr, artifact.blocks, artifact.refusals,
            ),
        )
    except SourceGraphSerializationError8616:
        return None


@cython.ccall
def authenticate_near_call_jump_scope_8616(
    scope: NearCallJumpScope8616,
    *, project: object, artifact: IRFunctionArtifact,
) -> cython.bint:
    """Authenticate one raw caller and the complete conditional CALL census.

    Original caller, dependency and native snapshots precede callbacks.
    One canonical root rebind authenticates the caller; each step retains
    operand, native origin, callee and deadline gates. Final native/context
    observations precede fresh comparisons against the original snapshots.
    Only then does callback-free canonical derivation reconcile every CALL
    theorem. Staged results never authorize a proof or a reusable bypass.
    A census with no CALL is complete: a function without CALLs still needs
    its scope's selector domain to hold its pending transfers.
    """
    native_before: object
    snapshots: object
    if type(scope) is not NearCallJumpScope8616:
        return False
    context = scope.context
    if (
        scope.project is not project or scope.artifact is not artifact
        or type(context) is not NativeNearCallEntry8616
        or operator.ne(artifact.function_addr, context.target_addr)
    ):
        return False
    preservations = scope.preservations
    snapshots = _capture_census_8616(scope)
    if snapshots is None:
        return False
    records_before = _dependency_facts_8616(scope)
    native_before = _native_census_facts_8616(scope)
    if native_before is None:
        return False
    if not _rebind_raw_root_8616(project, context, artifact):
        return False
    if direct_evidence_deadline_expired_8616(project):
        return False

    if not consume_native_near_call_entry_8616(
        project, context, callsite_index=context.callsite_index,
    ):
        return False
    if not _stage_complete_target_census_8616(
        scope, project, artifact, context, snapshots, preservations,
    ):
        return False
    return _final_target_census_seal_8616(
        scope, project, artifact, context, preservations, snapshots,
        records_before, native_before,
    )


@cython.ccall
def _stage_complete_target_census_8616(
    scope: NearCallJumpScope8616,
    project: object,
    artifact: IRFunctionArtifact,
    context: NativeNearCallEntry8616,
    snapshots: object,
    preservations: object,
) -> cython.bint:
    """Stage each source CALL exactly once; final admission remains separate."""
    block: object
    instruction: object
    consumed: set[cython.longlong] = set()
    for block in artifact.blocks:
        for instruction in block.instrs:
            if instruction.op != "CALL":
                continue
            if not _staged_census_consume_8616(
                scope, project, artifact, context, block, instruction,
                snapshots, consumed, preservations,
            ):
                return False
    return operator.eq(len(consumed), len(preservations))


@cython.ccall
def _final_target_census_seal_8616(
    scope: NearCallJumpScope8616,
    project: object,
    artifact: IRFunctionArtifact,
    context: NativeNearCallEntry8616,
    preservations: object,
    snapshots: object,
    records_before: object,
    native_before: _NativeCensusFacts8616,
) -> cython.bint:
    """Observe native state, seal original facts, then derive without callbacks."""
    step: object
    if not consume_native_near_call_entry_8616(
        project, context, callsite_index=context.callsite_index,
    ):
        return False
    native_after = _native_census_facts_8616(scope)
    if not (
        scope.project is project and scope.artifact is artifact
        and scope.context is context
        and scope.preservations is preservations
        and _caller_census_unchanged_8616(scope, snapshots, records_before)
        and native_before == native_after
    ):
        return False
    for step in preservations:
        if not _derive_final_scoped_theorem_8616(
            project, step.theorem, artifact=artifact, context=context,
        ):
            return False
    return not direct_evidence_deadline_expired_8616(project)


def _staged_census_consume_8616(
    scope: NearCallJumpScope8616,
    project: object,
    artifact: IRFunctionArtifact,
    context: NativeNearCallEntry8616,
    block: object,
    instruction: object,
    snapshots: object,
    consumed: object,
    preservations: object,
) -> cython.bint:
    """Match and stage the unique census step for one CALL instruction.

    The step bound to this identical block/instruction must be unique,
    unconsumed and rooted at this identical context and artifact; its
    staged operation receives the original pre-callback snapshot captured
    at its own census position. ``True`` reports only staged completion —
    the caller's final whole-census seal still owes admission.
    """
    theorem: object
    matches = tuple(
        index for index, step in builtins.iter(enumerate(preservations))
        if step.theorem is not None
        and step.theorem.block is block
        and step.theorem.instruction is instruction
    )
    if len(matches) != 1:
        return False
    step = preservations[matches[0]]
    theorem = step.theorem
    if (
        id(step) in consumed or theorem is None
        or theorem.context is not context or theorem.artifact is not artifact
    ):
        return False
    staged = _consume_scoped_census_step_8616(
        project, step, artifact=artifact, context=context,
        block=block, instruction=instruction,
        direct_target_resolver=scope.direct_target_resolver,
        snapshot=snapshots[matches[0]],
    )
    if staged.status is not _ScopedCensusStepStatus8616.STAGED:
        return False
    consumed.add(id(step))
    return True


@cython.ccall
def _capture_census_8616(
    scope: NearCallJumpScope8616,
) -> object:
    """Capture all theorem projections against one detached caller graph.

    The single pre-callback capture supplies every staged step's
    snapshot; any theorem missing a complete projection refuses the whole
    census before any native callback runs.
    """
    shared: object
    snapshot: object
    step: object
    shared = _shared_caller_graph_8616(scope.artifact)
    if shared is None:
        return None
    snapshots: list[_DetachedCallerFacts8616] = []
    for step in scope.preservations:
        if step.theorem is None:
            return None
        snapshot = _capture_caller_facts_8616(step.theorem, shared_graph=shared)
        if snapshot is None:
            return None
        snapshots.append(snapshot)
    return tuple(snapshots)


def _caller_census_unchanged_8616(
    scope: NearCallJumpScope8616,
    snapshots: object,
    records_before: object,
) -> cython.bint:
    """Seal every record against one graph captured after the final callback."""
    shared_after: object
    # State serialization can replay retained entry/view proofs. Finish those
    # callbacks before capturing the caller surface they may have changed.
    if operator.ne(records_before, _dependency_facts_8616(scope)):
        return False
    shared_after = _shared_caller_graph_8616(scope.artifact)
    if shared_after is None:
        return False
    return bool(
        all(
            step.theorem is not None
            and not _stale_caller_facts_8616(
                scope.project, step.theorem, snapshot, shared_fresh=shared_after,
            )
            for step, snapshot in builtins.iter(zip(scope.preservations, snapshots, strict=True))
        )
    )


@dataclasses.dataclass(frozen=True, )
class _NativeCensusFacts8616:
    """Detached native evidence with authorities pinned until final reconciliation."""

    incoming: object
    keys: object
    pinned: object = field(compare=False, repr=False)


@cython.ccall
def _native_census_facts_8616(
    scope: NearCallJumpScope8616,
) -> _NativeCensusFacts8616 | None:
    """Read canonical caller/callee byte keys without importing or proving again.

    These reads bracket all proof callbacks, including the final entry replay.
    A boundary unsupported by the native-key owner refuses; it cannot borrow
    the previously authenticated IR as evidence of unchanged live bytes.
    """
    incoming: object
    native: object
    boundary: object
    step: object
    from .vex_import import build_x86_16_ir_function_artifact

    incoming = _live_call_encoding_8616(scope.project, scope.context.premise)
    if incoming is None:
        return None
    boundaries = [scope.context.boundary]
    helpers: list[object] = []
    for step in scope.preservations:
        if step.callee is None:
            return None
        if _helper_callee_8616(step.callee):
            helpers.append(step.callee)
        else:
            # A closure, universal or scope-proven, is keyed through its body's surface.
            boundaries.append(typing.cast(ScopedCalleeEvidence8616, step.callee).coverage.boundary)
    keys: list[tuple[object, ...]] = []
    pinned: list[object] = []
    for boundary in boundaries:
        native = _native_surface_key_8616(
            scope.project, boundary, build_x86_16_ir_function_artifact,
        )
        if native is None:
            return None
        key, authorities = native
        keys.append(key)
        pinned.extend(authorities)
    # A byte-proven helper is keyed by what the live bytes identify there.
    for retained in helpers:
        helper = typing.cast(CompilerHelperEvidence8616, retained)
        fresh = identify_x86_16_compiler_helper_at_8616(scope.project, helper.addr)
        if fresh is None or operator.ne(fresh, helper):
            return None
        keys.append(("compiler_helper", fresh))
    return _NativeCensusFacts8616(incoming, tuple(keys), tuple(pinned))


@cython.ccall
def _dependency_facts_8616(scope: NearCallJumpScope8616) -> object:
    """Serialize dependencies, including live entry/view proof callbacks."""
    return json.dumps([
        {
            "step": step.to_dict(),
            "identities": (id(step), id(step.theorem), id(step.callee), id(step.obligation)),
            **_callee_dependency_fields_8616(step.callee),
        }
        for step in iter(scope.preservations)
    ], sort_keys=True)


@cython.ccall
def _view_facts_8616(view: object) -> object:
    """Freeze a scoped view's retained facts without revalidating it."""
    retained = typing.cast("ScopedFunctionIRView8616", view)
    return (
        retained.failure, retained.detail, retained.proof is None,
        retained.raw_fact_count, retained.normalized_fact_count,
        retained.classified_fact_count, retained.materialized_count, retained.failure_count,
    )


@cython.ccall
def _callee_dependency_fields_8616(
    callee: object,
) -> dict[str, object]:
    """Serialize the shared callee source, state and closure mutation seal.

    Fresh production and retained consumption freeze the same projections;
    neither may omit a field observed by the other owner. A byte-proven
    helper has no closure: its address and template identity are the seal.
    A closure proven through its own scope seals that scope's structure, the
    view's retained facts and the state solved under it beside its closure's
    facts. The seal reads retained state only: it never replays a proof, so
    sealing a chain costs its size and not the work of revalidating it.
    """
    if _helper_callee_8616(callee):
        helper = typing.cast(CompilerHelperEvidence8616, callee)
        return {
            "callee_source": None,
            "callee_state": None,
            "callee_closure": None,
            "callee_scope": None,
            "callee_helper": (
                helper.addr, helper.name, helper.kind.value,
                helper.pattern_name, helper.matched_bytes,
            ),
        }
    scoped: object
    step_ids: list[cython.longlong] = []
    scoped = None
    if _scoped_callee_8616(callee):
        scoped = typing.cast(ScopedCalleeEvidence8616, callee)
        for step in scoped.pipeline.scope.preservations:
            step_ids.append(id(step))
    body = scoped.closure if scoped is not None else callee
    return {
        "callee_source": None if body is None else canonical_source_graph_8616(
            body.coverage.artifact.function_addr,
            body.coverage.artifact.blocks,
        ),
        "callee_state": None if body is None else body.state.to_dict(with_entry=scoped is None),
        "callee_closure": None if body is None else (
            id(body.coverage), id(body.state),
            body.failure, body.callsite_addrs,
            body.return_block_addrs, body.raw_fact_count,
            body.normalized_fact_count, body.classified_fact_count,
            body.materialized_count, body.failure_count,
        ),
        "callee_scope": None if scoped is None else (
            id(scoped.pipeline), id(scoped.pipeline.scope), id(scoped.state),
            id(scoped.pipeline.view), scoped.state.to_dict(with_entry=False),
            # The entry is sealed by its structure and the view's retained
            # facts, never by a report that replays the callee's chain.
            scoped.pipeline.scope.to_dict(),
            _view_facts_8616(scoped.pipeline.view),
            tuple(step_ids),
        ),
        "callee_helper": None,
    }
