# cython: language_level=3, infer_types=True
"""Produce private conditional IR from one indexed native near-CALL entry.

Layer: IR.
Responsibility: compose existing native entry, target, preservation and scoped
view proofs into a typed pipeline input. Installed or scoped sources supply lookup
facts only; no boot reachability, universal registry publication, whole-function
validation or callee termination is inferred.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""
from __future__ import annotations

import dataclasses
from enum import StrEnum
from typing import Protocol, cast

import cython

from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsite8616,
    DecodedDirectCallsiteIndex8616,
    DirectCallTargetResolver8616,
    decoded_callsite_index_for_boundary_8616,
    registered_decoded_callsite_index_8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616
from inertia.frontend.x86_16.frontend_near_return_continuation import prove_near_call_frame_premise_8616
from inertia.frontend.x86_16.near_call_entry_context import (
    NativeNearCallEntry8616,
    NativeNearCallEntryRefusal8616,
    bind_native_near_call_entry_8616,
)
from inertia.semantics.direct_near_call_target_binding import DirectNearCallCoordinates8616

from .direct_evidence_deadline import direct_evidence_deadline_expired_8616
from .entry_domain_call_preservation import (
    Real16InvocationSource8616,
    _decoded_entry_for_callsite_8616,
    _decoded_instruction_map_8616,
    _exact_boundary_for_8616,
    _invocation_source_fields_valid_8616,
    _premise_target_resolver_8616,
    _scoped_invocation_source_8616,
)
from .native_import_surface_cache import native_import_request_8616
from .near_call_census import (
    NearCallCensusRefusal8616,
    _CensusCall8616,
    prove_near_call_preservation_census_8616,
)
from .near_call_jump_scope import NearCallJumpScope8616
from .near_call_preservation import (
    ConditionalNearCallPreservationFailure8616,
    ConditionalNearCallPreservationStats8616,
    ScopedCalleeEvidence8616,
    _resolution_scope_8616,
)
from .scoped_function_ir_view import ScopedFunctionIRView8616
from .segment_call_preservation import segment_call_dependency_traversal_scope_8616
from .segment_effect_closure import (
    SegmentEffectClosureResult8616,
    closure_failure_detail_8616,
)
from .vex_import import (
    RawIRFunctionImportBundle8616,
    prove_scoped_x86_16_ir_function_view_8616,
    raw_x86_16_function_bundle_8616,
    raw_x86_16_import_bundle_for_artifact_8616,
)


class NearCallEntryPipelineStatus8616(StrEnum):
    """Conditional pipeline availability, never universal function acceptance."""

    CONDITIONAL = "conditional"
    REFUSED = "refused"


class NearCallEntryPipelineFailure8616(StrEnum):
    """Typed earliest non-result from the bounded native composition."""

    SOURCE_MISSING = "source_missing"
    BOUNDARY_FOREIGN = "boundary_foreign"
    ENTRY_MISSING = "entry_missing"
    # A closed index lists each retained row object once.
    ENTRY_AMBIGUOUS = "entry_ambiguous"
    ENTRY_UNPROVED = "entry_unproved"
    RAW_SOURCE_CHANGED = "raw_source_changed"
    CALL_CENSUS_UNPROVED = "call_census_unproved"
    CALL_PRESERVATION_UNPROVED = "call_preservation_unproved"
    VIEW_UNPROVED = "view_unproved"
    SOURCE_CHANGED = "source_changed"
    BUDGET_EXPIRED = "budget_expired"
    # The callee is already being proven on this request's chain.
    CALLEE_IN_FLIGHT = "callee_in_flight"
    # The callee's segment state could not be solved under its own scope.
    CALLEE_STATE_UNSOLVED = "callee_state_unsolved"
    # A callee the universal route left without a usable closure has no
    # exact boundary, an incomplete scoped coverage, or no complete closure.
    CALLEE_UNRESOLVED = "callee_unresolved"
    CALLEE_COVERAGE_INCOMPLETE = "callee_coverage_incomplete"
    CALLEE_INCOMPLETE = "callee_incomplete"


class _SourceHolder8616(Protocol):
    """Existing optional installed-source slot on third-party angr projects."""

    _inertia_real16_invocation_source_8616: Real16InvocationSource8616 | None


@cython.ccall
def _current_lookup_source_8616(project: object) -> Real16InvocationSource8616 | None:
    """Read installed authority first, then authenticated local caller evidence.

    Reuse the premise owner's scoped lookup without starting a new inventory.
    Recheck this choice on every use so replacement or revocation invalidates
    the private view. Never publish scoped evidence to the project-wide slot.
    """
    source: object
    try:
        source = cast(_SourceHolder8616, project)._inertia_real16_invocation_source_8616
    except AttributeError:
        source = None
    if source is None:
        return _scoped_invocation_source_8616(project)
    if type(source) is not Real16InvocationSource8616:
        raise TypeError("installed invocation source must be typed")
    if not _invocation_source_fields_valid_8616(source):
        raise TypeError("installed invocation source fields are malformed")
    return source


def _rows_for_target_8616(
    index: DecodedDirectCallsiteIndex8616, target: cython.longlong,
) -> tuple[DecodedDirectCallsite8616, ...]:
    """Select the rows whose CALL bytes enter exactly ``target``.

    A callee is entered where its callers' bytes land, never at a lookup
    alias, so the rows are read by encoded destination. A row that the index
    stores under a padding-skipped label is still a row for the address it
    encodes.
    """
    return index.for_encoded_target(target)


def _incoming_rows_8616(
    source: Real16InvocationSource8616, target: cython.longlong,
) -> tuple[DecodedDirectCallsite8616, ...]:
    """Select, from a lookup source, the rows whose CALL bytes enter ``target``."""
    return _rows_for_target_8616(source.callsite_index, target)


def _named_rows_8616(
    rows: tuple[DecodedDirectCallsite8616, ...], callsite_addr: cython.longlong,
) -> tuple[DecodedDirectCallsite8616, ...]:
    """Return the rows of one exact CALL, in their stored order."""
    return tuple(row for row in rows if row.callsite_addr == callsite_addr)


def _repeated_row_8616(rows: tuple[DecodedDirectCallsite8616, ...]) -> cython.bint:
    """Return whether a closed index lists one retained row object twice."""
    for position in range(len(rows)):
        for later in rows[position + 1:]:
            if later is rows[position]:
                return True
    return False


def _chosen_incoming_current_8616(
    rows: tuple[DecodedDirectCallsite8616, ...], incoming: DecodedDirectCallsite8616,
) -> cython.bint:
    """Return whether the bound row is still an incoming row of the current index.

    The entry contract is conditional on one exact callsite. Another caller
    is another such contract and does not revoke this one; a lost or replaced
    bound row does.
    """
    for row in rows:
        if row is incoming:
            return True
    return False


@dataclasses.dataclass(frozen=True, )
class CallerCallAuthority8616:
    """The one caller CALL a callee's near-call entry was bound through.

    The CALL's row is read from the caller boundary's retained callsite
    census — the canonical inventory of that caller's decoded CALLs — and no
    installed lookup source takes part. The entry stays current only while
    that census is still retained and still lists the row.
    """

    caller_boundary: ExactFunctionRangeBoundary8616
    callsite_addr: cython.longlong


@dataclasses.dataclass(frozen=True, )
class NativeNearCallPipeline8616:
    """Private raw input and conditional view for one exact native incoming edge.

    ``source`` names the installed or scoped lookup authority the entry was
    bound through. A caller-bound entry has none: its authority is
    ``caller_call``, one exact CALL in a caller's retained census.
    """

    source: Real16InvocationSource8616 | None
    bundle: RawIRFunctionImportBundle8616
    scope: NearCallJumpScope8616
    view: ScopedFunctionIRView8616
    incoming: DecodedDirectCallsite8616
    caller_call: CallerCallAuthority8616 | None = None

    @property
    def premise(self) -> NearCallEntryPipelineStatus8616:
        """Expose the typed conditional discriminator for pipeline diagnostics."""
        return NearCallEntryPipelineStatus8616.CONDITIONAL

    def authenticates(self, project: object) -> cython.bint:
        """Reconsume current lookup membership and native conditional view."""
        if not self._source_current(project):
            return False
        if (self.view.source_artifact is not self.bundle.artifact
                or self.scope.artifact is not self.bundle.artifact
                or self.view.near_call_scope is not self.scope
                or not self.view.complete_for(self.scope)):
            return False
        return self._source_current(project)

    def _source_current(self, project: object) -> cython.bint:
        """Check lookup authority, index identity and the chosen row again."""
        installed: object
        if self.caller_call is not None:
            return self._caller_call_current(project)
        installed = _current_lookup_source_8616(project)
        if (installed is None or installed is not self.source
                or self.scope.project is not project
                or installed.callsite_index is not self.scope.context.callsite_index):
            return False
        rows = _incoming_rows_8616(self.source, self.bundle.artifact.function_addr)
        return _chosen_incoming_current_8616(rows, self.incoming)

    def _caller_call_current(self, project: object) -> cython.bint:
        """Check the caller's retained census, its index identity and the CALL row again."""
        authority = self.caller_call
        if authority is None:
            raise ValueError("a caller-bound entry requires its caller CALL")
        boundary = authority.caller_boundary
        if boundary.project is not project or self.scope.project is not project:
            return False
        record = registered_decoded_callsite_index_8616(project, boundary.addr)
        if record is None or record.index is not self.scope.context.callsite_index:
            return False
        return bool(
            authority.callsite_addr == self.incoming.callsite_addr
            and _chosen_incoming_current_8616(
                _rows_for_target_8616(record.index, self.bundle.artifact.function_addr),
                self.incoming,
            )
        )


@dataclasses.dataclass(frozen=True, )
class NearCallEntryPipelineResult8616:
    """Closed typed result of attempting one private conditional input."""

    status: NearCallEntryPipelineStatus8616
    failure: NearCallEntryPipelineFailure8616 | None
    entry: NativeNearCallPipeline8616 | None
    stats: ConditionalNearCallPreservationStats8616
    entry_refusal: NativeNearCallEntryRefusal8616 | None = None

    preservation_failure: ConditionalNearCallPreservationFailure8616 | None = None
    refused_function_addr: int | None = None
    preservation_refusal: NearCallCensusRefusal8616 | None = None
    #: The callee owner's text when its state could not be solved.
    detail: str | None = None
    #: When this refusal is a callee's own CALL whose callee refused in turn,
    #: that deeper preparation's typed result.
    callee_entry_refusal: NearCallEntryPipelineResult8616 | None = None

    def to_dict(self) -> dict[str, object]:
        """Report preparation only; no emitted-C or boot-proof claim."""
        return {
            "status": self.status.value,
            "failure": None if self.failure is None else self.failure.value,
            "conditional_only": True,
            "function_addr": self.refused_function_addr if self.entry is None else self.entry.bundle.artifact.function_addr,
            **({} if self.preservation_failure is None else {"preservation_failure": self.preservation_failure.value}),
            **({} if self.preservation_refusal is None else {"preservation_refusal": self.preservation_refusal.to_dict()}),
            **({} if self.entry_refusal is None else {"entry_refusal": self.entry_refusal.to_dict()}),
            **({} if self.detail is None else {"detail": self.detail}),
            **({} if self.callee_entry_refusal is None else {"callee_entry_refusal": self.callee_entry_refusal.to_dict()}),
            "stats": self.stats.to_dict(),
        }


@cython.ccall
def _refused_8616(
    failure: (
        NearCallEntryPipelineFailure8616
        | ConditionalNearCallPreservationFailure8616
        | NearCallCensusRefusal8616
    ),
    entry_refusal: NativeNearCallEntryRefusal8616 | None = None,
    *,
    function_addr: int | None = None,
    detail: str | None = None,
) -> NearCallEntryPipelineResult8616:
    """Close one failed preparation without publishing partial authority.

    A census refusal keeps its CALL and the owners' typed causes.
    """
    cause = None
    refusal = None
    if isinstance(failure, ConditionalNearCallPreservationFailure8616):
        cause = failure
        failure = NearCallEntryPipelineFailure8616.CALL_PRESERVATION_UNPROVED
    elif isinstance(failure, NearCallCensusRefusal8616):
        refusal = failure
        cause = refusal.failure
        failure = NearCallEntryPipelineFailure8616.CALL_PRESERVATION_UNPROVED
    return NearCallEntryPipelineResult8616(
        NearCallEntryPipelineStatus8616.REFUSED, failure, None,
        ConditionalNearCallPreservationStats8616(1, 1, 1, 0, 1),
        entry_refusal, cause, function_addr, refusal, detail,
        None if refusal is None else refusal.callee_entry_refusal,
    )


@cython.ccall
def _call_steps_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616,
    bundle: RawIRFunctionImportBundle8616, context: NativeNearCallEntry8616,
    resolver: DirectCallTargetResolver8616,
) -> object:
    """Prove all raw CALLs using exact native indexed word-E8 coordinates."""
    coordinates: object
    row: object
    block: object
    instruction: object
    indexed = decoded_callsite_index_for_boundary_8616(
        project, boundary, direct_target_resolver=resolver,
    )
    decoded = _decoded_instruction_map_8616(boundary)
    census: list[_CensusCall8616] = []
    with _resolution_scope_8616(project, resolver, None) as resolution:
        for block in bundle.artifact.blocks:
            for instruction in block.instrs:
                if instruction.op != "CALL":
                    continue
                if direct_evidence_deadline_expired_8616(project):
                    return NearCallEntryPipelineFailure8616.BUDGET_EXPIRED
                if type(instruction.addr) is not int:
                    return NearCallEntryPipelineFailure8616.CALL_CENSUS_UNPROVED
                row = _decoded_entry_for_callsite_8616(
                    indexed.index, boundary, decoded, instruction.addr, resolver,
                )
                coordinates = None if row is None else row.bound_near_coordinates(boundary)
                if coordinates is None:
                    return NearCallEntryPipelineFailure8616.CALL_CENSUS_UNPROVED
                census.append(_CensusCall8616(
                    block, instruction,
                    DirectNearCallCoordinates8616(instruction.addr, *coordinates),
                ))
        proved = prove_near_call_preservation_census_8616(
            project, tuple(census), artifact=bundle.artifact, context=context,
            direct_target_resolver=resolver, resolution=resolution,
        )
        return proved


@cython.ccall
def _bind_context_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616,
    callsite_index: DecodedDirectCallsiteIndex8616,
    *,
    callsite_addr: int | None = None,
) -> object:
    """Bind the callee entry through the first incoming word CALL that proves.

    A callee with several callers has one conditional entry contract per
    caller. The rows are tried in callsite order and the first that binds is
    retained, so the result stays conditional on that exact callsite. A row
    object listed twice is a malformed index, not a second caller, and
    refuses. Without a proving row the first caller's typed refusal is kept.
    A consumer that names one exact CALL (``callsite_addr``) binds through
    that CALL's row only: a row that cannot prove is that CALL's refusal,
    never another caller's entry, and an index without such a row reports
    ``ENTRY_MISSING``. The rows come from ``callsite_index``: a lookup
    source's, or one caller's retained census.
    """
    context: object
    first_refusal: object
    premise: object
    row: object
    rows = _rows_for_target_8616(callsite_index, boundary.addr)
    if not rows:
        return _refused_8616(NearCallEntryPipelineFailure8616.ENTRY_MISSING)
    if _repeated_row_8616(rows):
        return _refused_8616(NearCallEntryPipelineFailure8616.ENTRY_AMBIGUOUS)
    if callsite_addr is not None:
        rows = _named_rows_8616(rows, callsite_addr)
        if not rows:
            return _refused_8616(NearCallEntryPipelineFailure8616.ENTRY_MISSING)
    first_refusal = None
    for row in rows:
        premise = prove_near_call_frame_premise_8616(
            row, callsite_index, boundary.addr,
        )
        if premise is None:
            continue
        context = bind_native_near_call_entry_8616(
            project, boundary, premise, callsite_index=callsite_index,
        )
        if type(context) is NativeNearCallEntry8616:
            return row, context
        if first_refusal is None and isinstance(context, NativeNearCallEntryRefusal8616):
            first_refusal = context
    return _refused_8616(NearCallEntryPipelineFailure8616.ENTRY_UNPROVED, first_refusal)


@cython.ccall
def _entry_callsite_index_8616(
    project: object, caller_call: CallerCallAuthority8616 | None,
    resolver: DirectCallTargetResolver8616,
) -> object:
    """Return the callsite index an entry's incoming rows are read from.

    A caller-bound entry reads them from that caller's retained census; any
    other from the installed or scoped lookup source, or ``None`` when the
    request has none.
    """
    if caller_call is not None:
        return decoded_callsite_index_for_boundary_8616(
            project, caller_call.caller_boundary, direct_target_resolver=resolver,
        ).index
    source = _current_lookup_source_8616(project)
    return None if source is None else source.callsite_index


@cython.ccall
def _prepare_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616,
    bundle: object,
    callsite_addr: int | None = None,
    caller_call: CallerCallAuthority8616 | None = None,
) -> NearCallEntryPipelineResult8616:
    """Compose exact native owners within the caller's existing request budget.

    ``caller_call`` binds the entry through one caller CALL read from that
    caller's retained census instead of the lookup source.
    """
    if caller_call is not None and caller_call.caller_boundary.project is not project:
        return _refused_8616(
            NearCallEntryPipelineFailure8616.BOUNDARY_FOREIGN, function_addr=boundary.addr,
        )
    if boundary.project is not project:
        return _refused_8616(
            NearCallEntryPipelineFailure8616.BOUNDARY_FOREIGN, function_addr=boundary.addr,
        )
    if direct_evidence_deadline_expired_8616(project):
        return _refused_8616(
            NearCallEntryPipelineFailure8616.BUDGET_EXPIRED, function_addr=boundary.addr,
        )
    resolver = cast(DirectCallTargetResolver8616, _premise_target_resolver_8616(project))
    index = _entry_callsite_index_8616(project, caller_call, resolver)
    if index is None:
        return _refused_8616(NearCallEntryPipelineFailure8616.SOURCE_MISSING)
    bound = _bind_context_8616(
        project, boundary, cast(DecodedDirectCallsiteIndex8616, index), callsite_addr=callsite_addr,
    )
    if isinstance(bound, NearCallEntryPipelineResult8616):
        return bound
    incoming, context = bound
    return _compose_entry_8616(
        project, boundary, bundle, resolver, incoming, context, caller_call,
    )


@cython.ccall
def _compose_entry_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616, bundle: object,
    resolver: DirectCallTargetResolver8616, incoming: DecodedDirectCallsite8616,
    context: NativeNearCallEntry8616, caller_call: CallerCallAuthority8616 | None,
) -> NearCallEntryPipelineResult8616:
    """Prove the bound entry's CALL census, scope and view, then close the result."""
    current: object
    source: object
    current = (raw_x86_16_function_bundle_8616(project, boundary) if bundle is None
               else raw_x86_16_import_bundle_for_artifact_8616(project, boundary, bundle.artifact))
    if current is None:
        return _refused_8616(
            NearCallEntryPipelineFailure8616.RAW_SOURCE_CHANGED, function_addr=boundary.addr,
        )
    steps = _call_steps_8616(project, boundary, current, context, resolver)
    if isinstance(steps, (
        NearCallEntryPipelineFailure8616,
        ConditionalNearCallPreservationFailure8616,
        NearCallCensusRefusal8616,
    )):
        return _refused_8616(steps, function_addr=current.artifact.function_addr)
    scope = NearCallJumpScope8616(project, current.artifact, context, resolver, steps)
    view = prove_scoped_x86_16_ir_function_view_8616(project, current, boundary, near_call_scope=scope)
    if view.failure is not None:
        # The view's own typed refusal is the cause: name it, never a bare label.
        return _refused_8616(
            NearCallEntryPipelineFailure8616.VIEW_UNPROVED, function_addr=boundary.addr,
            detail=f"{view.failure.value}: {view.detail}",
        )
    source = None if caller_call is not None else _current_lookup_source_8616(project)
    entry = NativeNearCallPipeline8616(
        cast(Real16InvocationSource8616, source), current, scope, view, incoming, caller_call,
    )
    if not entry._source_current(project):
        return _refused_8616(
            NearCallEntryPipelineFailure8616.SOURCE_CHANGED, function_addr=boundary.addr,
        )
    if direct_evidence_deadline_expired_8616(project):
        return _refused_8616(
            NearCallEntryPipelineFailure8616.BUDGET_EXPIRED, function_addr=boundary.addr,
        )
    return NearCallEntryPipelineResult8616(
        NearCallEntryPipelineStatus8616.CONDITIONAL, None, entry,
        ConditionalNearCallPreservationStats8616(1, 1, 1, 1, 0),
    )


@cython.ccall
def prepare_near_call_entry_pipeline_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616, *,
    bundle: RawIRFunctionImportBundle8616 | None = None,
    callsite_addr: int | None = None,
) -> NearCallEntryPipelineResult8616:
    """Prepare one private input from an authenticated index without requesting a new inventory.

    At least one indexed incoming near CALL is required. A callee with
    several callers binds through the first row that proves, in callsite
    order, and the result stays conditional on that exact callsite; a
    consumer naming one exact CALL with ``callsite_addr`` binds through that
    CALL's row only.
    Every outgoing CALL must close through the existing conditional target and
    universal-callee preservation owners. The supplied raw artifact identity is
    retained after native rebind. No result is registered or attached to codegen.
    """
    if not isinstance(boundary, ExactFunctionRangeBoundary8616):
        raise TypeError("near-call pipeline requires an exact native boundary")
    with native_import_request_8616(), segment_call_dependency_traversal_scope_8616():
        return _prepare_8616(project, boundary, bundle, callsite_addr)


@cython.ccall
def prepare_callee_entry_pipeline_8616(
    project: object, callee_boundary: ExactFunctionRangeBoundary8616, *,
    caller_boundary: ExactFunctionRangeBoundary8616, callsite_addr: cython.longlong,
    bundle: RawIRFunctionImportBundle8616 | None = None,
) -> NearCallEntryPipelineResult8616:
    """Prepare one callee's conditional entry bound through one caller's CALL.

    The incoming row is that CALL's row in the caller's retained callsite
    census, so the callee's entry contract is conditional on that exact
    CALL; no installed lookup source takes part. Every CALL in the callee
    must close like any other entry's, under the request's existing budget.
    A callee that is its own caller is already in flight on this chain.
    A supplied ``bundle`` keeps its raw artifact identity after native
    rebind, as for any other entry.
    """
    if not isinstance(callee_boundary, ExactFunctionRangeBoundary8616):
        raise TypeError("near-call pipeline requires an exact native boundary")
    if not isinstance(caller_boundary, ExactFunctionRangeBoundary8616):
        raise TypeError("near-call pipeline requires an exact native caller boundary")
    if callee_boundary.addr == caller_boundary.addr:
        return _refused_8616(
            NearCallEntryPipelineFailure8616.CALLEE_IN_FLIGHT,
            function_addr=callee_boundary.addr,
        )
    with native_import_request_8616(), segment_call_dependency_traversal_scope_8616():
        return _prepare_8616(
            project, callee_boundary, bundle, callsite_addr,
            CallerCallAuthority8616(caller_boundary, callsite_addr),
        )


@cython.ccall
def _close_scoped_callee_8616(
    project: object, result: NearCallEntryPipelineResult8616,
    closure: SegmentEffectClosureResult8616 | None,
) -> object:
    """Solve the callee's state under its entry and close the scoped evidence.

    ``closure`` is the callee's universal closure when it has a complete one.
    ``None`` takes the coverage and the return exits from the scoped owners:
    the boundary projection under the callee's own view and scope. The state
    owner signals a stale or changed binding with ``ValueError``; that
    refusal keeps the owner's text as its ``detail``.
    """
    from .ir_boundary_cfg import (
        IRBoundaryCoverageResult8616,
        consume_scoped_ir_boundary_projection_8616,
    )
    from .segment_effect_closure import prove_segment_effect_closure_8616
    from .segment_state import build_x86_16_segment_state_artifact

    entry = result.entry
    if entry is None:
        return result
    function_addr = entry.bundle.artifact.function_addr
    coverage: object = None
    if closure is None:
        consumed = consume_scoped_ir_boundary_projection_8616(
            project, entry.scope.context.boundary, entry.bundle.artifact, entry.view, entry.scope,
        )
        if consumed.coverage.failure is not None:
            return _refused_8616(
                NearCallEntryPipelineFailure8616.CALLEE_COVERAGE_INCOMPLETE,
                function_addr=function_addr, detail=consumed.coverage.failure.value,
            )
        coverage = consumed.coverage
    try:
        state = build_x86_16_segment_state_artifact(
            entry.bundle.artifact, near_call_scope=entry.scope, scoped_view=entry.view,
        )
    except ValueError as error:
        return _refused_8616(
            NearCallEntryPipelineFailure8616.CALLEE_STATE_UNSOLVED,
            function_addr=function_addr, detail=str(error),
        )
    if closure is None:
        closure = prove_segment_effect_closure_8616(
            cast(IRBoundaryCoverageResult8616, coverage), state,
        )
        if not closure.complete:
            return _refused_8616(
                NearCallEntryPipelineFailure8616.CALLEE_INCOMPLETE,
                function_addr=function_addr,
                detail=closure_failure_detail_8616(closure),
            )
    return ScopedCalleeEvidence8616(entry, closure, state)


@cython.ccall
def prepare_scoped_callee_evidence_8616(
    project: object, closure: SegmentEffectClosureResult8616, *,
    caller_boundary: ExactFunctionRangeBoundary8616, callsite_addr: cython.longlong,
) -> object:
    """Prove one closure callee through its own near-call scope, then solve its state.

    Returns ``ScopedCalleeEvidence8616`` — the closure, the callee's
    conditional entry and the segment state solved under its scope and view
    — or the preparation's typed refusal. The entry keeps the closure's own
    raw artifact identity, so the coverage, the scope and the solved state
    all name one body.
    """
    artifact = closure.coverage.artifact
    bundle = raw_x86_16_import_bundle_for_artifact_8616(
        project, closure.coverage.boundary, artifact,
    )
    if bundle is None:
        return _refused_8616(
            NearCallEntryPipelineFailure8616.RAW_SOURCE_CHANGED,
            function_addr=artifact.function_addr,
        )
    result = prepare_callee_entry_pipeline_8616(
        project, closure.coverage.boundary,
        caller_boundary=caller_boundary, callsite_addr=callsite_addr, bundle=bundle,
    )
    return _close_scoped_callee_8616(project, result, closure)


@cython.ccall
def prepare_pending_callee_evidence_8616(
    project: object, callee_addr: cython.longlong, *,
    caller_boundary: ExactFunctionRangeBoundary8616, callsite_addr: cython.longlong,
) -> object:
    """Prove a callee the universal route left without a usable closure through its own scope.

    The callee's exact boundary and raw bundle are the ones the entry
    pipeline takes for any function; its coverage and return exits come from
    the scoped owners under its own view and scope. Returns
    ``ScopedCalleeEvidence8616`` or the preparation's typed refusal.
    """
    boundary = _exact_boundary_for_8616(project, callee_addr)
    if boundary is None:
        return _refused_8616(
            NearCallEntryPipelineFailure8616.CALLEE_UNRESOLVED, function_addr=callee_addr,
        )
    result = prepare_callee_entry_pipeline_8616(
        project, boundary, caller_boundary=caller_boundary, callsite_addr=callsite_addr,
    )
    return _close_scoped_callee_8616(project, result, None)
