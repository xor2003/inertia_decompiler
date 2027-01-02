# cython: language_level=3, infer_types=True
"""Layer: IR.
Responsibility: consume explicit entry premises at initial pipeline attachment.

The project intake remains the only declaration registry. Codegen retains the
identical raw surface and consumed scope; conditional bodies are never published.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
import os
import typing
from dataclasses import field
from enum import Enum
from functools import partial
from typing import TYPE_CHECKING, Protocol, cast

import cython

from inertia.frontend.x86_16.declared_function_entry import DeclaredFunctionEntryAdmission8616
from inertia.frontend.x86_16.frontend_direct_callsite_index import DecodedDirectCallsite8616
from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616
from inertia.pipeline.errors import PipelineHardError

from .declared_selector_call_preservation import collect_declared_selector_call_preservations_8616
from .declared_selector_invariant import (
    DeclaredSegmentInvariant,
    InvariantStatus,
    Obligation,
    ObligationKind,
    prove_declared_selector_invariant_8616,
)
from .entry_domain_call_preservation import (
    EntryDomainCallPreservation8616,
    Real16InvocationSource8616,
    _function_entry_for_head_8616,
)
from .native_import_surface_cache import native_import_request_8616
from .near_call_entry_pipeline import NativeNearCallPipeline8616, NearCallEntryPipelineResult8616
from .real16_invocation_domain import (
    DeclaredFunctionEntryLink8616,
    Real16InvocationDomain8616,
    prove_fresh_real16_declared_function_entry_domain_8616,
    real16_native_census_import_8616,
)
from .scoped_function_ir_view import ScopedFunctionCFGProjection8616, ScopedFunctionIRView8616
from .scoped_indirect_target_view import ScopedIndirectTargetView8616
from .segment_call_preservation import (
    declared_entry_dependency_traversal_scope_8616,
    segment_call_dependency_traversal_scope_8616,
)
from .segment_state import apply_x86_16_segment_state_artifact

if not TYPE_CHECKING:
    RawIRFunctionImportBundle8616 = typing.TypeVar("RawIRFunctionImportBundle8616")
_BootSurface8616 = typing.TypeVar("_BootSurface8616")

if TYPE_CHECKING:
    from .vex_import import RawIRFunctionImportBundle8616


class DeclaredEntryPremise8616(Enum):
    """Premise status of a consumed declared entry input.

    ``PROVEN_CONDITIONAL`` marks the proven scoped record;
    ``UNKNOWN_REFUSE`` marks a valid declaration whose entry-domain proof
    could not produce a scope — the authenticated raw graph is retained and
    consumed through the ordinary unscoped branches, with no premise
    authority inferred or published.
    """

    PROVEN_CONDITIONAL = "proven_conditional"
    UNKNOWN_REFUSE = "unknown_refuse"


@dataclasses.dataclass(frozen=True)
class GuardedBootEntry8616:
    """One private invocation-bound input from a proved boot CALL and callee RET."""

    source: Real16InvocationSource8616
    incoming: DecodedDirectCallsite8616
    bundle: RawIRFunctionImportBundle8616
    scope: Real16InvocationDomain8616
    view: ScopedFunctionIRView8616
    premise: DeclaredEntryPremise8616 = field(default=DeclaredEntryPremise8616.PROVEN_CONDITIONAL, init=False)

    def source_current(self, project: object) -> bool:
        """Keep this input tied to the installed source and sole incoming native edge."""
        from .entry_domain_call_preservation import _invocation_premise_source_8616
        from .guarded_boot_view import _boot_edge
        from .real16_invocation_domain import Real16CallChainLink8616

        link = self.scope.chain
        return (
            self.scope.project is project and self.view.invocation_scope is self.scope
            and self.view.source_artifact is self.bundle.artifact
            and self.source is _invocation_premise_source_8616(project)
            and self.incoming is _boot_edge(self.source, self.bundle.artifact.function_addr)
            and type(link) is Real16CallChainLink8616
            and link.callee_artifact is self.bundle.artifact and link.callee_boundary is self.view.boundary
            and link.callsite.callsite_addr == self.incoming.callsite_addr
            and link.callsite.caller_start == self.incoming.caller_start
            and link.callsite.target_addr == self.incoming.target_addr
        )

    def project_cfg(self, project: object) -> ScopedFunctionCFGProjection8616:
        """Authenticate source identity and all targets before a bounded CFG consumption."""
        from .entry_projection_mode import entry_projection_mode_for_scope_8616
        from .guarded_boot_view import GuardedBootStatus, _classify_projection

        if self.source_current(project):
            with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616():
                mode = entry_projection_mode_for_scope_8616(self.scope)
                cfg = self.view.cfg_projection_for(self.scope, mode=mode)
                if cfg is not None:
                    result = _classify_projection(self.scope, self.view, cfg)
                    if result.status is GuardedBootStatus.APPLIED and self.source_current(project):
                        return cfg
        raise PipelineHardError("guarded entry projection changed", layer="ir",
                                function_addr=self.bundle.artifact.function_addr)


@dataclasses.dataclass(frozen=True, )
class DeclaredEntryPipeline8616:
    """One codegen's source-bound, explicitly conditional initial IR input."""

    source: Real16InvocationSource8616
    admission: DeclaredFunctionEntryAdmission8616
    bundle: RawIRFunctionImportBundle8616
    scope: Real16InvocationDomain8616
    #: The ordinary scoped CFG view, or the indirect-target view when the
    #: entry's own conditional dispatch edge closed the native surface.
    view: ScopedFunctionIRView8616 | ScopedIndirectTargetView8616
    selector_scope: DeclaredSegmentInvariant | None = None
    premise: DeclaredEntryPremise8616 = field(
        default=DeclaredEntryPremise8616.PROVEN_CONDITIONAL, init=False
    )


@dataclasses.dataclass(frozen=True, )
class UnprovedDeclaredEntry8616:
    """Authenticated raw declared input whose entry premise is unproved.

    ``bundle`` anchors the identical authenticated raw artifact — every
    original block, instruction, CALL identity, and typed refusal — and
    ``view`` is the scoped-view proof's own typed refusal record, kept as
    visible non-proof diagnostic. Nothing here mints a scope, publishes the
    artifact, or claims completeness: consumers dispatch to the existing
    ordinary unscoped branches.
    """

    source: Real16InvocationSource8616
    admission: DeclaredFunctionEntryAdmission8616
    bundle: RawIRFunctionImportBundle8616
    view: ScopedFunctionIRView8616
    selector_scope: DeclaredSegmentInvariant | None = None
    call_preservations: tuple[EntryDomainCallPreservation8616, ...] = ()
    premise: DeclaredEntryPremise8616 = field(
        default=DeclaredEntryPremise8616.UNKNOWN_REFUSE, init=False
    )


@dataclasses.dataclass(frozen=True)
class DeclaredSelectorWork8616:
    """Diagnostic counters and intermediate callsites, with no proof authority."""

    work_units: int
    shared_work_units: int
    scoped_callsites: tuple[int, ...]


def _selector_work_8616(scope: DeclaredSegmentInvariant) -> DeclaredSelectorWork8616:
    """Keep coordinates only, so diagnostics do not pin the producer's call graph."""
    return DeclaredSelectorWork8616(
        scope.work_units, scope.shared_work_units,
        tuple(record.callsite_addr for record in scope.scoped_call_preservations),
    )


def _selector_details_8616(
    obligations: tuple[dict[str, object], ...], work: DeclaredSelectorWork8616 | None,
    exhausted: int | None = None,
) -> dict[str, object]:
    """Keep selector exhaustion distinct from rejected caller preservation records."""
    kinds = (ObligationKind.BUDGET_EXCEEDED.value, ObligationKind.DEADLINE_EXCEEDED.value)
    deadline: dict[str, object] = {
        "selector_budget_obligations": [row["kind"] for row in obligations if row["kind"] in kinds],
    }
    if exhausted is not None:
        deadline["call_budget_exhausted"] = exhausted
    details: dict[str, object] = {"obligations": [dict(row) for row in obligations], "deadline": deadline}
    if work is not None:
        deadline.update(work_units=work.work_units, shared_work_units=work.shared_work_units)
        details["selector_scoped_callsites"] = work.scoped_callsites
    return details


@dataclasses.dataclass(frozen=True, )
class DeclaredEntryNonProof8616:
    """Diagnostics of a declared entry whose premise proof produced no scope.

    The unproved input publishes nothing and no stage consumes it as an
    authority. This record only names why no scope exists: the selector
    invariant's status and open obligations, the failures of the collected
    call preservations with their callee identities, the budgets they name,
    and the typed failure of the scoped view. It restores and admits nothing.
    """

    function_addr: cython.longlong
    selector_status: str | None
    selector_obligations: tuple[dict[str, object], ...]
    call_preservation_failures: tuple[dict[str, object], ...]
    view_failure: str | None
    selector_work: DeclaredSelectorWork8616 | None = None

    def to_dict(self) -> dict[str, object]:
        """Project the producer fields that the failure diagnostics contract reads."""
        callees: list[object] = []
        exhausted: cython.longlong = 0
        item: dict[str, object]
        for item in builtins.iter(self.call_preservation_failures):
            callees.append(item["callee"])
            if item["failure"] == "entry_domain_call_budget_exhausted":
                exhausted += 1
        return {
            "selector_status": self.selector_status,
            **_selector_details_8616(self.selector_obligations, self.selector_work, exhausted),
            "call_preservations": [
                dict(item) for item in builtins.iter(self.call_preservation_failures)
            ],
            "callee": callees,
            "view_failure": self.view_failure,
        }


@cython.ccall
def declared_entry_non_proof_from_8616(
    function_addr: cython.longlong, entry: UnprovedDeclaredEntry8616,
) -> DeclaredEntryNonProof8616:
    """Project one unproved declared input into its diagnostic non-proof."""
    failures: list[dict[str, object]] = []
    record: EntryDomainCallPreservation8616
    scope = entry.selector_scope
    for record in builtins.iter(entry.call_preservations):
        if record.failure is None:
            continue
        failures.append({
            "callsite_addr": record.callsite_addr,
            "callee": record.target_addr,
            "failure": record.failure.value,
        })
    return DeclaredEntryNonProof8616(
        function_addr,
        None if scope is None else scope.status.value,
        _selector_obligation_details_8616(scope),
        tuple(failures),
        None if entry.view.failure is None else entry.view.failure.value,
        None if scope is None else _selector_work_8616(scope),
    )


def _selector_obligation_details_8616(
    selector_scope: DeclaredSegmentInvariant | None,
) -> tuple[dict[str, object], ...]:
    """Project the selector invariant's open obligations at their exact native coordinates."""
    if selector_scope is None:
        return ()
    open_obligations = cast(tuple[Obligation, ...], selector_scope.obligations)
    return tuple(
        {
            "kind": obligation.kind.value,
            "function_addr": obligation.function_addr,
            "instruction_addr": obligation.instruction_addr,
            "detail": obligation.detail,
            **({"incoming_cs": obligation.incoming_cs} if obligation.incoming_cs else {}),
        }
        for obligation in builtins.iter(open_obligations)
    )


def retain_declared_entry_non_proof_8616(
    project: object, record: DeclaredEntryNonProof8616,
) -> None:
    """Retain a declared-entry non-proof on the project for diagnostics only.

    The record is process-local typed state. It explains a later refusal of
    the function's IR stage and never stands in for IR evidence; a proven
    pipeline retained for the same address removes it.
    """
    if type(record) is not DeclaredEntryNonProof8616:
        raise TypeError("declared entry non-proof must be typed")
    slot = getattr(project, "_inertia_declared_entry_non_proof_8616", None)
    if type(slot) is not dict:
        slot = {}
        cast(_ProjectIntakeBoundary8616, project)._inertia_declared_entry_non_proof_8616 = slot
    slot[record.function_addr] = record


@cython.ccall
def declared_entry_non_proof_8616(
    project: object, function_addr: cython.longlong,
) -> DeclaredEntryNonProof8616 | None:
    """Return the retained declared-entry non-proof of one function, if any."""
    slot = getattr(project, "_inertia_declared_entry_non_proof_8616", None)
    if type(slot) is not dict:
        return None
    record = slot.get(function_addr)
    return record if type(record) is DeclaredEntryNonProof8616 else None


@cython.ccall
def drop_declared_entry_non_proof_8616(project: object, function_addr: cython.longlong) -> None:
    """Forget the retained non-proof of one function."""
    slot = getattr(project, "_inertia_declared_entry_non_proof_8616", None)
    if type(slot) is dict:
        slot.pop(function_addr, None)


# Union of the canonical retained inputs: proven conditional record or the
# typed non-proof record carrying the identical authenticated raw surface.
DeclaredEntryInput8616 = typing.TypeAliasType("DeclaredEntryInput8616", DeclaredEntryPipeline8616 | UnprovedDeclaredEntry8616 | GuardedBootEntry8616 | NativeNearCallPipeline8616)


class _CodegenEntryBoundary8616(Protocol):
    """Typed optional slot on the third-party codegen object."""

    _inertia_declared_entry_pipeline_8616: DeclaredEntryInput8616


class _ProjectSourceBoundary8616(Protocol):
    """Already installed invocation authority on the third-party project."""

    _inertia_real16_invocation_source_8616: Real16InvocationSource8616 | None


class _ProjectIntakeBoundary8616(Protocol):
    """Process-local retained declared entries on the third-party project.

    The intake holds proven pipelines as IR authorities; the non-proofs hold
    the diagnostics of unproved entries and grant nothing.
    """

    _inertia_declared_entry_intake_8616: dict[cython.longlong, DeclaredEntryPipeline8616]
    _inertia_declared_entry_non_proof_8616: dict[cython.longlong, DeclaredEntryNonProof8616]


class _DeferredDeclarationBoundary8616(Protocol):
    """Optional explicit-entry intake fields at the third-party adapter boundary."""

    function_entries: object

    def validate_installed_source_8616(
        self, project: object, source: Real16InvocationSource8616,
    ) -> cython.bint:
        """Reauthenticate the installed source against the current request."""
        ...

    def install(self, project: object) -> None:
        """Install declaration-first authority without a startup inventory."""
        ...


def _declared_source_8616(project: object, function_addr: cython.longlong) -> Real16InvocationSource8616 | None:
    """Peek installed/declaration-only authority without triggering boot intake."""
    entries: object
    request: object
    source: object
    try:
        source = cast(_ProjectSourceBoundary8616, project)._inertia_real16_invocation_source_8616
    except AttributeError:
        source = None
    if source is not None:
        if type(source) is not Real16InvocationSource8616:
            raise TypeError("installed invocation source must be typed")
        # Dynamic third-party project boundary: the CLI adapter supplies this request.
        request = getattr(project, "_inertia_mz_static_invocation_request_8616", None)
        if (request is not None and source.function_entries
                and not cast(_DeferredDeclarationBoundary8616, request).validate_installed_source_8616(project, source)):
            raise PipelineHardError("installed declared entry authority changed", layer="ir", function_addr=function_addr)
        return source
    # Dynamic boundary: the third-party project may lack a deferred CLI adapter.
    request = getattr(project, "_inertia_mz_static_invocation_request_8616", None)
    # Dynamic boundary: historical third-party adapters may lack declarations.
    entries = getattr(request, "function_entries", ())
    if type(entries) is not tuple or any(type(entry) is not DeclaredFunctionEntryAdmission8616 for entry in iter(entries)):
        raise TypeError("deferred function entries must be typed immutable admissions")
    if not any(operator.eq((entry.spec.entry_segment << 4) + entry.spec.entry_offset, function_addr) for entry in iter(entries)):
        return None
    cast(_DeferredDeclarationBoundary8616, request).install(project)
    try:
        source = cast(_ProjectSourceBoundary8616, project)._inertia_real16_invocation_source_8616
    except AttributeError:
        source = None
    if type(source) is not Real16InvocationSource8616:
        raise PipelineHardError("declared entry intake did not install authority", layer="ir", function_addr=function_addr)
    return source


@cython.ccall
def _retained_input_8616(codegen: object) -> DeclaredEntryInput8616 | None:
    """Read a consumed pipeline input without manufacturing a project premise."""
    try:
        retained = cast(_CodegenEntryBoundary8616, codegen)._inertia_declared_entry_pipeline_8616
    except AttributeError:
        return None
    if type(retained) not in (GuardedBootEntry8616, DeclaredEntryPipeline8616, UnprovedDeclaredEntry8616, NativeNearCallPipeline8616):
        raise TypeError("declared entry pipeline input must be typed")
    if type(retained) is GuardedBootEntry8616 and not retained.source_current(retained.scope.project):
        raise PipelineHardError("retained guarded entry source changed", layer="ir",
                                function_addr=retained.bundle.artifact.function_addr)
    return retained


@cython.ccall
def _retained_native_entry_for_8616(
    project: object, codegen: object, function_addr: cython.longlong,
) -> NativeNearCallPipeline8616 | None:
    """Validate a retained native entry's source membership without proof.

    The deferred-declaration source is revalidated — including the
    request's ``validate_installed_source_8616`` check — the requested
    head must equal the retained raw bundle's root, the retained entry's
    own source-only currency predicate ``_source_current`` must hold
    (membership evidence, never the ``authenticates`` replay), and the
    retained scope/view/bundle identity chain must be exact. ``None``
    means no retained native entry applies — the ordinary full prepare
    route owns every other case; stale or foreign identities are a hard
    error, never a silent fallback. This selector grants no proof
    authority: the canonical full consume stays with the call-Semantics
    consumer.
    """
    retained = _retained_input_8616(codegen)
    if not isinstance(retained, NativeNearCallPipeline8616):
        return None
    source = _declared_source_8616(project, function_addr)
    if not _retained_native_entry_current_8616(
        project, source, function_addr, retained,
    ):
        raise PipelineHardError("consumed native entry changed", layer="ir",
                                function_addr=function_addr)
    return retained


@cython.ccall
def _retained_native_entry_current_8616(
    project: object, source: object, function_addr: cython.longlong,
    retained: NativeNearCallPipeline8616,
) -> cython.bint:
    """Cheap source/identity membership for a retained native entry."""
    return (
        source is not None
        and retained.source is source
        and operator.eq(retained.bundle.artifact.function_addr, function_addr)
        and retained.scope.project is project
        and retained.view.source_artifact is retained.bundle.artifact
        and retained.scope.artifact is retained.bundle.artifact
        and retained.view.near_call_scope is retained.scope
        and retained._source_current(project)
    )


@cython.ccall
def declared_entry_pipeline_requested_8616(project: object, function_addr: cython.longlong) -> cython.bint:
    """Select authenticated declared-entry intake without constructing its proof.

    This is orchestration evidence only: it grants neither a scoped verdict nor
    universal IR authority. Use the same source validation and exact-head lookup
    as preparation so optional universal probes cannot precede scoped intake.
    """
    source: object
    source = _declared_source_8616(project, function_addr)
    return source is not None and _function_entry_for_head_8616(source, function_addr) is not None


@cython.ccall
def prepare_declared_entry_pipeline_8616(
    project: object, codegen: object, function_addr: cython.longlong,
) -> DeclaredEntryInput8616 | None:
    """Resolve an explicit entry before universal IR import or publication."""
    admission: object
    retained: object
    source: object
    source = _declared_source_8616(project, function_addr)
    admission = None if source is None else _function_entry_for_head_8616(source, function_addr)
    retained = _retained_input_8616(codegen)
    if retained is None:
        intake = getattr(project, "_inertia_declared_entry_intake_8616", None)
        if type(intake) is dict:
            retained = intake.get(function_addr)
        if retained is not None:
            # A regenerated codegen receives the project's identical prepared
            # pipeline — the intake retention exists exactly so a fresh codegen
            # keeps the byte-bound raw artifact instead of a re-lifted one.
            retain_declared_entry_pipeline_8616(codegen, retained)
    if retained is not None:
        return _reuse_entry(project, function_addr, source, admission, retained)
    if admission is None or source is None:
        return _prepare_pending_native_entry_8616(project, source, function_addr)
    with native_import_request_8616(), declared_entry_dependency_traversal_scope_8616():
        prepared = _prepare_native_entry_8616(project, source, admission)
    if prepared is not None and os.environ.get("INERTIA_DISABLE_INTAKE_RETENTION") != "1":
        _retain_prepared_intake_8616(project, function_addr, prepared)
    return prepared


def _reuse_entry(
    project: object, function_addr: int, source: Real16InvocationSource8616 | None,
    admission: DeclaredFunctionEntryAdmission8616 | None, retained: DeclaredEntryInput8616,
) -> DeclaredEntryInput8616:
    """Authenticate a retained input under its original source contract."""
    if isinstance(retained, GuardedBootEntry8616):
        if admission is not None or retained.bundle.artifact.function_addr != function_addr:
            raise PipelineHardError("consumed guarded entry changed", layer="ir", function_addr=function_addr)
        retained.project_cfg(project)
        return retained
    if isinstance(retained, NativeNearCallPipeline8616):
        if (operator.ne(retained.bundle.artifact.function_addr, function_addr)
                or not retained.authenticates(project)):
            raise PipelineHardError("consumed native entry changed", layer="ir", function_addr=function_addr)
        return retained
    if retained.source is not source or retained.admission is not admission:
        raise PipelineHardError("consumed function entry declaration changed", layer="ir", function_addr=function_addr)
    _retain_prepared_intake_8616(project, function_addr, retained)
    return retained


def _retain_prepared_intake_8616(
    project: object, function_addr: cython.longlong, entry: DeclaredEntryInput8616,
) -> None:
    """Keep the prepared intake on the project, with the non-proof of an unproved entry.

    A proven pipeline is retained as IR authority and removes the non-proof
    it supersedes. An unproved entry retains only its diagnostic non-proof:
    it names why no scope exists and grants nothing.
    """
    retain_declared_entry_intake_8616(project, function_addr, entry)
    if type(entry) is UnprovedDeclaredEntry8616:
        retain_declared_entry_non_proof_8616(
            project, declared_entry_non_proof_from_8616(function_addr, entry),
        )


def _prepare_pending_native_entry_8616(
    project: object, source: Real16InvocationSource8616 | None, function_addr: cython.longlong,
) -> NativeNearCallPipeline8616 | GuardedBootEntry8616 | None:
    """Use indexed native entry only for unresolved selector-dependent control.

    Already ordinary bodies keep their universal route. Deferred native intake
    is demanded only after a recovered body exposes pending selector control;
    this collects lookup facts, never a startup reachability theorem.
    """
    boundary: object
    recovered: object
    from .entry_domain_call_preservation import _exact_boundary_for_8616, _invocation_premise_source_8616
    from .function_ssa_registry import function_boundary_at_address_8616
    from .near_call_entry_pipeline import _incoming_rows_8616, prepare_near_call_entry_pipeline_8616
    from .vex_import import raw_x86_16_function_bundle_8616
    from .vex_terminal_jump import TerminalJumpRefusalReason8616

    with native_import_request_8616(), segment_call_dependency_traversal_scope_8616():
        if source is None:
            recovered = function_boundary_at_address_8616(project, function_addr)
            if recovered is None:
                return None
            pending = raw_x86_16_function_bundle_8616(project, recovered)
            if not any(evidence.failure is TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED
                       for evidence in builtins.iter(pending.terminal_evidence.values())):
                return None
            source = _invocation_premise_source_8616(project)
        # Lookup aliases cannot establish a native near-call entry contract.
        if source is None or not _incoming_rows_8616(source, function_addr):
            return None
        boundary = _exact_boundary_for_8616(project, function_addr)
        if boundary is None:
            return None
        bundle = raw_x86_16_function_bundle_8616(project, boundary)
        if not any(evidence.failure is TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED
                   for evidence in builtins.iter(bundle.terminal_evidence.values())):
            return None
        if _universal_pending_control_complete_8616(project, bundle, boundary):
            return None
        result = prepare_near_call_entry_pipeline_8616(project, boundary, bundle=bundle)
        if result.entry is None:
            import os as _ne_os

            if _ne_os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
                with open(_ne_os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _ne_f:
                    _ne_f.write("[pass] NE fn=0x%x failure=%s terminals=%s boundary_size=%s rows=%d\n"
                                % (function_addr,
                                   getattr(getattr(result, "failure", None), "value", None),
                                   {hex(k): (str(getattr(v, "failure", None)),
                                             hex(getattr(getattr(v, "decoded", None), "head", 0) or 0),
                                             str(getattr(getattr(v, "decoded", None), "mnemonic", None)))
                                    for k, v in list(bundle.terminal_evidence.items())[:6]},
                                   getattr(boundary, "size", None),
                                   len(tuple(bundle.artifact.blocks))))
        else:
            return result.entry
    return _guarded_after_near_refusal(project, source, boundary, bundle, result)



@cython.ccall
def _universal_pending_control_complete_8616(
    project: object, bundle: RawIRFunctionImportBundle8616,
    boundary: ExactFunctionRangeBoundary8616,
) -> cython.bint:
    """Keep native root-fetch discharge ahead of conditional caller selection.

    Raw selector-dependent terminals are candidates, not evidence that a caller
    premise is necessary. The canonical universal owner checks native encoding,
    reachable control and unchanged entry CS before admitting every candidate.
    Only independently verified call effects may cross the entry gate.
    """
    from .entry_jump_domain import (
        EntryJumpDomainApplicationStatus8616,
        apply_entry_jump_domain_8616,
        collect_pending_terminal_jumps_8616,
        prove_entry_jump_domains_8616,
    )
    from .entry_jump_transport import universal_entry_call_records_8616, universal_window_candidate_count_8616

    pending = collect_pending_terminal_jumps_8616(bundle.terminal_evidence)
    # This gate requires all jumps, unlike partial Clinic conversion.
    if not pending or universal_window_candidate_count_8616(bundle.artifact, pending) != len(pending):
        return False
    records = universal_entry_call_records_8616(project, boundary, bundle.artifact)
    proof = prove_entry_jump_domains_8616(
        bundle.artifact, bundle.terminal_evidence, project=project, call_preservations=records)
    if proof.stats.failure_count or operator.ne(len(proof.admitted), len(pending)):
        return False
    application = apply_entry_jump_domain_8616(bundle.artifact, proof)
    return (application.status is EntryJumpDomainApplicationStatus8616.APPLIED
            and not application.refusals and operator.eq(len(application.applied), len(pending)))


def declared_selector_evidence_8616(selector_scope: DeclaredSegmentInvariant | None) -> dict[str, object]:
    """Explain the selector verdict without promoting internal records to caller evidence."""
    if selector_scope is None:
        return {}
    return _selector_details_8616(
        _selector_obligation_details_8616(selector_scope), _selector_work_8616(selector_scope),
    )


def _scoped_view_refusal_details_8616(view: object, scope: Real16InvocationDomain8616) -> dict[str, object]:
    """Carry the typed refusal surface of whichever scoped view refused the entry."""
    from .scoped_indirect_target_view import ScopedIndirectTargetView8616

    if type(view) is ScopedIndirectTargetView8616:
        return {
            "failure": view.failure,
            "detail": "conditional dispatch edge did not reauthenticate under the consuming entry",
            "indirect_edge": {
                "block_addr": view.discovery.block_addr,
                "instruction_addr": view.discovery.instruction_addr,
                "target": view.discovery.target,
            },
            "materialized_count": view.materialized_count,
            "failure_count": view.failure_count,
        }
    return {
        "failure": view.failure,
        "detail": view.detail,
        "jump_stats": view.proof.stats.to_dict(),
        "jump_refusals": tuple(refusal.to_dict() for refusal in iter(view.proof.refusals)),
        "proof_scope_is_consuming": view.proof.invocation_scope is scope,
        "application_status": None if view.application is None else view.application.status,
        "call_target_status": None if view.application is None else view.application.call_target_status,
        "call_target_stats": (None if view.application is None
                              else view.application.call_target_stats.to_dict()),
    }


def _prepare_native_entry_8616(
    project: object, source: Real16InvocationSource8616, admission: DeclaredFunctionEntryAdmission8616,
) -> DeclaredEntryInput8616:
    """Prove the declared head and scoped raw CFG without traversing startup."""
    artifact: object
    boundary: object
    bundle: object
    scope: object
    selector_scope: object
    from .declared_entry_boundary import declared_entry_boundary_8616
    from .entry_domain_call_preservation import entry_domain_invocation_premise_8616
    from .scoped_indirect_target_view import prove_scoped_indirect_target_view_8616
    from .vex_import import (
        prove_scoped_x86_16_ir_function_view_8616,
        raw_x86_16_import_bundle_for_artifact_8616,
    )

    spec = admission.spec
    if operator.ne((spec.entry_segment << 4) + spec.entry_offset, spec.range_start):
        raise PipelineHardError("initial pipeline requires a declared function-head entry", layer="ir",
                                function_addr=(spec.entry_segment << 4) + spec.entry_offset)
    resolved = declared_entry_boundary_8616(
        project, admission, boot=source.boot, boot_recompute=source.boot_recompute,
    )
    boundary = None if resolved is None else resolved.boundary
    artifact = None if boundary is None else real16_native_census_import_8616(project, boundary)
    if boundary is None or artifact is None:
        raise PipelineHardError("declared entry native surface is incomplete", layer="ir", function_addr=spec.range_start)
    link = DeclaredFunctionEntryLink8616(admission, artifact, boundary)
    selector_scope = None
    records: tuple[EntryDomainCallPreservation8616, ...] = ()
    needs_call_targets = any(
        instruction.op == "CALL" for block in iter(artifact.blocks) for instruction in iter(block.instrs)
    )
    if needs_call_targets or artifact.refusals or any(block.refusals for block in iter(artifact.blocks)):
        # A raw CALL can retain a symbolic CS-relative target without an IR
        # refusal. Request its existing bounded selector authority explicitly;
        # instruction presence alone never admits a target or callee effect.
        # The declared-lane proof collects caller-scoped preservation records
        # for every distinct callee target before induction; each record runs
        # its own entry-domain proof. The function budget is 120s and the
        # downstream structuring/validation stages need most of it, so the
        # invariant gets a bounded share — enough for the per-target record
        # collection (probe callsites are classified by their byte-proven
        # template and never enter the nested-proof loop).
        selector_scope = prove_declared_selector_invariant_8616(
            project, source, link, deadline_seconds=35.0)
        records = (collect_declared_selector_call_preservations_8616(project, selector_scope)
                   if selector_scope.status is InvariantStatus.PROVEN_CONDITIONAL else ())
    scope = prove_fresh_real16_declared_function_entry_domain_8616(
        project, link, spec.range_start,
        boot=source.boot, boot_recompute=source.boot_recompute, declared_services=source.declared_services,
        entry_call_preservations=records,
    )
    bundle = raw_x86_16_import_bundle_for_artifact_8616(project, boundary, artifact)
    if bundle is None:
        raise PipelineHardError("declared entry native surface changed", layer="ir", function_addr=spec.range_start)
    if scope is None:
        # A valid declaration whose optional premise proof produced no scope
        # keeps its authenticated raw graph under a typed non-proof record;
        # the scoped view with no consuming entry carries its own refusal.
        # A forged declaration or changed native surface also ends here —
        # reauthenticate the declaration before granting the unproved leg.
        if not _declared_entry_surface_current_8616(project, source, link, boundary):
            raise PipelineHardError("declared entry premise is unproved", layer="ir",
                                    function_addr=spec.range_start, details={"failure": None})
        view = prove_scoped_x86_16_ir_function_view_8616(project, bundle, boundary, invocation_scope=None)
        return UnprovedDeclaredEntry8616(source, admission, bundle, view, selector_scope, records)
    call_preservations = (
        records if selector_scope is not None
        and selector_scope.status is InvariantStatus.PROVEN_CONDITIONAL else None
    )
    if resolved.indirect_target is not None:
        # The entry's own conditional dispatch edge closed the surface; its
        # indirect-target view replays the discovery and composes the same
        # relative-jump discharge under this exact scope.
        view = prove_scoped_indirect_target_view_8616(
            project, artifact, boundary, resolved.indirect_target, scope, bundle.terminal_evidence,
            invocation_resolver=partial(
                entry_domain_invocation_premise_8616, project, artifact, boundary,
                entry_call_preservations=records,
            ),
        )
    else:
        view = prove_scoped_x86_16_ir_function_view_8616(
            project, bundle, boundary, invocation_scope=scope, call_preservations=call_preservations,
        )
    if view.failure is not None:
        raise PipelineHardError(
            "declared entry scoped CFG is unproved", layer="ir", function_addr=spec.range_start,
            details={
                **_scoped_view_refusal_details_8616(view, scope),
                **declared_selector_evidence_8616(selector_scope),
                "selector_status": None if selector_scope is None else selector_scope.status,
                "call_preservations": tuple({
                    "callsite_addr": record.callsite_addr,
                    "failure": record.failure,
                    "selector_projection": record.selector_projection is not None,
                } for record in iter(records)),
                "native_refusals": tuple(
                    {"block_addr": refusal.block_addr, "kind": refusal.kind}
                    for refusals in iter((artifact.refusals, ) + tuple(block.refusals for block in iter(artifact.blocks)))
                    for refusal in iter(refusals)
                ),
                # The selector invariant's own typed obligations are the root
                # cause whenever records stayed empty; carry them in the raise
                # so a refused invariant never surfaces as an unexplained
                # empty scoped CFG.
                "selector_obligations": _selector_obligation_details_8616(selector_scope),
            },
        )
    return DeclaredEntryPipeline8616(source, admission, bundle, scope, view, selector_scope)


@cython.ccall
def _declared_entry_surface_current_8616(
    project: object, source: Real16InvocationSource8616,
    link: DeclaredFunctionEntryLink8616, boundary: ExactFunctionRangeBoundary8616,
) -> cython.bint:
    """Reauthenticate a declaration against current boot and mapped bytes.

    Mirrors the entry-domain proof's own admission currency gates using the
    same canonical APIs: the retained boot recomputes the declared module and
    environment digest, the admission revalidates against them, and the
    project must still map the declared module bytes over the exact declared
    boundary. Any forged spec or changed native image returns ``False`` so
    the caller keeps its hard error instead of minting an unproved record.
    """
    environment_digest: object
    from inertia.frontend.x86_16.declared_function_entry import (
        DeclaredFunctionEntryAdmission8616 as _Admission8616,
    )
    from inertia.frontend.x86_16.declared_function_entry import (
        revalidate_declared_function_entry_8616,
    )

    from .real16_declared_interrupt8616 import declared_environment_digest_8616
    from .real16_invocation_domain import (
        _BootSurface8616,
        _loaded_bytes_8616,
        _recompute_boot_8616,
    )

    if type(link.admission) is not _Admission8616:
        return False
    if _recompute_boot_8616(source.boot, source.boot_recompute) is not None:
        return False
    boot = cast(_BootSurface8616, source.boot)
    chunks = boot.image.chunks
    if len(chunks) != 1 or operator.ne(chunks[0][0], boot.image.load_segment << 4):
        return False
    base, module = chunks[0]
    environment_digest = declared_environment_digest_8616(boot.environment)
    spec = link.admission.spec
    return bool(
        environment_digest is not None
        and revalidate_declared_function_entry_8616(
            link.admission, source=boot.source, loaded_module=module,
            environment_sha256=environment_digest,
        )
        and operator.eq(_loaded_bytes_8616(project, base, len(module)), module)
        and operator.eq(spec.load_segment, boot.image.load_segment)
        and operator.eq(spec.range_start, boundary.addr)
        and operator.eq(spec.range_end, boundary.addr + boundary.size)
    )


@cython.ccall
def retain_declared_entry_pipeline_8616(codegen: object, entry: DeclaredEntryInput8616) -> None:
    """Retain a typed input for this consumer, without granting proof authority.

    Clinic may hand the identical input to a fresh codegen before raw IR
    attachment. Preparation authenticates it before semantic consumption;
    retaining the pointer neither installs IR nor authenticates native bytes.
    """
    cast(_CodegenEntryBoundary8616, codegen)._inertia_declared_entry_pipeline_8616 = entry


def retain_declared_entry_intake_8616(project: object, function_addr: cython.longlong,
                                      entry: DeclaredEntryInput8616) -> None:
    """Retain the prepared declared intake on the project for stage readiness.

    The registry stays untouched (publication is a separate, forbidden route
    for this lane); this process-local typed slot lets the IR-stage readiness
    owner recognize the retained proven pipeline as the function's IR
    authority — the same byte-bound raw artifact the scoped view retains.
    Only :class:`DeclaredEntryPipeline8616` inputs (scope proved, exact
    authenticated bundle) are retained; unproved entries grant nothing. A
    retained proof also removes the diagnostic non-proof of the same
    function, which it has superseded.
    """
    if type(entry) is not DeclaredEntryPipeline8616:
        return
    intake = getattr(project, "_inertia_declared_entry_intake_8616", None)
    if type(intake) is not dict:
        intake = {}
        cast(_ProjectIntakeBoundary8616, project)._inertia_declared_entry_intake_8616 = intake
    intake[function_addr] = entry
    drop_declared_entry_non_proof_8616(project, function_addr)


@cython.ccall
def apply_pipeline_segment_state_8616(project: object, codegen: object) -> cython.bint:
    """Consume prepared initial entry evidence; preserve normal unscoped refreshes."""
    entry: object
    entry = _retained_input_8616(codegen)
    if entry is None:
        return bool(apply_x86_16_segment_state_artifact(project, codegen))
    if type(entry) is NativeNearCallPipeline8616:
        native_entry = entry
        try:
            return bool(apply_x86_16_segment_state_artifact(
                project, codegen, near_call_scope=native_entry.scope, scoped_view=native_entry.view,
            ))
        except ValueError as error:
            raise PipelineHardError("native entry segment-state binding refused", layer="ir",
                                    function_addr=entry.bundle.artifact.function_addr) from error
    if isinstance(entry, UnprovedDeclaredEntry8616):
        # An unproved declared entry carries no premise authority: consume
        # the identical raw artifact through the ordinary unscoped refresh,
        # keeping the same accounted failure route as the proven binding.
        try:
            return bool(apply_x86_16_segment_state_artifact(project, codegen))
        except ValueError as error:
            raise PipelineHardError("declared entry segment-state binding refused", layer="ir",
                                    function_addr=entry.bundle.artifact.function_addr) from error
    try:
        return bool(apply_x86_16_segment_state_artifact(
            project, codegen, invocation_scope=entry.scope, scoped_view=entry.view,
        ))
    except ValueError as error:
        # The owned attachment API uses ValueError for stale/foreign binding;
        # preserve its cause through the pipeline's accounted failure route.
        raise PipelineHardError("declared entry segment-state binding refused", layer="ir",
                                function_addr=entry.bundle.artifact.function_addr) from error


def _guarded_after_near_refusal(
    project: object, source: Real16InvocationSource8616, boundary: ExactFunctionRangeBoundary8616,
    bundle: RawIRFunctionImportBundle8616, result: NearCallEntryPipelineResult8616,
) -> GuardedBootEntry8616:
    """Try the sole boot edge only after independent CALL preservation refused.

    The ordinary segment traversal has exited. The launch proof opens its
    production ledger or inherits an existing enclosing request unchanged.
    A failed attempt retains the original refusal and the boot failure stage.
    """
    from .guarded_boot_view import GuardedBootStatus, _boot_edge, prepare_guarded_boot_view_8616
    from .near_call_entry_pipeline import NearCallEntryPipelineFailure8616
    from .near_call_preservation import ConditionalNearCallPreservationFailure8616

    details = result.to_dict()
    if (result.failure is NearCallEntryPipelineFailure8616.CALL_PRESERVATION_UNPROVED
            and result.preservation_failure is ConditionalNearCallPreservationFailure8616.CALLEE_UNRESOLVED):
        row = _boot_edge(source, boundary.addr)
        if row is not None:
            proof = prepare_guarded_boot_view_8616(project, source, boundary, bundle)
            details["guarded_view"] = proof.to_dict()
            if proof.status is GuardedBootStatus.APPLIED and proof.view is not None and proof.scope is not None:
                entry = GuardedBootEntry8616(source, row, bundle, proof.scope, proof.view)
                if entry.source_current(project):
                    return entry
    raise PipelineHardError("native entry scoped CFG is unproved", layer="ir",
                            function_addr=boundary.addr, details=details)
