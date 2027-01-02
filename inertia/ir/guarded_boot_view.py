"""Layer: IR.
Responsibility: bind a launch-proven return to a worker-owned pending function.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
from functools import partial
from typing import TYPE_CHECKING

from . import entry_domain_call_preservation as owner
from . import real16_boot_return as returns
from . import vex_import
from .native_import_surface_cache import native_import_request_8616
from .real16_invocation_domain import (
    Real16InvocationFailure8616,
    _invocation_boot_evidence_8616,
    real16_native_census_import_8616,
)
from .segment_call_preservation import (
    SegmentCallDependencyTraversal8616,
    declared_entry_dependency_traversal_scope_8616,
)

if TYPE_CHECKING:
    from inertia.frontend.x86_16.frontend_direct_callsite_index import DecodedDirectCallsite8616
    from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616

    from .entry_domain_call_preservation import Real16InvocationSource8616
    from .real16_invocation_domain import Real16InvocationDomain8616
    from .scoped_function_ir_view import ScopedFunctionIRView8616
    from .vex_import import RawIRFunctionImportBundle8616


class GuardedBootStage(StrEnum):
    """Current dependency within one worker-owned traversal."""

    ENTRY = "entry"
    RAW_BODY = "raw_body"
    ROOT = "root"
    PREFIX = "prefix"
    PARENT = "parent"
    RETURN = "return"
    VIEW = "view"


@dataclass
class _Progress:
    """Stop at the first exhausted boundary without launching another proof."""

    traversal: SegmentCallDependencyTraversal8616
    stage: GuardedBootStage = GuardedBootStage.ENTRY

    def expired(self) -> bool:
        """Check the inherited deadline, including any shorter enclosing deadline."""
        from .direct_evidence_deadline import deadline_reached_8616

        return deadline_reached_8616(self.traversal.effective_census_deadline_8616)


class GuardedBootStatus(StrEnum):
    """Earliest failed requirement for a guarded native import."""

    SOURCE_CHANGED = "source_changed"
    ENTRY_UNBOUND = "entry_unbound"
    STALE_BODY = "stale_body"
    ROOT_UNAVAILABLE = "root_unavailable"
    PARENT_UNBOUND = "parent_unbound"
    RETURN_UNBOUND = "return_unbound"
    DEADLINE = "deadline"
    VIEW_REFUSED = "view_refused"
    APPLIED = "applied"


@dataclass(frozen=True)
class GuardedBootView:
    """An invocation-specific jump proof, never a universal near-call admission."""

    status: GuardedBootStatus
    scope: Real16InvocationDomain8616 | None = None
    view: ScopedFunctionIRView8616 | None = None

    stage: GuardedBootStage = GuardedBootStage.ENTRY
    shared_units: int = 0
    shared_limit: int | None = None

    def to_dict(self) -> dict[str, object]:
        """Expose jump counters and any outstanding target work separately."""
        from .declared_entry_pipeline import _scoped_view_refusal_details_8616

        report: dict[str, object] = {
            "status": self.status, "stage": self.stage,
            "shared_units": self.shared_units, "shared_limit": self.shared_limit,
        }
        if self.view is not None and self.scope is not None:
            report.update(_scoped_view_refusal_details_8616(self.view, self.scope))
        return report


def _boot_edge(
    source: Real16InvocationSource8616, target: int,
) -> DecodedDirectCallsite8616 | None:
    """Require a unique encoded near edge from the actual launch entry."""
    rows = source.callsite_index.for_encoded_target(target)
    if len(rows) != 1 or rows[0].is_far or source.declared_services:
        return None
    boot = _invocation_boot_evidence_8616(source.boot)
    if isinstance(boot, Real16InvocationFailure8616) or boot.entry_linear != rows[0].caller_start:
        return None
    return rows[0]


def _prove_view(
    project: object, source: Real16InvocationSource8616, row: DecodedDirectCallsite8616,
    boundary: ExactFunctionRangeBoundary8616, bundle: RawIRFunctionImportBundle8616, progress: _Progress,
) -> GuardedBootView:
    """Replay the actual CALL and return without substituting a fresh callee artifact."""
    from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616

    progress.stage = GuardedBootStage.ROOT
    root = owner._exact_boundary_for_8616(project, row.caller_start)
    if root is None or row.bound_near_coordinates(root) != (row.callsite_addr + 3, boundary.addr):
        return GuardedBootView(GuardedBootStatus.ROOT_UNAVAILABLE)
    body = real16_native_census_import_8616(project, root)
    if body is None:
        return GuardedBootView(GuardedBootStatus.ROOT_UNAVAILABLE)
    resolver = partial(resolve_direct_call_target_from_instruction_8616, project)
    if progress.expired():
        return GuardedBootView(GuardedBootStatus.DEADLINE)
    progress.stage = GuardedBootStage.PREFIX
    prior = returns.prepare_boot_prefix_8616(project, source, body, root, row.callsite_addr)
    if progress.expired():
        return GuardedBootView(GuardedBootStatus.DEADLINE)
    progress.stage = GuardedBootStage.PARENT
    request = returns.RawBootCallRequest8616(source, row.callsite_addr, prior)
    link = returns._descend(project, request, body, root, resolver)
    if link is None or link.callee_boundary.addr != boundary.addr:
        return GuardedBootView(GuardedBootStatus.PARENT_UNBOUND)
    if progress.expired():
        return GuardedBootView(GuardedBootStatus.DEADLINE)
    progress.stage = GuardedBootStage.RETURN
    bound = replace(link, callee_artifact=bundle.artifact, callee_boundary=boundary)
    scope = returns.prove_nested_boot_return_8616(project, bound, resolver)
    if scope is None or not scope.guarded_returns:
        return GuardedBootView(GuardedBootStatus.RETURN_UNBOUND)
    if progress.expired():
        return GuardedBootView(GuardedBootStatus.DEADLINE)
    progress.stage = GuardedBootStage.VIEW
    view = vex_import.prove_scoped_x86_16_ir_function_view_8616(
        project, bundle, boundary, invocation_scope=scope,
    )
    applied = view.failure is None and view.proof.stats.materialized_count > 0 and view.complete_for(scope)
    return GuardedBootView(GuardedBootStatus.APPLIED if applied else GuardedBootStatus.VIEW_REFUSED, scope, view)


@native_import_request_8616()
def prepare_guarded_boot_view_8616(
    project: object, source: Real16InvocationSource8616, boundary: ExactFunctionRangeBoundary8616,
    bundle: RawIRFunctionImportBundle8616,
) -> GuardedBootView:
    """Check a worker's raw input under one bounded launch traversal."""
    if boundary.project is not project or owner._invocation_premise_source_8616(project) is not source:
        return GuardedBootView(GuardedBootStatus.SOURCE_CHANGED)
    row = _boot_edge(source, boundary.addr)
    if row is None or boundary.conditional_edges:
        return GuardedBootView(GuardedBootStatus.ENTRY_UNBOUND)
    with declared_entry_dependency_traversal_scope_8616() as traversal:
        progress = _Progress(traversal, GuardedBootStage.RAW_BODY)
        result = _check_body(project, source, row, boundary, bundle, progress)
        if progress.expired():
            result = GuardedBootView(GuardedBootStatus.DEADLINE)
        return replace(result, stage=progress.stage, shared_units=traversal.census_work_units,
                       shared_limit=traversal.census_work_limit)


def _check_body(
    project: object, source: Real16InvocationSource8616, row: DecodedDirectCallsite8616,
    boundary: ExactFunctionRangeBoundary8616, bundle: RawIRFunctionImportBundle8616, progress: _Progress,
) -> GuardedBootView:
    """Rederive the terminal evidence using the retained raw artifact."""
    if progress.expired():
        return GuardedBootView(GuardedBootStatus.DEADLINE)
    current = vex_import.raw_x86_16_import_bundle_for_artifact_8616(project, boundary, bundle.artifact)
    if current is None:
        return GuardedBootView(GuardedBootStatus.STALE_BODY)
    if progress.expired():
        return GuardedBootView(GuardedBootStatus.DEADLINE)
    return _prove_view(project, source, row, boundary, current, progress)
