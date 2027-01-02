"""Layer: developer diagnostics.

Responsibility: time native boundary consumption for one authenticated startup call or declared function.
This isolates replay cost without changing proof budgets or accepting a cell.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from collections.abc import Callable
from dataclasses import asdict, dataclass
from enum import StrEnum
from functools import partial
from hashlib import sha256
from pathlib import Path
from time import perf_counter
from types import SimpleNamespace
from typing import TYPE_CHECKING

from inertia.cli import project_loading
from inertia.ir.declared_entry_pipeline import (
    DeclaredEntryPipeline8616,
    UnprovedDeclaredEntry8616,
    declared_selector_evidence_8616,
    prepare_declared_entry_pipeline_8616,
)
from inertia.ir.entry_projection_mode import EntryProjectionMode8616, entry_projection_mode_for_scope_8616
from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageFailure8616, consume_scoped_ir_boundary_projection_8616
from inertia.ir.native_import_surface_cache import native_import_request_8616
from inertia.ir.real16_invocation_domain import (
    InvocationCensusObservation8616,
    Real16InvocationFailure8616,
    observe_invocation_censuses_8616,
)
from inertia.pipeline.errors import PipelineHardError
from tools.dosunit.catalog.real16_kvikdos_input import read_project_input

if TYPE_CHECKING:
    from angr import Project

    from inertia.frontend.x86_16.frontend_direct_callsite_index import (
        DecodedDirectCallsite8616,
        DirectCallTargetResolver8616,
    )
    from inertia.ir.entry_domain_call_preservation import Real16InvocationSource8616
    from inertia.ir.real16_invocation_domain import Real16CallChainLink8616
    from inertia.validation.declared_entry_premise import EntryPremiseReceipt8616


@dataclass(frozen=True)
class Observation:
    """Elapsed wall time and first typed refusal for a single mode."""

    iteration: int
    mode: EntryProjectionMode8616
    elapsed_s: float
    failure: IRBoundaryCoverageFailure8616 | None


def replay(project: object, entry: DeclaredEntryPipeline8616, mode: EntryProjectionMode8616) -> list[Observation]:
    """Compare first and repeated consumption inside one fresh native import request."""
    view = entry.view
    rows: list[Observation] = []
    modes = tuple(dict.fromkeys((mode, EntryProjectionMode8616.CONTROL_ONLY)))
    with native_import_request_8616():
        for iteration in (1, 2):
            for current in modes:
                start = perf_counter()
                result = consume_scoped_ir_boundary_projection_8616(
                    project, view.boundary, view.source_artifact, view, entry.scope, projection_mode=current,
                )
                failure = result.coverage.failure
                rows.append(Observation(iteration, current, perf_counter() - start, failure))
                if failure is not None:
                    return rows
                if result.projection is None:
                    raise RuntimeError("Accepted boundary has no projection")
    return rows


def unproved_details(entry: UnprovedDeclaredEntry8616) -> dict[str, object]:
    """Keep the selector's typed reasons even when no invocation scope was issued."""
    details: dict[str, object] = {"view_failure": entry.view.failure}
    selector = entry.selector_scope
    if selector is not None:
        details.update(
            selector_status=selector.status.value,
            work_units=selector.work_units,
            shared_work_units=selector.shared_work_units,
            **declared_selector_evidence_8616(selector),
        )
    return details


def _caller_coordinates(row: InvocationCensusObservation8616) -> dict[str, int]:
    """Identify the incoming CALL independently of the queried row in the callee."""
    if row.caller_edge is None:
        return {}
    function, site = row.caller_edge
    return {"caller_function_addr": function, "caller_callsite_addr": site}


def census_summary(rows: list[InvocationCensusObservation8616]) -> dict[str, object]:
    """Index work and deadline refusals separately in census exit order."""
    visits = Counter((row.function_addr, row.callsite_addr) for row in rows)
    first = next(
        (
            {
                "index": index,
                **_caller_coordinates(row),
                "local_excess": max(0, row.local_work_units - row.local_work_limit),
                "shared_excess": max(0, row.shared_work_units - row.shared_work_limit),
                **({"function_addr": row.function_addr, "callsite_addr": row.callsite_addr,
                    "resource_stop": asdict(row.resource_stop)} if row.resource_stop is not None else {}),
                **({"budget_site": asdict(row.budget_site)} if row.budget_site is not None else {}),
            }
            for index, row in enumerate(rows)
            if row.failure is Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED
        ),
        None,
    )
    return {
        "first_exhaustion": first,
        "first_deadline": next(
            (
                {"index": index, "function_addr": row.function_addr, "callsite_addr": row.callsite_addr,
                 **_caller_coordinates(row),
                 **({"resource_stop": asdict(row.resource_stop)} if row.resource_stop is not None else {})}
                for index, row in enumerate(rows)
                if row.failure is Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED
            ),
            None,
        ),
        "repeated_sites": [
            {"function_addr": function, "callsite_addr": site, "visits": count}
            for (function, site), count in visits.most_common() if count > 1
        ],
    }


@dataclass(frozen=True)
class TailPremise:
    """Isolated declared-prefix timings without a structured body or a tail verdict."""

    prefix_s: float
    fingerprint_s: float
    premise_s: float
    receipt: EntryPremiseReceipt8616 | None
    censuses: tuple[InvocationCensusObservation8616, ...]

    @property
    def conditional(self) -> bool:
        """Return false for a missing or refused entry premise."""
        from inertia.validation.declared_entry_premise import EntryPremiseStatus8616

        return self.receipt is not None and self.receipt.status is EntryPremiseStatus8616.CONDITIONAL

    def to_dict(self) -> dict[str, object]:
        """Report only the premise's own census visits alongside the three phase times."""
        return {
            "prefix_s": self.prefix_s,
            "fingerprint_s": self.fingerprint_s,
            "premise_s": self.premise_s,
            "structured_body": False,
            "receipt": self.receipt.to_dict() if self.receipt is not None else None,
            "census_summary": census_summary(list(self.censuses)),
            "censuses": [asdict(row) for row in self.censuses],
        }


def tail_premise(project: Project, address: int) -> TailPremise:
    """Run the production IR prefix through segment state and authenticate its live entry once."""
    from inertia.structuring.decompiler_structuring_stage import _build_decompiler_structuring_passes
    from inertia.validation.declared_entry_premise import collect_entry_premise_8616
    from inertia.validation.tail_validation import fingerprint_x86_16_tail_validation_boundary

    started = perf_counter()
    project.kb.functions.function(addr=address, create=True)
    codegen = SimpleNamespace(cfunc=SimpleNamespace(addr=address, statements=None))
    passes = _build_decompiler_structuring_passes()
    names = [spec.name for spec in passes]
    start = names.index("_vex_ir_artifact_8616")
    stop = names.index("_segment_state_artifact_8616", start)
    for spec in passes[start:stop + 1]:
        if spec.needs_project:
            spec.func(project, codegen)
        else:
            spec.func(codegen)
    attached = perf_counter()
    fingerprint_x86_16_tail_validation_boundary(project, codegen, mode="live_out")
    marked = perf_counter()
    with observe_invocation_censuses_8616() as rows:
        receipt = collect_entry_premise_8616(project, codegen)
    return TailPremise(attached - started, marked - attached, perf_counter() - marked, receipt, tuple(rows))


class BootCallStatus(StrEnum):
    """Separate missing inventory from a rejected startup path."""

    SOURCE_MISSING = "source_missing"
    EDGE_MISMATCH = "edge_mismatch"
    CENSUS_MISSING = "census_missing"
    REFUSED = "refused"
    PROVED = "proved"
    INDEPENDENT_RECORD_PROVED = "independent_record_proved"
    CHILD_BOUND = "child_bound"
    CHILD_PREFIX_PROVED = "child_prefix_proved"
    RETURN_PROVED = "return_proved"
    VIEW_APPLIED = "view_applied"
    VIEW_REFUSED = "view_refused"
    PARENT_UNBOUND = "parent_unbound"
    PREFIX_UNBOUND = "prefix_unbound"
    CONTINUATION_PROVED = "continuation_proved"
    NO_CONTINUATION_CANDIDATE = "no_continuation_candidate"


class BootWorkStage(StrEnum):
    """Points in a single request, including unsuccessful attempts."""

    START = "start"
    PREFIX = "prefix"
    PARENT = "parent"
    FINISH = "finish"


@dataclass(frozen=True, slots=True)
class BootWorkCheckpoint:
    """Cumulative shared work including charges outside completed census rows."""

    stage: BootWorkStage
    elapsed_s: float
    shared_units: int
    shared_limit: int
    remaining_units: int
    deadline_expired: bool


@dataclass(frozen=True, slots=True)
class BootReturnProbe:
    """A return or child verdict with the worker's prepared sites and deadline state."""

    status: BootCallStatus
    prefix_sites: tuple[int, ...]
    census_deadline_expired: bool
    work_checkpoints: tuple[BootWorkCheckpoint, ...]


def _boot_return_status(
    project: Project, root: int, source: Real16InvocationSource8616, site: int, child_site: int | None,
    with_prefix: bool, child_prefix: bool = False,
    view_evidence: dict[str, object] | None = None,
) -> BootReturnProbe:
    """Prove the whole return or isolate a single child inside the worker's request ledger.

    The declared-entry pipeline proves its call records inside one bounded
    request traversal, and the nested boot return runs under that same
    scope: an ambient request is inherited unchanged, a standalone probe
    opens the production allowance instead of one default ledger per
    top-level derivation, which no worker ever does.
    """
    from inertia.ir.direct_evidence_deadline import deadline_reached_8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    with declared_entry_dependency_traversal_scope_8616() as traversal:
        checkpoints: list[BootWorkCheckpoint] = []
        start = perf_counter()

        def mark(stage: BootWorkStage) -> None:
            if with_prefix:
                used, limit = traversal.census_work_units, traversal.census_work_limit
                checkpoints.append(BootWorkCheckpoint(
                    stage, perf_counter() - start, used, limit, limit - used,
                    deadline_reached_8616(traversal.effective_census_deadline_8616),
                ))

        mark(BootWorkStage.START)
        status, prior = _prove_boot_return_status(project, root, source, site, child_site, with_prefix, mark, child_prefix, view_evidence)
        mark(BootWorkStage.FINISH)
        expired = deadline_reached_8616(traversal.effective_census_deadline_8616)
        return BootReturnProbe(status, prior, expired, tuple(checkpoints))


def _boot_view_status(
    project: Project, link: Real16CallChainLink8616, resolver: DirectCallTargetResolver8616,
    evidence: dict[str, object],
) -> BootCallStatus:
    """Check jump transport on the very bundle authenticated by the return."""
    from dataclasses import replace

    from inertia.ir import declared_entry_pipeline, real16_boot_return, vex_import

    bundle = vex_import.raw_x86_16_function_bundle_8616(project, link.callee_boundary)
    bound = replace(link, callee_artifact=bundle.artifact)
    scope = real16_boot_return.prove_nested_boot_return_8616(project, bound, resolver)
    if scope is None:
        return BootCallStatus.REFUSED
    view = vex_import.prove_scoped_x86_16_ir_function_view_8616(
        project, bundle, link.callee_boundary, invocation_scope=scope,
    )
    evidence.update(declared_entry_pipeline._scoped_view_refusal_details_8616(view, scope))
    if not view.proof.stats.materialized_count:
        return BootCallStatus.VIEW_REFUSED
    if view.failure is not None or not view.complete_for(scope):
        return BootCallStatus.VIEW_REFUSED
    return BootCallStatus.VIEW_APPLIED


def _prove_boot_return_status(
    project: Project, root: int, source: Real16InvocationSource8616, site: int, child_site: int | None,
    with_prefix: bool, mark: Callable[[BootWorkStage], None], child_prefix: bool = False,
    view_evidence: dict[str, object] | None = None,
) -> tuple[BootCallStatus, tuple[int, ...]]:
    """Prove the whole return or isolate a single child with optional authenticated caller records."""
    from inertia.ir import entry_domain_call_preservation as owner
    from inertia.ir import real16_boot_return as returns
    from inertia.ir.real16_invocation_domain import real16_native_census_import_8616
    from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616

    boundary = owner._exact_boundary_for_8616(project, root)
    if boundary is None:
        return BootCallStatus.CENSUS_MISSING, ()
    body = real16_native_census_import_8616(project, boundary)
    if body is None:
        return BootCallStatus.CENSUS_MISSING, ()
    resolver = partial(resolve_direct_call_target_from_instruction_8616, project)
    prior = returns.prepare_boot_prefix_8616(project, source, body, boundary, site) if with_prefix else ()
    mark(BootWorkStage.PREFIX)
    if with_prefix and not prior:
        return BootCallStatus.PREFIX_UNBOUND, ()
    sites = tuple(record.callsite_addr for record in prior)
    request = returns.RawBootCallRequest8616(source, site, prior)
    link = returns._descend(project, request, body, boundary, resolver)
    mark(BootWorkStage.PARENT)
    if link is None:
        return BootCallStatus.PARENT_UNBOUND, sites
    if child_site is None:
        if view_evidence is not None:
            return _boot_view_status(project, link, resolver, view_evidence), sites
        domain = returns.prove_nested_boot_return_8616(project, link, resolver)
        return (BootCallStatus.RETURN_PROVED if domain is not None else BootCallStatus.REFUSED), sites
    if child_prefix:
        prefix = returns.prove_nested_boot_prefix_8616(project, link, child_site, resolver)
        return (BootCallStatus.CHILD_PREFIX_PROVED if prefix is not None else BootCallStatus.REFUSED), sites
    record = returns._child_record(project, link, child_site, resolver, ())
    return (BootCallStatus.CHILD_BOUND if record is not None else BootCallStatus.REFUSED), sites


class NativeEntryStatus(StrEnum):
    """Separate exact preparation from selector-dependent decoding experiments."""

    NO_SOURCE = "no_source"
    NO_INCOMING = "no_incoming"
    NO_BOUNDARY = "no_boundary"
    PROVISIONAL = "provisional"
    REFUSED = "refused"
    PREPARED = "prepared"
    GUARDED_VIEW = "guarded_view"


def _near_window(
    source: Real16InvocationSource8616, row: DecodedDirectCallsite8616, address: int,
) -> dict[str, object]:
    """Expose the native CALL interval independently of any boot selector hypothesis."""
    from inertia.frontend.x86_16.near_call_selector_window import (
        NearCallSelectorWindow8616,
        project_near_call_selector_window_8616,
    )
    from inertia.ir.entry_domain_call_preservation import prove_near_call_frame_premise_8616

    frame = prove_near_call_frame_premise_8616(row, source.callsite_index, address)
    details: dict[str, object] = {"caller": row.caller_start, "site": row.callsite_addr, "frame_bound": frame is not None}
    if frame is not None:
        window = project_near_call_selector_window_8616(frame)
        if isinstance(window, NearCallSelectorWindow8616):
            details.update(selector_low=window.selector_low, selector_high=window.selector_high)
        else:
            details["window_failure"] = window.failure
    return details


def native_entry(
    project: Project, address: int, selector: int, *, guarded: bool = False,
) -> tuple[NativeEntryStatus, dict[str, object]]:
    """Reproduce worker preparation and isolate missing switch witnesses without accepting provisional edges."""
    from inertia.frontend.x86_16.frontend_function_boundary import mapped_entry_function_boundary_8616
    from inertia.frontend.x86_16.frontend_switch_inventory import mapped_switch_edges_8616
    from inertia.ir import entry_domain_call_preservation as owner
    from inertia.ir.near_call_entry_pipeline import _incoming_rows_8616, prepare_near_call_entry_pipeline_8616

    source = owner._invocation_premise_source_8616(project)
    if source is None:
        return NativeEntryStatus.NO_SOURCE, {}
    rows = _incoming_rows_8616(source, address)
    if not rows:
        return NativeEntryStatus.NO_INCOMING, {}
    report: dict[str, object] = {"incoming": [_near_window(source, row, address) for row in rows]}
    boundary = owner._exact_boundary_for_8616(project, address)
    if guarded:
        from inertia.ir.guarded_boot_view import GuardedBootStatus, prepare_guarded_boot_view_8616
        from inertia.ir.vex_import import raw_x86_16_function_bundle_8616

        if boundary is None:
            return NativeEntryStatus.NO_BOUNDARY, report
        bundle = raw_x86_16_function_bundle_8616(project, boundary)
        proof = prepare_guarded_boot_view_8616(project, source, boundary, bundle)
        report["guarded_view"] = proof.to_dict()
        status = NativeEntryStatus.GUARDED_VIEW if proof.status is GuardedBootStatus.APPLIED else NativeEntryStatus.REFUSED
        return status, report
    if boundary is None:
        edges = mapped_switch_edges_8616(project, address, selector)
        report.update(selector_hypothesis=selector, provisional_edges=len(edges))
        if not edges:
            return NativeEntryStatus.NO_BOUNDARY, report
        boundary = mapped_entry_function_boundary_8616(project, address, conditional_edges=edges)
        if boundary is None:
            return NativeEntryStatus.NO_BOUNDARY, report
    result = prepare_near_call_entry_pipeline_8616(project, boundary)
    report["preparation"] = result.to_dict()
    if boundary.conditional_edges:
        return NativeEntryStatus.PROVISIONAL, report
    return (NativeEntryStatus.PREPARED if result.entry is not None else NativeEntryStatus.REFUSED), report



def _boot_edge(
    source: Real16InvocationSource8616, root: int, site: int, target: int,
) -> DecodedDirectCallsite8616 | None:
    """Require a unique native edge from the requested caller and instruction."""
    matches = [
        row for row in source.callsite_index.for_encoded_target(target)
        if row.caller_start == root and row.callsite_addr == site
    ]
    return matches[0] if len(matches) == 1 else None


def _boot_continuation(
    project: Project, callsite: DecodedDirectCallsite8616,
) -> tuple[BootCallStatus, dict[str, object] | None]:
    """Inspect only indirect return candidates under the indexed CALL frame premise."""
    from inertia.frontend.x86_16.frontend_instruction_reachability import collect_instruction_reachability_8616
    from inertia.frontend.x86_16.frontend_near_return_continuation import prove_near_return_continuations_8616
    from inertia.ir.entry_domain_call_preservation import _near_return_frame_premise_8616

    target = callsite.target_addr
    image = project.loader.find_object_containing(target)
    if image is None:
        return BootCallStatus.CENSUS_MISSING, None
    premise = _near_return_frame_premise_8616(project, target, callsite)
    reach = collect_instruction_reachability_8616(
        project, entry=target, region_start=image.min_addr, region_end=image.max_addr + 1,
    )
    proof = prove_near_return_continuations_8616(
        reach.blocks, reach.successor_edges, entry=target, premise=premise,
    )
    evidence = proof.to_dict()
    evidence.update(block_count=len(reach.blocks), edge_count=len(reach.successor_edges),
                    inventory_complete=reach.inventory_complete)
    if not proof.raw_fact_count:
        return BootCallStatus.NO_CONTINUATION_CANDIDATE, evidence
    return (BootCallStatus.CONTINUATION_PROVED if proof.complete else BootCallStatus.REFUSED), evidence


def _managed_boot_call(
    project: Project, root: int, site: int, source: Real16InvocationSource8616,
) -> tuple[BootCallStatus, dict[str, object]]:
    """Run worker intake under its normal deadline and report traversal totals including work after the last census."""
    from inertia.ir.direct_evidence_deadline import deadline_reached_8616
    from inertia.ir.entry_domain_call_preservation import (
        _active_premise_resolution_8616,
        _collection_premise_resolution_8616,
        _registered_invocation_premise_8616,
    )
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    with (declared_entry_dependency_traversal_scope_8616() as traversal,
          _collection_premise_resolution_8616(project),
          observe_invocation_censuses_8616() as rows):
        resolution = _active_premise_resolution_8616(project)
        assert resolution is not None
        domain = _registered_invocation_premise_8616(project, root, site, source, resolution)
        if domain is None:
            status = BootCallStatus.CENSUS_MISSING
        else:
            status = BootCallStatus.PROVED if domain.complete else BootCallStatus.REFUSED
        return status, {
            "domain": None if domain is None else domain.to_dict(),
            "census_deadline_expired": deadline_reached_8616(traversal.effective_census_deadline_8616),
            "shared_work": {
                "units": traversal.census_work_units,
                "limit": traversal.census_work_limit,
                "excess": max(0, traversal.census_work_units - traversal.census_work_limit),
            },
            "census_summary": census_summary(rows),
            "censuses": [asdict(row) for row in rows],
        }


def _independent_child(
    project: Project, edge: DecodedDirectCallsite8616, site: int,
) -> tuple[BootCallStatus, dict[str, object] | None]:
    """Inspect only the universal call record without authenticating a runtime entry or loop."""
    from inertia.ir import entry_domain_call_preservation as owner
    from inertia.ir import real16_boot_return as returns
    from inertia.ir.real16_invocation_domain import real16_native_census_import_8616
    from inertia.lowering.analysis_helpers import resolve_direct_call_target_from_instruction_8616

    boundary = owner._scoped_callee_boundary_8616(project, edge.target_addr, edge)
    if boundary is None:
        return BootCallStatus.PARENT_UNBOUND, None
    body = real16_native_census_import_8616(project, boundary)
    if body is None:
        return BootCallStatus.CENSUS_MISSING, None
    resolver = partial(resolve_direct_call_target_from_instruction_8616, project)
    rows = returns.independent_boot_child_records_8616(project, body, boundary, site, resolver)
    if len(rows) != 1:
        return BootCallStatus.CENSUS_MISSING, {"child_site": site, "record_count": len(rows)}
    row = rows[0]
    status = BootCallStatus.INDEPENDENT_RECORD_PROVED if row.failure is None else BootCallStatus.REFUSED
    return status, {
        "child_site": row.callsite_addr, "target_addr": row.target_addr, "failure": row.failure,
        "binding_failure": row.binding.failure if row.binding is not None else None,
        "raw_fact_count": row.raw_fact_count, "normalized_fact_count": row.normalized_fact_count,
        "classified_fact_count": row.classified_fact_count, "materialized_count": row.materialized_count,
        "failure_count": row.failure_count,
    }


def _isolated_boot_mode(
    independent_child: int | None, child_site: int | None, prove_return: bool, managed: bool,
    continuation: bool, with_prefix: bool, child_prefix: bool, prove_view: bool = False,
) -> bool:
    """Reject incompatible probe modes before acquiring evidence."""
    isolated = prove_return or child_site is not None
    if prove_view and not prove_return:
        raise ValueError("Boot view requires return proof")
    if (sum((independent_child is not None, child_site is not None, prove_return, managed, continuation)) > 1
            or (with_prefix and not isolated) or (child_prefix and child_site is None)):
        raise ValueError("Select one boot probe mode and use each prefix with its corresponding boot probe")
    return isolated


@native_import_request_8616()
def boot_call(
    project: Project, root: int, site: int, target: int, *, child_site: int | None = None,
    prove_return: bool = False, managed: bool = False, with_prefix: bool = False, continuation: bool = False,
    child_prefix: bool = False, independent_child: int | None = None,
    prove_view: bool = False,
) -> tuple[BootCallStatus, dict[str, object] | None]:
    """Probe raw startup or run the managed intake with its preceding call records."""
    from inertia.ir.entry_domain_call_preservation import (
        _active_premise_resolution_8616,
        _collection_premise_resolution_8616,
        _invocation_premise_source_8616,
        _raw_boot_invocation_premise_8616,
        _registered_invocation_premise_8616,
    )

    isolated = _isolated_boot_mode(
        independent_child, child_site, prove_return, managed, continuation, with_prefix, child_prefix, prove_view,
    )
    source = _invocation_premise_source_8616(project)
    if source is None:
        return BootCallStatus.SOURCE_MISSING, None
    edge = _boot_edge(source, root, site, target)
    if edge is None:
        return BootCallStatus.EDGE_MISMATCH, None
    if independent_child is not None:
        return _independent_child(project, edge, independent_child)
    if continuation:
        return _boot_continuation(project, edge)
    if managed:
        return _managed_boot_call(project, root, site, source)
    if isolated:
        view_evidence: dict[str, object] | None = {} if prove_view else None
        with observe_invocation_censuses_8616() as rows:
            result = _boot_return_status(project, root, source, site, child_site, with_prefix, child_prefix, view_evidence)
        evidence: dict[str, object] = {
            "child_site": child_site, "census_summary": census_summary(rows),
            **({"scoped_view": view_evidence} if view_evidence is not None else {}),
            **({"child_prefix_only": True} if child_prefix else {}),
            "censuses": [asdict(row) for row in rows],
        }
        if with_prefix:
            evidence["prefix_sites"] = result.prefix_sites
            evidence["work_checkpoints"] = [asdict(mark) for mark in result.work_checkpoints]
            evidence["census_deadline_expired"] = result.census_deadline_expired
        return result.status, evidence
    domain = _raw_boot_invocation_premise_8616(project, root, site, source)
    if domain is None or domain.failure is Real16InvocationFailure8616.COVERAGE_UNBOUND:
        with _collection_premise_resolution_8616(project):
            resolution = _active_premise_resolution_8616(project)
            assert resolution is not None
            domain = _registered_invocation_premise_8616(project, root, site, source, resolution)
    if domain is None:
        return BootCallStatus.CENSUS_MISSING, None
    status = BootCallStatus.PROVED if domain.complete else BootCallStatus.REFUSED
    return status, domain.to_dict()


def _parse_args() -> argparse.Namespace:
    """Validate projection modes before opening the authenticated input."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("declaration", type=Path)
    parser.add_argument("address", type=lambda value: int(value, 0))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--guarded-entry", action="store_true",
                      help="Check one launch-bound scoped jump view on the native worker bundle.")
    mode.add_argument("--native-entry", action="store_true",
                      help="Check indexed near CALL windows and worker preparation without boot replay.")
    mode.add_argument("--boot-call", type=lambda value: int(value, 0), metavar="SITE",
                      help="Prove the boot prefix to SITE calling the exact address argument.")
    mode.add_argument("--tail-premise", action="store_true",
                      help="Time the IR prefix, body-free fingerprint and entry proof without validating a function.")
    mode.add_argument("--call-path", action="store_true",
                      help="Replay a caller and its declared near callees, carrying live memory across returns.")
    mode.add_argument("--near-return", action="store_true",
                      help="Follow one declared path and check its E8 frame through a near RET.")
    mode.add_argument("--switch-dispatch", action="store_true",
                        help="Check all guarded targets under one reached memory state, excluding arm effects.")
    mode.add_argument("--switch-entry-guard", action="store_true",
                      help="Check an entry guard without assuming the observed index or other data inputs.")
    boot_mode = parser.add_mutually_exclusive_group()
    boot_mode.add_argument("--boot-continuation", action="store_true",
                           help="Check indirect return candidates under the CALL premise only. No caller replay.")
    boot_mode.add_argument("--boot-managed", action="store_true",
                           help="Resolve the requested call through worker intake with preceding call records.")
    parser.add_argument("--boot-view", action="store_true", help="Require scoped jump application after --boot-return")
    boot_mode.add_argument("--boot-return", action="store_true",
                           help="Replay the complete boot callee return with its ordered sibling records.")
    boot_mode.add_argument("--boot-independent-child", type=lambda value: int(value, 0), metavar="SITE",
                           help="Collect only the independent child record. Does not prove entry or return.")
    boot_mode.add_argument("--boot-child", type=lambda value: int(value, 0), metavar="SITE",
                           help="Probe a nested near return in the boot callee with no prior sibling records.")
    parser.add_argument("--boot-caller", type=lambda value: int(value, 0), metavar="HEAD",
                        help="Request a managed call from this decoded caller instead of the launch entry.")
    parser.add_argument("--boot-child-prefix", action="store_true",
                        help="Stop at the nested CALL after proving its dominating siblings. Does not prove its return.")
    parser.add_argument("--boot-with-prefix", action="store_true",
                        help="Require the worker's preceding caller records in the same return or child proof.")
    args = parser.parse_args()
    if args.boot_caller is not None and not args.boot_managed:
        parser.error("--boot-caller requires --boot-managed")
    if args.boot_child_prefix and args.boot_child is None:
        parser.error("--boot-child-prefix requires --boot-child")
    if args.boot_view and not args.boot_return:
        parser.error("--boot-view requires --boot-return")
    if args.boot_with_prefix and not (args.boot_return or args.boot_child is not None):
        parser.error("--boot-with-prefix requires --boot-return or --boot-child")
    if args.boot_independent_child is not None and args.boot_call is None:
        parser.error("--boot-independent-child requires --boot-call")
    if (args.boot_child is not None or args.boot_return or args.boot_managed or args.boot_continuation) and args.boot_call is None:
        parser.error("--boot-child, --boot-managed, --boot-continuation and --boot-return require --boot-call")
    return args


def _boot_evidence_field(args: argparse.Namespace) -> str:
    """Keep the raw domain and each specialized probe distinct in JSON."""
    if args.boot_continuation:
        return "continuation"
    if args.boot_managed:
        return "managed"
    if args.boot_return:
        return "return"
    if args.boot_independent_child is not None:
        return "independent_child"
    return "child" if args.boot_child is not None else "domain"


def main() -> int:
    """Load an authenticated executable and emit one JSON diagnostic."""
    args = _parse_args()
    started = perf_counter()
    binary = args.binary.read_bytes()
    declaration_digest = sha256(args.declaration.read_bytes()).hexdigest()
    boot = read_project_input(args.declaration, args.binary, binary).boot
    project = project_loading._build_project(
        args.binary, real16_declared_input=args.declaration, force_blob=False, base_addr=boot.image.load_segment,
        entry_point=boot.entry.linear(),
    )
    context = {
        "binary": str(args.binary), "binary_sha256": sha256(binary).hexdigest(),
        "declaration": str(args.declaration), "declaration_sha256": declaration_digest,
        "address": args.address,
    }
    if args.native_entry or args.guarded_entry:
        verdict, report = native_entry(project, args.address, boot.entry.segment, guarded=args.guarded_entry)
        result = {"status": verdict, **report}
        print(json.dumps({**context, "elapsed_s": perf_counter() - started, "native_entry": result}, sort_keys=True))
        return 0 if verdict in (NativeEntryStatus.PREPARED, NativeEntryStatus.GUARDED_VIEW) else 1
    if args.boot_call is not None:
        caller = boot.entry.linear() if args.boot_caller is None else args.boot_caller
        status, domain = boot_call(
            project, caller, args.boot_call, args.address,
            independent_child=args.boot_independent_child, continuation=args.boot_continuation, child_site=args.boot_child, child_prefix=args.boot_child_prefix,
            prove_view=args.boot_view, prove_return=args.boot_return, managed=args.boot_managed, with_prefix=args.boot_with_prefix,
        )
        field = _boot_evidence_field(args)
        result = {"status": status, "site": args.boot_call, "root": boot.entry.linear(), "caller": caller, field: domain}
        print(json.dumps({**context, "elapsed_s": perf_counter() - started, "boot_call": result}, sort_keys=True))
        return int(status not in (BootCallStatus.VIEW_APPLIED, BootCallStatus.INDEPENDENT_RECORD_PROVED, BootCallStatus.PROVED, BootCallStatus.CHILD_BOUND, BootCallStatus.RETURN_PROVED,
                                  BootCallStatus.CHILD_PREFIX_PROVED, BootCallStatus.CONTINUATION_PROVED))
    if args.call_path:
        from inertia.ir.declared_call_path import replay_call_path_head_8616

        path = replay_call_path_head_8616(project, args.address)
        print(json.dumps({**context, "elapsed_s": perf_counter() - started, "call_path": asdict(path)}, sort_keys=True))
        return int(path.failure is not None)
    if args.near_return:
        from inertia.ir.declared_return_replay import replay_declared_return_head_8616

        return_replay = replay_declared_return_head_8616(project, args.address)
        print(json.dumps({**context, "elapsed_s": perf_counter() - started, "near_return": asdict(return_replay)},
                         sort_keys=True))
        return int(return_replay.failure is not None)
    if args.switch_dispatch or args.switch_entry_guard:
        from inertia.ir.declared_switch_dispatch import assess_declared_switch_head_8616

        result = assess_declared_switch_head_8616(project, args.address, abstract_guard=args.switch_entry_guard)
        print(json.dumps({**context, "elapsed_s": perf_counter() - started, "switch_dispatch": asdict(result)},
                         sort_keys=True))
        return int(result.failure is not None)
    rows: list[Observation] = []
    details: dict[str, object] = {}
    try:
        with observe_invocation_censuses_8616() as censuses:
            if args.tail_premise:
                report = tail_premise(project, args.address)
                print(json.dumps({**context, "elapsed_s": perf_counter() - started, "tail_premise": report.to_dict()},
                                 sort_keys=True))
                return int(not report.conditional)
            entry = prepare_declared_entry_pipeline_8616(project, SimpleNamespace(), args.address)
        setup = perf_counter() - started
        if isinstance(entry, DeclaredEntryPipeline8616):
            rows = replay(project, entry, entry_projection_mode_for_scope_8616(entry.scope))
        elif isinstance(entry, UnprovedDeclaredEntry8616):
            details = unproved_details(entry)
    except PipelineHardError as error:
        print(json.dumps({
            **context, "census_summary": census_summary(censuses), "setup_censuses": [asdict(row) for row in censuses],
            "elapsed_s": perf_counter() - started, "layer": error.layer,
            "function_addr": error.function_addr, "details": error.details, "error": str(error),
        }, default=str), flush=True)
        raise
    print(json.dumps({
        **context, "census_summary": census_summary(censuses), "setup_censuses": [asdict(row) for row in censuses],
        "details": details, "setup_s": setup, "entry_type": type(entry).__name__, "observations": [asdict(row) for row in rows],
    }, sort_keys=True))
    return int(not rows or rows[-1].failure is not None)


if __name__ == "__main__":
    raise SystemExit(main())
