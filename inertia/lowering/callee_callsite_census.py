# cython: language_level=3, infer_types=True
"""Collect exact caller ownership with binary callsite summaries.

Layer: Types/Lowering.
Responsibility: retain the evidence project, caller function, machine callsite,
and typed summary for every direct incoming call to one callee.
Consumes alias, widening, and typed facts, including frontend function
boundaries and typed callsite summaries. This module does not infer argument
types or mutate codegen.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import builtins
import operator
from collections.abc import Iterable
from types import SimpleNamespace
from typing import Protocol, cast

import cython

from inertia.lowering.analysis_helpers import (
    collect_neighbor_call_targets,
)
from inertia.semantics.callsite_summary import summarize_x86_16_callsite

from .callee_callsite_contracts import (
    CalleeCallsiteCensus8616,
    CalleeCallsiteFact8616,
    callee_callsite_censuses_by_addr_8616,
)
from .callee_range_callsite_facts import (
    collect_range_callsite_facts_for_target_8616,
)

__all__ = [
    "CalleeCallsiteCensus8616",
    "CalleeCallsiteFact8616",
    "collect_callee_callsite_census_8616",
]


class _FunctionManager8616(Protocol):
    """Third-party angr function-manager surface used for discovery."""

    def values(self) -> Iterable[object]:
        """Return discovered functions and stubs."""
        ...


class _KnowledgeBase8616(Protocol):
    """Third-party angr knowledge-base surface consumed by this collector."""

    functions: _FunctionManager8616


class _DeclaredFunctionEntrySpec8616(Protocol):
    """The declared entry's exact extent coordinates."""

    range_start: cython.longlong
    range_end: cython.longlong


class _DeclaredFunctionEntry8616(Protocol):
    """One declared function entry admission on the intake request."""

    spec: _DeclaredFunctionEntrySpec8616


class _MzStaticIntakeRequest8616(Protocol):
    """The deferred declared intake a project may carry from build time."""

    function_entries: Iterable


class _ProjectSurface8616(Protocol):
    """angr project plus owned caller-census extensions."""

    kb: _KnowledgeBase8616
    _inertia_original_project: object
    _inertia_original_linear_delta: cython.longlong
    _inertia_caller_function_ranges_8616: object
    _inertia_caller_target_aliases_8616: object
    _inertia_caller_evidence_project_8616: object
    _inertia_caller_evidence_target_8616: cython.longlong
    _inertia_mz_static_invocation_request_8616: _MzStaticIntakeRequest8616


@cython.ccall
def _function_addr_8616(function: object) -> int | None:
    """Return one exact third-party function address when available."""
    try:
        function_addr = cast(SimpleNamespace, function).addr
    except AttributeError:
        return None
    return function_addr if isinstance(function_addr, int) else None


def _project_target_pairs_8616(
    project: object,
    target_addr: cython.longlong,
) -> tuple[tuple[object, cython.longlong], ...]:
    """Return active/original project targets across explicit rebasing."""
    caller_project: object
    active = cast(_ProjectSurface8616, project)
    pairs: list[tuple[object, cython.longlong]] = [(project, target_addr)]
    try:
        caller_project = active._inertia_caller_evidence_project_8616
        caller_target = active._inertia_caller_evidence_target_8616
    except AttributeError:
        caller_project = None
        caller_target = None
    if caller_project is not None and isinstance(caller_target, int):
        pairs.append((caller_project, caller_target))
    try:
        aliases = active._inertia_caller_target_aliases_8616
    except AttributeError:
        aliases = ()
    if not isinstance(aliases, tuple):
        raise TypeError("caller target aliases must be a tuple")
    try:
        original_project = active._inertia_original_project
    except AttributeError:
        if target_addr in aliases:
            pairs.extend((project, alias) for alias in iter(aliases) if isinstance(alias, int))
        return tuple(pairs)
    try:
        delta = active._inertia_original_linear_delta
    except AttributeError:
        delta = 0
    alias_scope_targets = {target_addr}
    if delta:
        alias_scope_targets.update((target_addr + delta, target_addr - delta))
    aliases_apply = any(alias in alias_scope_targets for alias in iter(aliases))
    original_targets = tuple((target_addr, target_addr + delta)) if delta else tuple((target_addr,))
    pairs.extend((original_project, candidate) for candidate in iter(original_targets))
    if aliases_apply:
        pairs.extend((project, alias) for alias in iter(aliases) if isinstance(alias, int))
        pairs.extend((original_project, alias) for alias in iter(aliases) if isinstance(alias, int))
    return tuple(pairs)


def _declared_entry_ranges_8616(project: object) -> tuple[tuple[cython.longlong, cython.longlong], ...]:
    """Return the declared function entries' exact extents, or ``()`` without a request.

    The declared input checksums every function extent it declares, so its
    ranges are exact caller-scan coordinates even when no discovery-derived
    range snapshot reached this project (the direct single-function lane
    attaches none).
    """
    request: object
    try:
        request = cast(_ProjectSurface8616, project)._inertia_mz_static_invocation_request_8616
    except AttributeError:
        return ()
    entries = getattr(request, "function_entries", None)
    if not entries:
        return ()
    ranges: list[tuple[cython.longlong, cython.longlong]] = []
    entry: object
    spec: object
    for entry in iter(entries):
        spec = getattr(entry, "spec", None)
        start = getattr(spec, "range_start", None)
        end = getattr(spec, "range_end", None)
        if isinstance(start, int) and isinstance(end, int) and end > start:
            ranges.append((start, end))
    return tuple(ranges)


def _caller_function_ranges_8616(project: object) -> tuple[tuple[cython.longlong, cython.longlong], ...]:
    """Return independently framed original-binary caller ranges.

    The discovery-derived snapshot wins; a project built from a declared
    input without one falls back to the declared function entries' exact
    checksummed extents.
    """
    try:
        ranges = cast(_ProjectSurface8616, project)._inertia_caller_function_ranges_8616
    except AttributeError:
        return _declared_entry_ranges_8616(project)
    if not isinstance(ranges, tuple):
        raise TypeError("caller function ranges must be a tuple")
    if ranges:
        return tuple(
            (start, end)
            for start, end in iter(ranges)
            if isinstance(start, int) and isinstance(end, int) and end > start
        )
    return _declared_entry_ranges_8616(project)


@cython.ccall
def _function_callsite_facts_8616(
    evidence_project: object,
    evidence_target: cython.longlong,
    function: object,
    facts: object,
    raw_callsites: object,
) -> None:
    """Record every direct callsite from one caller function."""
    summary: object
    target: object
    try:
        targets = collect_neighbor_call_targets(function)
    except (AttributeError, KeyError, TypeError, ValueError):
        return
    for target in targets:
        if operator.ne(target.target_addr, evidence_target):
            continue
        callsite_key = (id(evidence_project), target.callsite_addr)
        raw_callsites.add(callsite_key)
        if callsite_key in facts and facts[callsite_key].summary is not None:
            continue
        summary = summarize_x86_16_callsite(function, target.callsite_addr)
        if summary is not None and summary.stack_probe_helper:
            summary = None
        facts[callsite_key] = CalleeCallsiteFact8616(
            evidence_project=evidence_project,
            caller_function=function,
            evidence_target_addr=evidence_target,
            caller_addr=_function_addr_8616(function),
            callsite_addr=target.callsite_addr,
            summary=summary,
        )


@cython.ccall
def _collect_project_facts_8616(
    evidence_project: object,
    evidence_target: cython.longlong,
    function_ranges: object,
    facts: object,
    raw_callsites: object,
) -> None:
    """Collect callsite facts from one evidence project surface."""
    fact: object
    function: object
    try:
        functions = tuple(cast(_ProjectSurface8616, evidence_project).kb.functions.values())
    except (AttributeError, TypeError):
        return
    for function in functions:
        _function_callsite_facts_8616(
            evidence_project,
            evidence_target,
            function,
            facts,
            raw_callsites,
        )
    for fact in collect_range_callsite_facts_for_target_8616(
        evidence_project,
        evidence_target,
        function_ranges,
    ):
        callsite_key = (id(evidence_project), fact.callsite_addr)
        raw_callsites.add(callsite_key)
        facts[callsite_key] = fact


def collect_callee_callsite_census_8616(
    project: object,
    target_addr: cython.longlong,
) -> CalleeCallsiteCensus8616:
    """Collect every direct caller while retaining exact ownership facts."""
    cached: object
    evidence_project: object
    evidence_target: object
    cache = callee_callsite_censuses_by_addr_8616(project)
    cached = cache.get(target_addr)
    if cached is not None:
        return cached

    facts: dict[tuple[cython.longlong, cython.longlong], CalleeCallsiteFact8616] = {}
    raw_callsites: set[tuple[cython.longlong, cython.longlong]] = set()
    visited_projects: set[tuple[cython.longlong, cython.longlong]] = set()
    function_ranges = _caller_function_ranges_8616(project)
    for evidence_project, evidence_target in _project_target_pairs_8616(project, target_addr):
        project_key = (id(evidence_project), evidence_target)
        if project_key in visited_projects:
            continue
        visited_projects.add(project_key)
        _collect_project_facts_8616(
            evidence_project,
            evidence_target,
            function_ranges,
            facts,
            raw_callsites,
        )
    ordered = tuple(facts[key] for key in builtins.iter(sorted(raw_callsites, key=lambda item: (item[1], item[0]))))
    normalized_count = sum(fact.summary is not None for fact in iter(ordered))
    census = CalleeCallsiteCensus8616(
        target_addr=target_addr,
        facts=ordered,
        raw_fact_count=len(raw_callsites),
        normalized_fact_count=normalized_count,
        failure_count=len(raw_callsites) - normalized_count,
    )
    census.validate()
    if census.complete:
        cache[target_addr] = census
    return census
