# cython: language_level=3, infer_types=True
"""Function-worker selection policy for CLI orchestration.

Layer: CLI/fallback/reporting.
Responsibility: identify whole-file jobs that require bounded-memory serial
or parallel clean-process execution without owning decompiler semantics, and
own the process-runtime cost policy of one isolated function worker.
"""

from __future__ import annotations

import dataclasses
import gc
import os
import typing
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from contextlib import contextmanager
from enum import StrEnum
from typing import Protocol

import cython

CLEAN_PROCESS_WORKER_CAP_8616: cython.longlong = 7
"""Conservative aggregate-memory cap for isolated x86-16 workers.

Each clean interpreter retains its own angr/native state, while the parent may
also spawn GCC for acceptance checks.  Limiting only the isolated lane keeps
whole-file audits parallel without treating the per-process memory limit as an
aggregate budget.
"""


class _FunctionWorkItem8616(Protocol):
    """Minimal work-item surface required by clean-worker scheduling."""

    @property
    def index(self) -> cython.longlong:
        """Return the stable output index."""
        ...

    @property
    def function(self) -> object:
        """Return the dynamic function passed to complexity estimation."""
        ...


FunctionWorkItemT8616 = typing.TypeVar("FunctionWorkItemT8616", bound=_FunctionWorkItem8616)


class CleanProcessOverride8616(StrEnum):
    """Typed interpretation of the legacy clean-worker environment switch."""

    DEFAULT = "default"
    ENABLED = "enabled"
    DISABLED = "disabled"


class FunctionWorkerMode8616(StrEnum):
    """Execution isolation selected for one CLI function batch."""

    SHARED = "shared"
    CLEAN_PROCESS = "clean_process"


@dataclasses.dataclass(frozen=True, )
class FunctionWorkerPolicy8616:
    """Typed worker mode and bounded concurrency for one function batch."""

    mode: FunctionWorkerMode8616
    workers: cython.longlong


@dataclasses.dataclass(frozen=True, )
class FunctionWorkerGcThresholds8616:
    """Cyclic-GC collection thresholds of one isolated function worker.

    The fields follow ``gc.set_threshold`` argument order: a young collection
    runs after ``young`` net tracked allocations, a generation-1 collection
    after ``generation1`` young collections, and a full collection after
    ``generation2`` generation-1 collections.
    """

    young: cython.longlong
    generation1: cython.longlong
    generation2: cython.longlong

    def as_threshold(self) -> tuple[cython.longlong, cython.longlong, cython.longlong]:
        """Return the thresholds in ``gc.set_threshold`` argument order."""
        return (self.young, self.generation1, self.generation2)


FUNCTION_WORKER_GC_THRESHOLDS_8616: FunctionWorkerGcThresholds8616 = FunctionWorkerGcThresholds8616(
    200_000, 50, 50,
)
"""Collection thresholds of one function decompile request.

A decompile retains millions of tracked records (frozen dataclass evidence)
while freeing almost no cycles, and collection frequency follows allocation
count, not cyclic garbage. Under the interpreter default ``(2000, 10, 10)``
the worker spent 17.4 s of a 142 s run in collections (38 full collections
at 0.3-0.5 s each, growing with the retained heap) on the 49-block main of
``array_pointer_writes@bc31-small``; these thresholds spent 3.2 s with peak
RSS unchanged. The collector stays enabled: cycles are still reclaimed,
bounded by one young generation, and the caller's thresholds are restored
when the request ends.
"""

FUNCTION_WORKER_GC_THRESHOLDS_ENV_8616: str = "INERTIA_FUNCTION_WORKER_GC_THRESHOLDS"


# Generator expressions in this parser need Python closure support in Cython.
def parse_function_worker_gc_thresholds_8616(raw: object) -> FunctionWorkerGcThresholds8616 | None:
    """Parse an explicit ``young,generation1,generation2`` override.

    ``None`` and blank text select the default policy. Any other malformed
    or nonpositive value is a configuration error and raises ``ValueError``.
    """
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    parts = [part.strip() for part in text.split(",")]
    if len(parts) != 3 or not all(part.isdigit() for part in parts):
        raise ValueError(
            f"{FUNCTION_WORKER_GC_THRESHOLDS_ENV_8616} must be three positive"
            f" integers 'young,generation1,generation2', got {text!r}"
        )
    values = tuple(int(part) for part in parts)
    if any(value <= 0 for value in values):
        raise ValueError(
            f"{FUNCTION_WORKER_GC_THRESHOLDS_ENV_8616} must be positive,"
            f" got {text!r}"
        )
    return FunctionWorkerGcThresholds8616(values[0], values[1], values[2])


@contextmanager
def function_worker_gc_policy_8616(
    thresholds: FunctionWorkerGcThresholds8616 | None = None,
) -> Generator[FunctionWorkerGcThresholds8616]:
    """Run one function decompile request under the worker's GC thresholds.

    Only the collection thresholds change; the collector is neither enabled
    nor disabled, so a caller that disabled it keeps that choice. The
    caller's thresholds are restored on normal exit, error or interruption.
    An explicit ``INERTIA_FUNCTION_WORKER_GC_THRESHOLDS`` override replaces
    the default policy and is validated loudly.
    """
    selected = parse_function_worker_gc_thresholds_8616(
        os.environ.get(FUNCTION_WORKER_GC_THRESHOLDS_ENV_8616, "")
    )
    if selected is None:
        selected = thresholds if thresholds is not None else FUNCTION_WORKER_GC_THRESHOLDS_8616
    previous = gc.get_threshold()
    gc.set_threshold(*selected.as_threshold())
    try:
        yield selected
    finally:
        gc.set_threshold(*previous)


@cython.ccall
def requires_isolated_function_decompilation(
    *,
    architecture: str,
    binary_suffix: str,
    address_requested: cython.bint,
) -> cython.bint:
    """Return whether a whole-file x86-16 executable needs isolated workers."""
    return not address_requested and binary_suffix.lower() == ".exe" and architecture == "86_16"


@cython.ccall
def clean_process_override_8616(value: str | None) -> CleanProcessOverride8616:
    """Parse the legacy clean-worker switch without leaking string states."""
    if value is None or not value.strip():
        return CleanProcessOverride8616.DEFAULT
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return CleanProcessOverride8616.ENABLED
    if normalized in {"0", "false", "no", "off"}:
        return CleanProcessOverride8616.DISABLED
    return CleanProcessOverride8616.DEFAULT


def prioritize_clean_function_work_8616(  # noqa: UP047 - Cython cannot parse PEP 695 type parameters.
    items: Sequence[FunctionWorkItemT8616],
    *,
    function_complexity: Callable[[object], tuple[cython.longlong, cython.longlong]],
) -> tuple[FunctionWorkItemT8616, ...]:
    """Submit larger clean-process jobs first while preserving output identity.

    Longest-processing-time-first reduces the final worker-wave critical path.
    Stable item indexes break equal-complexity ties deterministically; callers
    still collect and emit results in their original index order.
    """

    def priority(item: FunctionWorkItemT8616) -> tuple[cython.longlong, cython.longlong, cython.longlong]:
        """Return descending block/byte complexity with a stable index tie."""
        block_count, byte_count = function_complexity(item.function)
        return (-max(block_count, 0), -max(byte_count, 0), item.index)

    return tuple(sorted(items, key=priority))


@cython.ccall
def select_function_worker_policy_8616(
    *,
    isolation_required: cython.bint,
    sidecar_available: bool,
    full_sweep: cython.bint,
    include_library_functions: cython.bint,
    posix_available: cython.bint,
    function_count: cython.longlong,
    shared_worker_count: cython.longlong,
    clean_process_override: CleanProcessOverride8616,
) -> FunctionWorkerPolicy8616:
    """Select bounded clean interpreters where shared state is unsafe."""
    del sidecar_available
    if not isolation_required:
        return FunctionWorkerPolicy8616(
            FunctionWorkerMode8616.SHARED,
            max(1, min(function_count or 1, shared_worker_count)),
        )

    clean_process_eligible = full_sweep and not include_library_functions and posix_available
    clean_process_selected = (
        clean_process_eligible and clean_process_override is not CleanProcessOverride8616.DISABLED
    )
    if not clean_process_selected:
        return FunctionWorkerPolicy8616(FunctionWorkerMode8616.SHARED, 1)
    return FunctionWorkerPolicy8616(
        FunctionWorkerMode8616.CLEAN_PROCESS,
        max(
            1,
            min(
                function_count or 1,
                shared_worker_count,
                CLEAN_PROCESS_WORKER_CAP_8616,
            ),
        ),
    )


@cython.locals(
    address=object,
    caller=object,
    caller_address=object,
    candidates=object,
    component=object,
    item=object,
    position=object,
)
def dependency_ordered_function_work_8616(  # noqa: UP047 - Cython cannot parse PEP 695 type parameters.
    items: Sequence[FunctionWorkItemT8616],
    *,
    caller_targets: Mapping[int, Sequence[int]] | None = None,
) -> tuple[FunctionWorkItemT8616, ...]:
    """Order known callees before callers without changing work/output identities.

    Read only existing angr callsite metadata; unknown and ambiguous target
    addresses supply no dependency. Recursive components retain stable index
    order and do not imply that peer interfaces are already available. This is
    execution ordering only, never authority for a call signature or effect.
    """
    import networkx as nx

    graph = nx.DiGraph()
    graph.add_nodes_from(range(len(items)))
    by_address: dict[cython.longlong, list[cython.longlong]] = {}
    for position, item in enumerate(items):
        # Dynamic third-party angr Function boundary, including placeholders.
        address = getattr(item.function, "addr", None)
        if isinstance(address, int):
            by_address.setdefault(address, []).append(position)
    for caller, item in enumerate(items):
        # Dynamic third-party Function boundary; native inventory hints are optional.
        caller_address = getattr(item.function, "addr", None)
        hints = (
            caller_targets.get(caller_address, ())
            if caller_targets is not None and isinstance(caller_address, int)
            else ()
        )
        for address in tuple(_existing_direct_call_targets_8616(item.function)) + tuple(hints):
            candidates = by_address.get(address, ())
            if len(candidates) == 1:
                graph.add_edge(candidates[0], caller)
    condensed = nx.condensation(graph)

    def component_key(component: cython.longlong) -> tuple[int, int]:
        """Break independent component ties by stable output identity."""
        return min((items[position].index, position)
                   for position in iter(condensed.nodes[component]["members"]))

    result: list[FunctionWorkItemT8616] = []
    for component in nx.lexicographical_topological_sort(condensed, key=component_key):
        positions = sorted(condensed.nodes[component]["members"],
                           key=lambda position: (items[position].index, position))
        result.extend(items[position] for position in iter(positions))
    return tuple(result)


@cython.ccall
def _existing_direct_call_targets_8616(function: object) -> tuple[cython.longlong, ...]:
    """Read available third-party call metadata without discovery or guessing."""
    sites: object
    target: object
    callsite: object
    # Dynamic third-party angr Function boundary: metadata methods are optional.
    sites = getattr(function, "get_call_sites", None)
    # Dynamic third-party angr Function boundary: targets may be unavailable.
    target = getattr(function, "get_call_target", None)
    if not callable(sites) or not callable(target):
        return ()
    callsites = sites()
    if not isinstance(callsites, Iterable):
        return ()
    targets: list[cython.longlong] = []
    for callsite in callsites:
        if isinstance(callsite, int):
            address = target(callsite)
            if isinstance(address, int):
                targets.append(address)
    return tuple(targets)
