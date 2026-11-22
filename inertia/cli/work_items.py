# cython: language_level=3, infer_types=True
"""Define queued decompilation work items and per-item reporting state.

Layer: CLI/fallback/reporting.
Responsibility: carry decompiler work-item status and reporting snapshots without owning semantic recovery.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
import os
import sys
import time
import typing
from collections.abc import Mapping
from dataclasses import field
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import cython

FailureFamilySnapshot = typing.TypeVar("FailureFamilySnapshot")
ScalarInterface8616 = typing.TypeVar("ScalarInterface8616")
SegmentProgramFunctionEvidence8616 = typing.TypeVar("SegmentProgramFunctionEvidence8616")

if TYPE_CHECKING:
    from inertia.cli.direct_addr_failure_family import FailureFamilySnapshot
    from inertia.lowering.scalar_interface_transport import ScalarInterface8616
    from inertia.semantics.segment_program_layout_contract import SegmentProgramFunctionEvidence8616

from inertia.cli.metadata_evidence import has_only_binary_signatures
from inertia.cli.sidecar_cache import lst_metadata_content_digest_8616 as lst_metadata_content_digest_8616
from inertia.cli.tail_validation import (
    emit_tail_validation_console_summary,
    tail_validation_display_status,
    tail_validation_runtime_enabled,
    tail_validation_snapshot_for_fallback,
)
from inertia.cli.x86_16_exact_slice import function_original_addr


class WorkItemStatus(StrEnum):
    """Typed status for a single decompiler work item."""

    OK = "ok"
    CONDITIONAL = "conditional"
    ERROR = "error"
    VALIDATION_FAILED = "validation_failed"
    UNKNOWN = "unknown"
    UNCOLLECTED = "uncollected"
    TIMEOUT = "timeout"
    EMPTY = "empty"


class FunctionWorkExecutionOrigin8616(StrEnum):
    """Execution boundary that produced one function-work result."""

    IN_PROCESS = "in_process"
    CLEAN_PROCESS = "clean_process"


@dataclasses.dataclass(frozen=True)
class TerminalDecompileFailure8616:
    """Typed terminal pipeline failure carried across the stats/work boundary.

    Produced by ``_decompile_function_with_stats`` when the run raised
    ``PipelineHardError``. Consumers set terminal provenance
    (``FunctionWorkResult.skip_heavy_fallbacks``) from its presence instead
    of re-running the identical failed invariant under alternative
    structurer, direct-address or non-optimized recovery lanes.
    """

    message: object
    layer: object
    function_addr: int | None
    # mypyc resolves unqualified object annotations through module globals.
    # Qualifying the builtin keeps native and Python dataclass contracts equal.
    details: builtins.object


class TailValidationDisplayOutcome(StrEnum):
    """Typed display status normalized from tail-validation snapshots."""

    PASSED = "passed"
    CONDITIONAL = "conditional"
    FAILED = "failed"
    CHANGED = "changed"
    STABLE = "stable"
    UNKNOWN = "unknown"
    UNCOLLECTED = "uncollected"


@cython.ccall
def normalize_tail_validation_status(
    raw_status: object,
) -> TailValidationDisplayOutcome:
    """Normalize a raw tail-validation status string to the owned display outcome.

    Unrecognized, missing, and malformed statuses fail closed to UNCOLLECTED. This
    is the single owned conversion entry point; callers in other compiled
    modules must use it instead of the enum constructor because mypyc cannot
    emit a direct constructor call for a non-native enum across modules when
    the defining module's IR is loaded from cache.
    """
    if raw_status == "" or raw_status is None:
        return TailValidationDisplayOutcome.UNCOLLECTED
    try:
        return TailValidationDisplayOutcome(raw_status)
    except ValueError:
        return TailValidationDisplayOutcome.UNCOLLECTED


@cython.ccall
def _tail_validation_to_item_status(
    raw_status: object,
) -> WorkItemStatus:
    status = normalize_tail_validation_status(raw_status)
    if status is TailValidationDisplayOutcome.CONDITIONAL:
        return WorkItemStatus.CONDITIONAL
    if status in (
        TailValidationDisplayOutcome.FAILED,
        TailValidationDisplayOutcome.CHANGED,
    ):
        return WorkItemStatus.VALIDATION_FAILED
    if status in (
        TailValidationDisplayOutcome.PASSED,
        TailValidationDisplayOutcome.STABLE,
    ):
        return WorkItemStatus.OK
    if status in (TailValidationDisplayOutcome.UNKNOWN, TailValidationDisplayOutcome.UNCOLLECTED):
        return WorkItemStatus(status.value)
    return WorkItemStatus.UNCOLLECTED


@cython.ccall
def _work_item_status_display(result: object) -> WorkItemStatus:
    if isinstance(result, WorkItemStatus):
        return result
    try:
        return WorkItemStatus(result)
    except (TypeError, ValueError):
        return WorkItemStatus.UNCOLLECTED


@cython.ccall
def _diagnostic_print(line: object) -> None:
    """Emit work-item diagnostics without contaminating generated-C stdout."""
    if "PYTEST_CURRENT_TEST" in os.environ:
        print(line, file=sys.stderr)
        return
    print(f"{time.strftime('[%H:%M:%S]')} {line}", file=sys.stderr)


@cython.ccall
def _visible_source_format(source_format: object) -> object:
    raw = source_format or ""
    parts = [part for part in builtins.iter(raw.split("+")) if part]
    return "+".join(parts) or "sidecars"


@dataclasses.dataclass(frozen=True)
class FunctionDecompileTask:
    """Inputs needed to decompile one discovered function."""

    index: cython.longlong
    cfg: Any
    function: Any


@dataclasses.dataclass(frozen=True)
class FunctionDecompileResult:
    """Raw result produced by one function decompilation attempt."""

    index: cython.longlong
    status: object
    payload: object
    debug_output: object
    elapsed: cython.double


@dataclasses.dataclass(frozen=True)
class FunctionWorkItem:
    """Queue entry used by CLI recovery, decompilation, and fallback reporting.

    ``recovery_addr`` preserves the requested binary/catalog boundary when an
    angr function canonicalizes its active address past padding or a prefix.
    ``retained_project`` keeps a freshly recovered function's weak angr owner
    alive for in-process retries; worker IPC must continue to rebuild projects.
    """

    index: cython.longlong
    function_cfg: Any
    function: Any
    recovery_addr: int | None = None
    retained_project: Any | None = field(default=None, repr=False, compare=False)

    @property
    def c_target(self) -> object:
        """Return the compiler target attached at the dynamic angr boundary."""
        try:
            target = self.function.project._inertia_c_target
        except AttributeError:
            return "portable-flat"
        return target if isinstance(target, str) and target else "portable-flat"

    @property
    def name(self) -> object:
        """Return the function label exposed by the dynamic angr boundary."""
        try:
            name = self.function.name
        except AttributeError:
            return None
        return name if isinstance(name, str) and name else None

    @property
    def active_addr(self) -> cython.longlong:
        """Return the address used by the active recovered function project."""
        try:
            active_addr = self.function.addr
        except AttributeError:
            return 0
        return active_addr if isinstance(active_addr, int) else 0

    @property
    def original_addr(self) -> cython.longlong:
        """Return the function address in the original binary address space."""
        original_addr: cython.longlong = function_original_addr(cast(object, self.function))
        return original_addr

    @property
    def sidecar_metadata_digest(self) -> object:
        """Return content identity for sidecar evidence attached to the project."""
        metadata: object
        try:
            metadata = self.function.project._inertia_lst_metadata
        except AttributeError:
            return None
        if metadata is None:
            return None
        metadata_digest: object = lst_metadata_content_digest_8616(metadata)
        return metadata_digest


@dataclasses.dataclass(frozen=True)
class FunctionWorkResult:
    """Reported result plus its retry-relevant execution provenance."""

    index: cython.longlong
    status: object
    payload: object
    debug_output: object
    function: Any
    function_cfg: Any
    partial_payload: object = None
    tail_validation: object = None
    skip_heavy_fallbacks: cython.bint = False
    elapsed: float | None = None
    from_cache: cython.bint = False
    failure_stage: object = None
    block_count: int | None = None
    byte_count: int | None = None
    same_family_retry_stops: cython.longlong = 0
    fallback_family_labels: tuple[str, ...] = ()
    validated_payload_hash: object = None
    gcc_checked_payload_hash: object = None
    scalar_interface: ScalarInterface8616 | None = None
    scalar_interface_generation: object = None
    segment_program_function_evidence: SegmentProgramFunctionEvidence8616 | None = None
    failure_family_snapshot: FailureFamilySnapshot | None = None
    diagnostics_records: tuple = ()
    execution_origin: FunctionWorkExecutionOrigin8616 = (
        FunctionWorkExecutionOrigin8616.IN_PROCESS
    )

    def retry_may_change_evidence(self, *, sidecar_available: cython.bint) -> cython.bint:
        """Return whether a recovery retry can consume distinct evidence."""
        return (
            self.execution_origin is not FunctionWorkExecutionOrigin8616.CLEAN_PROCESS
            or sidecar_available
        )


@cython.ccall
def emit_tail_validation_for_function_run_or_uncollected(
    project: object,
    function_cfg: object,
    function: object,
    *,
    allow_project_fallback: cython.bint = True,
    binary_path: Path | None = None,
) -> None:
    """Emit a tail-validation line or an explicit uncollected result for one function."""
    if not tail_validation_runtime_enabled(project):
        return
    snapshot = tail_validation_snapshot_for_fallback(
        project,
        function,
        allow_project_fallback=allow_project_fallback,
    )
    result_status = (
        WorkItemStatus.UNCOLLECTED
        if not snapshot
        else _tail_validation_to_item_status(tail_validation_display_status(snapshot))
    )
    item = FunctionWorkItem(index=1, function_cfg=function_cfg, function=function)
    result = FunctionWorkResult(
        index=1,
        status=result_status.value,
        payload="",
        debug_output="",
        function=function,
        function_cfg=function_cfg,
        tail_validation=snapshot,
    )
    emit_tail_validation_console_summary([item], {1: result}, binary_path=binary_path)


@cython.ccall
def emit_tail_validation_snapshot_or_uncollected(
    function_cfg: object,
    function: object,
    snapshot: Mapping[str, object] | None,
    *,
    binary_path: Path | None = None,
) -> None:
    """Emit an existing tail-validation snapshot or an uncollected placeholder."""
    project: object
    # Dynamic angr boundary: Function objects expose project through angr-managed attributes.
    project = getattr(function, "project", None)
    if project is not None and not tail_validation_runtime_enabled(project):
        return
    normalized_snapshot = dict(snapshot) if isinstance(snapshot, Mapping) else {}
    result_status = (
        WorkItemStatus.UNCOLLECTED
        if not normalized_snapshot
        else _tail_validation_to_item_status(tail_validation_display_status(normalized_snapshot))
    )
    item = FunctionWorkItem(index=1, function_cfg=function_cfg, function=function)
    result = FunctionWorkResult(
        index=1,
        status=result_status.value,
        payload="",
        debug_output="",
        function=function,
        function_cfg=function_cfg,
        tail_validation=normalized_snapshot,
    )
    emit_tail_validation_console_summary([item], {1: result}, binary_path=binary_path)


@cython.ccall
def function_attempt_display_status(result: FunctionWorkResult) -> object:
    """Return the compact display status for one work result."""
    result_status = _work_item_status_display(result.status)
    if operator.eq(result_status, WorkItemStatus.OK):
        return "decompiled"
    if operator.eq(result_status, WorkItemStatus.TIMEOUT):
        return "timed_out"
    if operator.eq(result_status, WorkItemStatus.EMPTY):
        return "empty"
    if result.partial_payload:
        return "fallback"
    return result_status.value


@cython.ccall
def print_function_attempt_status(
    function: object,
    *,
    attempt: object,
    validation_snapshot: Mapping[str, object] | None,
) -> None:
    """Print one diagnostic line for a function attempt."""
    function_addr: object
    function_name: object
    project: object
    # Dynamic angr boundary: Function exposes project/addr/name through angr-managed attributes.
    project = getattr(function, "project", None)
    validation_status = (
        TailValidationDisplayOutcome.UNCOLLECTED.value
        if project is not None and not tail_validation_runtime_enabled(project)
        else tail_validation_display_status(validation_snapshot)
    )
    # Dynamic angr boundary: Function exposes addr/name through angr-managed attributes.
    function_addr = getattr(function, "addr", 0)
    # Dynamic angr boundary: Function exposes addr/name through angr-managed attributes.
    function_name = getattr(function, "name", "sub")
    _diagnostic_print(
        f"/* info: function {function_addr:#x} {function_name} "
        f"attempt={attempt} validation={validation_status} */"
    )


def recovery_evidence_line(binary_path: Path, metadata: object) -> str:
    """Return the CLI evidence banner for sidecar/debug metadata availability."""
    if metadata is None:
        return "/* info: recovery evidence: pure binary recovery mode (no helper metadata/debug info found) */"
    if has_only_binary_signatures(metadata):
        return "/* info: recovery evidence: pure binary recovery mode (binary signatures only; no local source/debug evidence) */"
    # Dynamic sidecar compatibility boundary: callers may pass legacy metadata carriers.
    source_format = _visible_source_format(getattr(metadata, "source_format", None))
    source_parts = tuple(part for part in builtins.iter(source_format.split("+")) if part)
    debug_markers = ("codeview", "turbo_debug", "tdinfo", "debug")
    has_debug_info = any(any(marker in part for marker in iter(debug_markers)) for part in iter(source_parts))
    if has_debug_info:
        return f"/* info: recovery evidence: sidecar/debug-assisted recovery ({source_format}) */"
    return f"/* info: recovery evidence: sidecar-assisted recovery ({source_format}) */"
