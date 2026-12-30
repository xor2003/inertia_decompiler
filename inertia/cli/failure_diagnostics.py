# cython: language_level=3, infer_types=True
"""Persistent per-run failure diagnostics for the decompiler CLI.

Layer: CLI/fallback/reporting.
Responsibility: collect typed per-function failure evidence already produced by
pipeline owners, render a concise user summary, and persist a machine-readable
report. This module is reporting-only: it owns no decompiler semantics, never
recomputes proofs, never infers causes from message substrings, and never
represents producer data that was not supplied. Fields a producer did not emit
are listed under ``missing_diagnostics`` instead of being invented.
Forbidden: semantic reasoning, instrumentation that changes producer identity,
swallowing exceptions, or defaulting missing evidence to success.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sys
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from pathlib import Path

import cython

if cython.compiled:  # pragma: no cover
    from cython.cimports.inertia.cli.work_items import (
        TerminalDecompileFailure8616,
    )
else:
    TerminalDecompileFailure8616 = object  # structural consumer only

DIAGNOSTICS_SCHEMA_ID_8616: str = "inertia-failure-diagnostics/1"
DIAGNOSTICS_ENV_ENABLED_8616: str = "INERTIA_DIAGNOSTICS"
DIAGNOSTICS_ENV_REPORT_8616: str = "INERTIA_DIAGNOSTICS_REPORT"
DIAGNOSTICS_ENV_STDERR_8616: str = "INERTIA_DIAGNOSTICS_STDERR"
_DEFAULT_REPORT_DIR_8616: str = ".cache/inertia-diagnostics"
_MAX_RECORDS_8616: cython.longlong = 8192
_MAX_REPR_8616: cython.longlong = 300

#: Statuses that close a work item as a completed success. Every other status
#: is reported honestly; the raw status string is kept.
_RESOLVED_STATUSES_8616: frozenset[str] = frozenset({"ok", "passed"})

#: Legacy status strings normalized to ``SKIPPED`` at the record boundary. A
#: skipped function is an intentional non-attempt — neither a success nor an
#: unresolved failure; a terminal failure on one still makes it unresolved.
_SKIPPED_STATUSES_8616: frozenset[str] = frozenset(
    {"skipped", "skip", "non_attempted", "not_attempted", "excluded"}
)


class DiagnosticVerdict8616(StrEnum):
    """Typed verdict for one reported work item.

    ``RESOLVED`` — completed without unresolved problems.
    ``UNRESOLVED`` — failed, timed out, or carries a terminal failure.
    ``SKIPPED`` — intentionally not attempted (legacy ``skipped``/excluded
    statuses normalized at the record boundary); never a success claim.
    """

    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"
    SKIPPED = "skipped"


@cython.ccall
def _verdict_for_status_8616(status_text: object, has_terminal: cython.bint) -> DiagnosticVerdict8616:
    """Normalize a legacy status string to a typed verdict at the boundary."""
    if has_terminal:
        return DiagnosticVerdict8616.UNRESOLVED
    if status_text in _SKIPPED_STATUSES_8616:
        return DiagnosticVerdict8616.SKIPPED
    if status_text in _RESOLVED_STATUSES_8616:
        return DiagnosticVerdict8616.RESOLVED
    return DiagnosticVerdict8616.UNRESOLVED

#: Detail keys this reporter understands structurally. Absent keys that an
#: integration could supply are surfaced in ``missing_diagnostics`` —
#: never substituted with inferred values.
_KNOWN_DETAIL_KEYS_8616: tuple[str, ...] = (
    "failure",
    "detail",
    "selector_status",
    "call_preservations",
    "application_status",
    "call_target_status",
    "proof_scope_is_consuming",
    "jump_stats",
    "jump_refusals",
    "obligations",
    "admission",
    "deadline",
)

#: Producer fields the pipeline could supply but does not emit today. Each
#: entry names the owning layer and the exact field needed so the IR worker
#: can add it without guessing. See reference/failure-diagnostics.md and the
#: integration handoff for the consumer of each field.
_EXPECTED_PRODUCER_FIELDS_8616: tuple[tuple[str, str], ...] = (
    ("obligations", "selector obligations (kind, function_addr, instruction_addr, detail) from declared selector proof"),
    ("admission", "construction/traversal admission verdict incl. expiry reason (deadline, work_units, active key)"),
    ("deadline", "which bounded budget exhausted (work units, domains, deadline) on refusal"),
    ("callee", "callee identity consumed by each call-preservation record"),
    ("scope_consumed", "whether the available invocation scope was actually consumed"),
    ("evidence_received", "explicit received-vs-required evidence per refused callsite"),
)


@dataclass(frozen=True)
class FunctionDiagnosticRecord8616:
    """One reported work-item outcome plus its terminal failure evidence.

    Carries only data the producers already emitted; nothing is recomputed.
    """

    index: cython.longlong
    function_addr: object
    function_name: object
    status: object
    verdict: DiagnosticVerdict8616
    failure_stage: object
    elapsed: object
    from_cache: cython.bint
    skip_heavy_fallbacks: cython.bint
    same_family_retry_stops: cython.longlong
    fallback_family_labels: tuple[object, ...]
    execution_origin: object
    tail_validation_status: object
    tail_validation_modes: tuple[object, ...]
    terminal_message: object
    terminal_layer: object
    terminal_function_addr: object
    terminal_details: object
    record_id: object


@dataclass
class _DiagnosticsState8616:
    """Bounded collection state; O(1) append per work item."""

    enabled: cython.bint = True
    emitted: cython.bint = False
    report_path: Path | None = None
    stderr_summary: cython.bint = True
    records: list = field(default_factory=list)
    imported_records: list = field(default_factory=list)
    seen_ids: set = field(default_factory=set)
    record_seq: cython.longlong = 0
    dropped_records: cython.longlong = 0
    lock: object = field(default_factory=threading.Lock)


_STATE_8616 = _DiagnosticsState8616()


def _env_truthy_8616(name: object, default: cython.bint) -> cython.bint:
    """Parse the shared on/off environment contract used by the CLI."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@cython.ccall
def configure_failure_diagnostics_8616(
    *,
    enabled: object = None,
    report_path: object = None,
    stderr_summary: object = None,
) -> None:
    """Apply CLI argument and environment configuration once per run."""
    with _STATE_8616.lock:
        if enabled is not None:
            _STATE_8616.enabled = bool(enabled)
        else:
            _STATE_8616.enabled = _env_truthy_8616(DIAGNOSTICS_ENV_ENABLED_8616, True)
        if report_path is not None:
            _STATE_8616.report_path = Path(report_path)
        elif os.environ.get(DIAGNOSTICS_ENV_REPORT_8616):
            _STATE_8616.report_path = Path(os.environ[DIAGNOSTICS_ENV_REPORT_8616])
        if stderr_summary is not None:
            _STATE_8616.stderr_summary = bool(stderr_summary)
        else:
            _STATE_8616.stderr_summary = _env_truthy_8616(DIAGNOSTICS_ENV_STDERR_8616, True)
        _STATE_8616.emitted = False


@cython.ccall
def reset_failure_diagnostics_for_tests_8616() -> None:
    """Reset module state between focused tests; mirrors telemetry's reset."""
    with _STATE_8616.lock:
        _STATE_8616.records.clear()
        _STATE_8616.imported_records.clear()
        _STATE_8616.seen_ids.clear()
        # record_seq stays monotonic so ids never collide across resets.
        _STATE_8616.dropped_records = 0
        _STATE_8616.enabled = True
        _STATE_8616.emitted = False
        _STATE_8616.report_path = None
        _STATE_8616.stderr_summary = True


@cython.ccall
def _jsonable_8616(value: object) -> object:
    """Serialize producer detail fields, preserving typed identity in JSON.

    Enums keep their type name and member; ``to_dict``/``to_record`` contracts
    are consumed as the producer's own serialization; opaque objects degrade to
    a type-tagged truncated ``repr`` and are never reinterpreted.
    """
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return {
            "enum": type(value).__name__,
            "member": value.name,
            "value": str(value.value),
        }
    if isinstance(value, Mapping):
        return {str(key): _jsonable_8616(item) for key, item in value.items()}
    if isinstance(value, (tuple, list, frozenset, set)):
        return [_jsonable_8616(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    encoded_fields = _producer_serialized_fields_8616(value)
    if encoded_fields is not None:
        return encoded_fields
    text = repr(value)
    if len(text) > _MAX_REPR_8616:
        text = text[:_MAX_REPR_8616] + "…"
    return {"opaque": type(value).__name__, "repr": text}


@cython.ccall
def _producer_serialized_fields_8616(value: object) -> object:
    """Consume a producer's own ``to_dict``/``to_record`` contract if offered."""
    for serializer in ("to_dict", "to_record"):
        # Dynamic boundary (compatibility): optional serializer on foreign producers.
        method = getattr(value, serializer, None)
        if callable(method):
            try:
                encoded = method()
            except Exception:
                encoded = None
            if encoded is not None:
                return {
                    "type": type(value).__name__,
                    "fields": _jsonable_8616(encoded),
                }
    return None


@cython.ccall
def _status_text_8616(status: object) -> str:
    """Reduce a status field to its raw text without interpreting it."""
    if isinstance(status, Enum):
        return str(status.value)
    return str(status)


@dataclasses.dataclass(frozen=True)
class _TailFailureDiagnostic8616:
    """Snapshot evidence for reporting only, independent of retry policy."""

    message: str
    layer: str
    function_addr: object
    details: dict[str, object]


def _tail_failure_diagnostic_8616(
    snapshot: object, function_addr: object,
) -> _TailFailureDiagnostic8616 | None:
    """Retain the first changed stage and its original structured failures."""
    if not isinstance(snapshot, Mapping):
        return None
    for layer in ("structuring", "postprocess"):
        stage = snapshot.get(layer)
        if not isinstance(stage, Mapping) or stage.get("status") != "changed":
            continue
        message = stage.get("summary_text") or stage.get("verdict")
        if not isinstance(message, str) or not message:
            continue
        return _TailFailureDiagnostic8616(
            message, layer, function_addr,
            {key: stage[key] for key in ("status", "mode", "semantic_failures", "delta", "verdict") if key in stage},
        )
    return None


def _validation_evidence_8616(snapshot: object) -> tuple[str | None, tuple[str, ...]]:
    """Summarize reported stages without inferring why a conditional result failed."""
    if not isinstance(snapshot, Mapping):
        return None, ()
    modes: set[str] = set()
    status: str | None = None
    for layer in ("structuring", "postprocess"):
        stage = snapshot.get(layer)
        if not isinstance(stage, Mapping):
            continue
        if stage.get("mode") is not None:
            modes.add(str(stage["mode"]))
        if stage.get("status") == "changed":
            status = "changed"
        elif stage.get("status") == "conditional" and status is None:
            status = "conditional"
    return status, tuple(sorted(modes))


@cython.ccall
def record_function_diagnostic_8616(
    *,
    index: cython.longlong,
    function_addr: object,
    function_name: object,
    status: object,
    failure_stage: object = None,
    elapsed: object = None,
    from_cache: cython.bint = False,
    skip_heavy_fallbacks: cython.bint = False,
    same_family_retry_stops: cython.longlong = 0,
    fallback_family_labels: object = (),
    execution_origin: object = None,
    tail_validation_status: object = None,
    tail_validation_modes: object = (),
    terminal_failure: object = None,
    tail_validation_snapshot: object = None,
) -> object:
    """Retain one work-item outcome and its terminal failure evidence.

    O(1) append over data the producers already computed; the caller supplies
    the values, so no proof or result is recomputed for reporting. The
    ``terminal_failure`` may be any object exposing ``message``, ``layer``,
    ``function_addr`` and ``details`` (``TerminalDecompileFailure8616``).

    Returns the encoded record so callers can attach it to a transported
    ``FunctionWorkResult``; the record carries a process-unique ``record_id``
    so a parent merge cannot double-count it.
    """
    details: object
    encoded: object
    if not _STATE_8616.enabled:
        return None
    if _status_text_8616(status) == "validation_failed":
        stage_status, stage_modes = _validation_evidence_8616(tail_validation_snapshot)
        if tail_validation_status is None:
            tail_validation_status = stage_status
        if not tail_validation_modes:
            tail_validation_modes = stage_modes
        if terminal_failure is None:
            terminal_failure = _tail_failure_diagnostic_8616(tail_validation_snapshot, function_addr)
    details = terminal_failure.details if terminal_failure is not None else None
    status_text = _status_text_8616(status)
    record = FunctionDiagnosticRecord8616(
        index=index,
        function_addr=function_addr,
        function_name=function_name,
        status=status_text,
        verdict=_verdict_for_status_8616(status_text, terminal_failure is not None),
        failure_stage=None if failure_stage is None else str(failure_stage),
        elapsed=elapsed,
        from_cache=from_cache,
        skip_heavy_fallbacks=skip_heavy_fallbacks,
        same_family_retry_stops=same_family_retry_stops,
        fallback_family_labels=tuple(str(label) for label in fallback_family_labels),
        execution_origin=_status_text_8616(execution_origin) if execution_origin is not None else None,
        tail_validation_status=(
            _status_text_8616(tail_validation_status) if tail_validation_status is not None else None
        ),
        tail_validation_modes=tuple(str(mode) for mode in tail_validation_modes),
        terminal_message=(
            None if terminal_failure is None else str(terminal_failure.message)
        ),
        terminal_layer=(
            None if terminal_failure is None else terminal_failure.layer
        ),
        terminal_function_addr=(
            None if terminal_failure is None else terminal_failure.function_addr
        ),
        terminal_details=details,
        record_id=None,
    )
    with _STATE_8616.lock:
        _STATE_8616.record_seq += 1
        record = dataclasses.replace(
            record, record_id=f"{os.getpid()}:{record.index}:{_STATE_8616.record_seq}"
        )
        _STATE_8616.seen_ids.add(record.record_id)
        if len(_STATE_8616.records) >= _MAX_RECORDS_8616:
            _STATE_8616.dropped_records += 1
        else:
            _STATE_8616.records.append(record)
        encoded = _record_to_json_8616(record)
    return encoded


@cython.ccall
def _record_is_unresolved_8616(record: FunctionDiagnosticRecord8616) -> cython.bint:
    """Classify one outcome from its typed verdict, not status text."""
    return record.verdict is DiagnosticVerdict8616.UNRESOLVED


@cython.ccall
def _chain_entry_8616(kind: object, **fields: object) -> dict[str, object]:
    """Build one typed dependency-chain row."""
    entry = {"kind": kind}
    entry.update({key: _jsonable_8616(value) for key, value in fields.items()})
    return entry


@cython.ccall
def _callsite_chain_entries_8616(record: FunctionDiagnosticRecord8616) -> object:
    """Extract per-callsite evidence from typed terminal details.

    Each preserved record contributes its callsite, typed failure and the
    producer fields actually received. Required-but-absent producer fields are
    reported as missing, never fabricated. The first record carrying a failure
    is the chain root; later failed records are downstream consumers of the
    same missing evidence and are marked as such in record order.
    """
    details = record.terminal_details
    if not isinstance(details, Mapping):
        return []
    records = details.get("call_preservations")
    if not isinstance(records, (tuple, list)):
        return []
    entries: list = []
    root_seen = False
    for item in records:
        if not isinstance(item, Mapping):
            entries.append(_chain_entry_8616("callsite", raw=_jsonable_8616(item)))
            continue
        received = sorted(key for key, value in item.items() if value is not None)
        failure = item.get("failure")
        missing = sorted(
            field for field in ("callee", "scope_consumed", "evidence_received")
            if field not in item
        )
        entry = _chain_entry_8616(
            "callsite",
            callsite_addr=item.get("callsite_addr"),
            failure=failure,
            received_evidence=received,
            missing_evidence=missing,
            selector_projection=item.get("selector_projection"),
        )
        if failure is not None:
            if not root_seen:
                entry["chain_role"] = "root"
                root_seen = True
            else:
                entry["chain_role"] = "downstream"
        entries.append(entry)
    return entries


@cython.ccall
def _dependency_chain_8616(record: FunctionDiagnosticRecord8616) -> object:
    """Render the producer's typed detail fields as an ordered chain.

    Order is the producer's own record order — no causality is inferred.
    """
    details = record.terminal_details
    chain: list = [
        _chain_entry_8616(
            "terminal",
            layer=record.terminal_layer,
            function_addr=record.terminal_function_addr,
            message=record.terminal_message,
        )
    ]
    if not isinstance(details, Mapping):
        return chain
    if details.get("failure") is not None or details.get("detail") is not None:
        chain.append(_chain_entry_8616(
            "failure", failure=details.get("failure"), detail=details.get("detail"),
        ))
    if details.get("selector_status") is not None:
        chain.append(_chain_entry_8616(
            "selector", status=details.get("selector_status"),
        ))
    chain.extend(_callsite_chain_entries_8616(record))
    if details.get("application_status") is not None or details.get("call_target_status") is not None:
        chain.append(_chain_entry_8616(
            "application",
            application_status=details.get("application_status"),
            call_target_status=details.get("call_target_status"),
            proof_scope_is_consuming=details.get("proof_scope_is_consuming"),
        ))
    refusals = details.get("jump_refusals")
    if isinstance(refusals, (tuple, list)):
        for refusal in refusals:
            chain.append(_chain_entry_8616("jump_refusal", refusal=refusal))
    return chain


@cython.ccall
def _missing_diagnostics_8616(record: FunctionDiagnosticRecord8616) -> object:
    """List producer fields absent from this record's detail payload."""
    missing: list = []
    details = record.terminal_details
    if not isinstance(details, Mapping):
        # Opaque producer payloads are still supplied data. Only an absent
        # details field on a failure, or a missing terminal record on an
        # unresolved outcome, is a reporting gap.
        if details is None:
            if record.terminal_message is not None:
                missing.append("details")
            elif _record_is_unresolved_8616(record):
                missing.append("terminal_failure")
        if record.status == "timeout" and details is None:
            missing.append("deadline_exhaustion_detail")
        return missing
    for key, _description in _EXPECTED_PRODUCER_FIELDS_8616:
        if key not in details:
            missing.append(key)
    if record.status == "timeout" and "deadline" not in details:
        missing.append("deadline_exhaustion_detail")
    return missing


@cython.ccall
def _record_to_json_8616(record: FunctionDiagnosticRecord8616) -> dict[str, object]:
    """Serialize one record with its rendered dependency chain."""
    unresolved = _record_is_unresolved_8616(record)
    encoded = {
        "record_id": record.record_id,
        "index": record.index,
        "function_addr": _jsonable_8616(record.function_addr),
        "function_addr_hex": hex(record.function_addr) if type(record.function_addr) is int else None,
        "function_name": record.function_name,
        "status": record.status,
        "verdict": record.verdict.value,
        "unresolved": unresolved,
        "failure_stage": record.failure_stage,
        "elapsed_s": record.elapsed,
        "from_cache": record.from_cache,
        "skip_heavy_fallbacks": record.skip_heavy_fallbacks,
        "same_family_retry_stops": record.same_family_retry_stops,
        "fallback_family_labels": list(record.fallback_family_labels),
        "execution_origin": record.execution_origin,
        "tail_validation_status": record.tail_validation_status,
        "tail_validation_modes": list(record.tail_validation_modes),
        "terminal": {
            "message": record.terminal_message,
            "layer": record.terminal_layer,
            "function_addr": _jsonable_8616(record.terminal_function_addr),
        },
        "details": _jsonable_8616(record.terminal_details),
        "chain": _dependency_chain_8616(record),
        "missing_diagnostics": _missing_diagnostics_8616(record),
    }
    return encoded


@cython.ccall
def _module_provenance_8616(module_name: object) -> dict[str, object]:
    """Record the actually-loaded module provenance for one import name.

    Provenance is the loader class and file hash of what executed — never an
    mtime inference. A loaded ``.so`` hash alone cannot prove the extension
    matches current source: only a ``build_cython_vex`` schema-1 build receipt
    (``native_bundle.verified_bundle_directory``) ties the two. Without a
    deployed receipt the correspondence is ``unknown_no_build_receipt``;
    interpreted modules report ``interpreted`` because the loaded file *is*
    the source. Missing or unhashable modules report ``unknown``.
    """
    module = sys.modules.get(module_name)
    entry: dict[str, object] = {
        "kind": "unknown",
        "loader": None,
        "origin": None,
        "origin_sha256": None,
        "source_correspondence": "unknown",
    }
    if module is None:
        entry["kind"] = "not_imported"
        return entry
    # Dynamic boundary (compatibility): modules may lack __loader__/__file__/__path__.
    loader = type(getattr(module, "__loader__", None)).__name__
    # Dynamic boundary (compatibility): modules may lack __file__/__path__.
    origin = getattr(module, "__file__", None) or getattr(module, "__path__", None)
    if isinstance(origin, (list, tuple)):
        origin = origin[0] if origin else None
    entry["loader"] = loader
    entry["origin"] = None if origin is None else str(origin)
    if origin is not None:
        if str(origin).endswith(".so"):
            entry["kind"] = "native"
            entry["source_correspondence"] = "unknown_no_build_receipt"
        else:
            entry["kind"] = "interpreted"
            entry["source_correspondence"] = "interpreted"
        try:
            entry["origin_sha256"] = hashlib.sha256(Path(origin).read_bytes()).hexdigest()
        except OSError:
            entry["kind"] = "unknown"
            entry["source_correspondence"] = "unknown"
    return entry


@cython.ccall
def _cohort_provenance_8616(records: object) -> dict[str, object]:
    """Record loaded-module provenance for layers named by failures.

    Bounded to the distinct layer strings producers emitted; no filesystem
    scan or re-import happens for reporting.
    """
    provenance: dict[str, object] = {}
    layers = sorted(
        {record.terminal_layer for record in records if record.terminal_layer}
    )
    for layer in layers:
        provenance[f"inertia.{layer}"] = _module_provenance_8616(f"inertia.{layer}")
    provenance["inertia.cli"] = _module_provenance_8616("inertia.cli")
    return provenance


@cython.ccall
def export_diagnostics_records_8616() -> object:
    """Serialize retained records for transport across the worker boundary.

    The clean worker's collection dies with its process; the parent merges the
    exported entries through ``import_diagnostics_records_8616`` so its report
    covers every lane identically.
    """
    with _STATE_8616.lock:
        records = list(_STATE_8616.records)
    return [_record_to_json_8616(record) for record in records]


@cython.ccall
def import_diagnostics_records_8616(encoded_records: object) -> cython.longlong:
    """Merge records exported by another lane into this process's report.

    Dedupes on ``record_id`` so the same record cannot be counted twice when
    a result crosses a boundary that already recorded it locally.
    """
    if not isinstance(encoded_records, (list, tuple)):
        return 0
    imported = [entry for entry in encoded_records if isinstance(entry, dict)]
    if not imported:
        return 0
    for entry in imported:
        # Legacy-schema records normalize to a typed verdict at this boundary.
        if "verdict" not in entry:
            entry["verdict"] = "unresolved" if entry.get("unresolved") else "resolved"
    with _STATE_8616.lock:
        fresh = [
            entry
            for entry in imported
            if entry.get("record_id") is None or entry["record_id"] not in _STATE_8616.seen_ids
        ]
        for entry in fresh:
            if entry.get("record_id") is not None:
                _STATE_8616.seen_ids.add(entry["record_id"])
        _STATE_8616.imported_records.extend(fresh)
    return len(fresh)


@cython.ccall
def merge_result_diagnostics_8616(
    result: object,
    *,
    function_addr: object = None,
    function_name: object = None,
) -> None:
    """Merge the diagnostics one transported ``FunctionWorkResult`` carries.

    Every result finalized through ``_finalize_work_result_8616`` attaches its
    encoded record in ``diagnostics_records``; fork/clean-worker lanes pickle
    or serialize the field across the process boundary. A result reaching the
    parent with no attached records was never recorded anywhere (parent-built
    timeout/error results, or lanes that bypass finalization) — record it
    here with the fields the parent can see and let ``missing_diagnostics``
    name the rest honestly.
    """
    if not _STATE_8616.enabled:
        return
    attached = result.diagnostics_records
    if attached:
        import_diagnostics_records_8616(attached)
        return
    record_function_diagnostic_8616(
        index=result.index,
        function_addr=function_addr,
        function_name=function_name,
        status=result.status,
        failure_stage=result.failure_stage,
        elapsed=result.elapsed,
        from_cache=result.from_cache,
        skip_heavy_fallbacks=result.skip_heavy_fallbacks,
        same_family_retry_stops=result.same_family_retry_stops,
        fallback_family_labels=result.fallback_family_labels,
        execution_origin=result.execution_origin,
        tail_validation_snapshot=(
            result.tail_validation if _status_text_8616(result.status) == "validation_failed" else None
        ),
    )


@cython.ccall
def build_failure_diagnostics_report_8616() -> dict[str, object]:
    """Build the machine-readable report from retained records only."""
    with _STATE_8616.lock:
        records = list(_STATE_8616.records)
        imported = list(_STATE_8616.imported_records)
        dropped = _STATE_8616.dropped_records
    status_counts: dict[str, int] = {}
    stage_stats: dict[str, dict[str, object]] = {}
    fallback_attempts: dict[str, int] = {}
    retry_stops_total = 0
    from_cache_count = 0
    elapsed_values: list = []
    missing_union: set = set()
    encoded_records: list = []
    first_unresolved: dict[str, object] | None = None

    def fold(encoded: dict[str, object]) -> None:
        """Fold one encoded record (local or imported) into the totals."""
        nonlocal first_unresolved, retry_stops_total, from_cache_count
        status_text = str(encoded["status"])
        status_counts[status_text] = status_counts.get(status_text, 0) + 1
        if encoded.get("from_cache"):
            from_cache_count += 1
        stops = encoded.get("same_family_retry_stops")
        if isinstance(stops, (int, float)):
            retry_stops_total += int(stops)
        for label in encoded.get("fallback_family_labels") or ():
            fallback_attempts[label] = fallback_attempts.get(label, 0) + 1
        elapsed_value = encoded.get("elapsed_s")
        if isinstance(elapsed_value, (int, float)):
            elapsed_values.append(float(elapsed_value))
        stage_key = encoded.get("failure_stage") or "none"
        stage = stage_stats.setdefault(stage_key, {"count": 0, "total_elapsed_s": 0.0})
        stage["count"] += 1
        if isinstance(elapsed_value, (int, float)):
            stage["total_elapsed_s"] += float(elapsed_value)
        missing_union.update(encoded.get("missing_diagnostics") or ())
        if encoded.get("unresolved") and (
            first_unresolved is None
            or (
                isinstance(encoded.get("index"), int)
                and encoded["index"] < first_unresolved["index"]
            )
        ):
            first_unresolved = encoded

    for record in records:
        encoded = _record_to_json_8616(record)
        encoded_records.append(encoded)
        fold(encoded)
    for entry in imported:
        encoded_records.append(entry)
        fold(entry)
    report: dict[str, object] = {
        "schema": DIAGNOSTICS_SCHEMA_ID_8616,
        "generated_epoch_s": time.time(),
        "pid": os.getpid(),
        "summary": {
            "functions": len(encoded_records),
            "dropped_records": dropped,
            "status_counts": dict(sorted(status_counts.items())),
            "unresolved": sum(1 for item in encoded_records if item["unresolved"]),
            "skipped": sum(1 for item in encoded_records if item.get("verdict") == "skipped"),
        },
        "stage_timings": {
            "by_failure_stage": stage_stats,
            "function_elapsed_s": {
                "count": len(elapsed_values),
                "total": sum(elapsed_values),
                "max": max(elapsed_values) if elapsed_values else None,
            },
        },
        "work_counters": {
            "same_family_retry_stops": retry_stops_total,
            "fallback_family_attempts": dict(sorted(fallback_attempts.items())),
            "from_cache": from_cache_count,
        },
        "first_unresolved": first_unresolved,
        "failures": [item for item in encoded_records if item["unresolved"]],
        "resolved": [
            item for item in encoded_records if item.get("verdict") == "resolved"
        ],
        "skipped": [
            item for item in encoded_records if item.get("verdict") == "skipped"
        ],
        "missing_diagnostics": sorted(missing_union),
        "producer_field_contract": dict(_EXPECTED_PRODUCER_FIELDS_8616),
        "provenance": _cohort_provenance_8616(records),
    }
    return report


@cython.ccall
def _stderr_summary_8616(report: object) -> str:
    """Render a bounded user-facing summary; the JSON report keeps the detail."""
    summary = report["summary"]
    lines = [
        "[diagnostics] functions={functions} unresolved={unresolved} dropped={dropped}".format(
            functions=summary["functions"],
            unresolved=summary["unresolved"],
            dropped=summary["dropped_records"],
        )
    ]
    status_counts = summary["status_counts"]
    if status_counts:
        lines.append("[diagnostics] status: " + ", ".join(
            f"{name}={count}" for name, count in status_counts.items()
        ))
    first = report["first_unresolved"]
    if first is not None:
        terminal = first["terminal"]
        lines.append(
            "[diagnostics] first unresolved: fn={fn} layer={layer} status={status}".format(
                fn=first["function_addr_hex"] or first["function_addr"],
                layer=terminal["layer"],
                status=first["status"],
            )
        )
        root = next(
            (entry for entry in first["chain"] if entry.get("chain_role") == "root"),
            None,
        )
        if root is not None:
            lines.append(
                "[diagnostics] chain root: callsite={cs} failure={failure}".format(
                    cs=root.get("callsite_addr"), failure=root.get("failure"),
                )
            )
        downstream = sum(
            1 for entry in first["chain"] if entry.get("chain_role") == "downstream"
        )
        if downstream:
            lines.append(f"[diagnostics] downstream refusals: {downstream}")
    counters = report["work_counters"]
    if counters["fallback_family_attempts"]:
        top = sorted(
            counters["fallback_family_attempts"].items(), key=lambda item: -item[1]
        )[:3]
        lines.append(
            "[diagnostics] fallback attempts: "
            + ", ".join(f"{label}x{count}" for label, count in top)
        )
    if report["missing_diagnostics"]:
        lines.append(
            "[diagnostics] missing producer fields: "
            + ", ".join(report["missing_diagnostics"])
        )
    return "\n".join(lines)


@cython.ccall
def emit_failure_diagnostics_8616() -> object:
    """Persist the JSON report and print the bounded stderr summary once.

    Returns the written path or ``None``. A write failure is reported to
    stderr and never aborts the run; it is not silently swallowed.
    """
    if not _STATE_8616.enabled or _STATE_8616.emitted:
        return None
    with _STATE_8616.lock:
        _STATE_8616.emitted = True
        has_records = bool(_STATE_8616.records or _STATE_8616.imported_records)
        report_path = _STATE_8616.report_path
        stderr_summary = _STATE_8616.stderr_summary
    if not has_records:
        return None
    report = build_failure_diagnostics_report_8616()
    path = report_path
    if path is None:
        path = Path.cwd() / _DEFAULT_REPORT_DIR_8616 / f"run-{os.getpid()}.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(report, sort_keys=True, indent=1, default=str) + "\n",
            encoding="utf-8",
        )
    except OSError as ex:
        print(f"[diagnostics] report write failed: {type(ex).__name__}: {ex}", file=sys.stderr)
        path = None
    if stderr_summary:
        print(_stderr_summary_8616(report), file=sys.stderr)
        if path is not None:
            print(f"[diagnostics] report: {path}", file=sys.stderr)
        sys.stderr.flush()
    return path
