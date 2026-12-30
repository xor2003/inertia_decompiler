from __future__ import annotations

import json
import sys
from enum import Enum
from types import SimpleNamespace

import pytest

from inertia.cli.failure_diagnostics import (
    build_failure_diagnostics_report_8616,
    configure_failure_diagnostics_8616,
    emit_failure_diagnostics_8616,
    export_diagnostics_records_8616,
    import_diagnostics_records_8616,
    merge_result_diagnostics_8616,
    record_function_diagnostic_8616,
    reset_failure_diagnostics_for_tests_8616,
)


@pytest.fixture(autouse=True)
def _reset_diagnostics() -> object:
    reset_failure_diagnostics_for_tests_8616()
    yield
    reset_failure_diagnostics_for_tests_8616()


class _FakeStatus(Enum):
    REFUSED = "refused"
    PROVEN = "proven"


def _terminal(details: object = None, *, layer: str = "ir", function_addr: int = 0x23F3) -> SimpleNamespace:
    """A TerminalDecompileFailure8616-shaped producer object."""
    return SimpleNamespace(
        message="declared entry scoped CFG is unproved",
        layer=layer,
        function_addr=function_addr,
        details=details,
    )


def _record(index: int, **kwargs: object) -> object:
    kwargs.setdefault("status", "ok")
    return record_function_diagnostic_8616(
        index=index,
        function_addr=0x1000 + index * 0x10,
        function_name=f"sub_{0x1000 + index * 0x10:x}",
        **kwargs,
    )


def test_resolved_result_records_attempts_without_terminal() -> None:
    _record(1, status="ok", fallback_family_labels=("structured", "direct_addr"), elapsed=1.25)
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["functions"] == 1
    assert report["summary"]["unresolved"] == 0
    assert report["first_unresolved"] is None
    resolved = report["resolved"][0]
    assert resolved["status"] == "ok"
    assert resolved["unresolved"] is False
    assert report["work_counters"]["fallback_family_attempts"] == {
        "direct_addr": 1,
        "structured": 1,
    }
    assert report["stage_timings"]["function_elapsed_s"]["total"] == 1.25


def test_first_unresolved_is_earliest_in_work_order() -> None:
    _record(1, status="ok")
    _record(
        2,
        status="validation_failed",
        terminal_failure=_terminal({"failure": _FakeStatus.REFUSED, "detail": "scope unbound"}),
    )
    _record(3, status="timeout", failure_stage="decompilation", elapsed=120.0)
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["unresolved"] == 2
    first = report["first_unresolved"]
    assert first is not None
    assert first["index"] == 2
    assert first["status"] == "validation_failed"
    assert first["details"]["failure"] == {
        "enum": "_FakeStatus",
        "member": "REFUSED",
        "value": "refused",
    }
    assert first["details"]["detail"] == "scope unbound"
    assert first["terminal"]["layer"] == "ir"
    assert first["terminal"]["function_addr"] == 0x23F3


def test_callsite_chain_marks_root_then_downstream() -> None:
    """Missing call evidence at 9 sites depending on one earlier call."""
    records = [
        {"callsite_addr": 0x23F9, "failure": "call_boundary_unproven", "selector_projection": True}
    ] + [
        {"callsite_addr": 0x23F9 + i * 5, "failure": "call_boundary_unproven", "selector_projection": True}
        for i in range(1, 9)
    ]
    _record(
        1,
        status="validation_failed",
        terminal_failure=_terminal({"failure": "application_empty", "call_preservations": records}),
    )
    report = build_failure_diagnostics_report_8616()
    chain = report["first_unresolved"]["chain"]
    callsites = [entry for entry in chain if entry["kind"] == "callsite"]
    assert len(callsites) == 9
    assert callsites[0]["chain_role"] == "root"
    assert callsites[0]["callsite_addr"] == 0x23F9
    assert all(entry["chain_role"] == "downstream" for entry in callsites[1:])
    assert all("selector_projection" in entry["received_evidence"] for entry in callsites)
    assert all("callee" in entry["missing_evidence"] for entry in callsites)


def test_selector_status_and_scope_consumption_rendered() -> None:
    _record(
        1,
        status="validation_failed",
        terminal_failure=_terminal({
            "failure": "scope_unbound",
            "selector_status": _FakeStatus.REFUSED,
            "application_status": "empty",
            "call_target_status": "unresolved",
            "proof_scope_is_consuming": False,
        }),
    )
    report = build_failure_diagnostics_report_8616()
    chain = report["first_unresolved"]["chain"]
    kinds = [entry["kind"] for entry in chain]
    assert "selector" in kinds and "application" in kinds
    application = next(entry for entry in chain if entry["kind"] == "application")
    assert application["proof_scope_is_consuming"] is False
    selector = next(entry for entry in chain if entry["kind"] == "selector")
    assert selector["status"] == {"enum": "_FakeStatus", "member": "REFUSED", "value": "refused"}


def test_missing_producer_fields_listed_honestly() -> None:
    _record(1, status="validation_failed", terminal_failure=_terminal({"failure": "scope_unbound"}))
    _record(2, status="timeout", failure_stage="decompilation")
    report = build_failure_diagnostics_report_8616()
    missing = set(report["missing_diagnostics"])
    assert "obligations" in missing
    assert "admission" in missing
    assert "deadline" in missing
    assert "deadline_exhaustion_detail" in missing
    assert "callee" in missing
    assert report["producer_field_contract"]["obligations"]
    # The timeout record carried no details — still recorded, no invented data.
    timeout_record = next(item for item in report["failures"] if item["status"] == "timeout")
    assert timeout_record["details"] is None
    assert timeout_record["missing_diagnostics"]


@pytest.fixture
def changed_tail_validation() -> dict[str, dict[str, object]]:
    summary = (
        "destructive rejected postprocess delta in unknown: "
        "call_interfaces: call stack input positions unproven"
    )
    return {
        "structuring": {
            "status": "stable",
            "mode": "live_out",
            "summary_text": "no observable whole-tail changes",
        },
        "postprocess": {
            "status": "changed",
            "mode": "live_out",
            "summary_text": summary,
            "verdict": "postprocess whole-tail validation [live_out] changed: " + summary,
            "semantic_failures": {
                "call_interfaces": ["call_stack_input_missing@0x1011", "call_stack_input_missing@0x1020"],
            },
        },
    }


@pytest.mark.parametrize("skip_heavy_fallbacks", [False, True])
def test_validation_failure_reports_changed_postprocess_snapshot(
    changed_tail_validation: dict[str, dict[str, object]], skip_heavy_fallbacks: bool,
) -> None:
    _record(1, status="validation_failed", skip_heavy_fallbacks=skip_heavy_fallbacks,
            tail_validation_snapshot=changed_tail_validation)
    report = build_failure_diagnostics_report_8616()
    first = report["first_unresolved"]
    postprocess = changed_tail_validation["postprocess"]

    assert first["terminal"] == {
        "layer": "postprocess", "message": postprocess["summary_text"], "function_addr": 0x1010,
    }
    assert first["details"]["semantic_failures"] == postprocess["semantic_failures"]
    assert first["skip_heavy_fallbacks"] is skip_heavy_fallbacks
    assert "terminal_failure" not in first["missing_diagnostics"]
    assert "terminal_failure" not in report["missing_diagnostics"]


def test_explicit_terminal_failure_takes_precedence_over_validation_snapshot(
    changed_tail_validation: dict[str, dict[str, object]],
) -> None:
    failure = _terminal({"failure": "scope_unbound"})
    _record(1, status="validation_failed", terminal_failure=failure,
            tail_validation_snapshot=changed_tail_validation)

    first = build_failure_diagnostics_report_8616()["first_unresolved"]
    assert first["terminal"] == {
        "layer": failure.layer, "message": failure.message, "function_addr": failure.function_addr,
    }
    assert first["details"] == failure.details


def test_stable_validation_snapshot_does_not_invent_terminal_failure(
    changed_tail_validation: dict[str, dict[str, object]],
) -> None:
    _record(1, status="validation_failed",
            tail_validation_snapshot={"structuring": changed_tail_validation["structuring"]})

    first = build_failure_diagnostics_report_8616()["first_unresolved"]
    assert first["terminal"] == {"layer": None, "message": None, "function_addr": None}
    assert first["details"] is None
    assert "terminal_failure" in first["missing_diagnostics"]


def test_json_roundtrip_preserves_typed_detail() -> None:
    _record(
        1,
        status="validation_failed",
        terminal_failure=_terminal({
            "failure": _FakeStatus.REFUSED,
            "call_preservations": (
                {"callsite_addr": 0x23F9, "failure": "callee_incomplete", "selector_projection": True},
            ),
        }),
    )
    report = build_failure_diagnostics_report_8616()
    encoded = json.dumps(report, sort_keys=True, default=str)
    decoded = json.loads(encoded)
    failure = decoded["first_unresolved"]["details"]["failure"]
    assert failure["enum"] == "_FakeStatus" and failure["member"] == "REFUSED"
    callsite = next(
        entry for entry in decoded["first_unresolved"]["chain"] if entry["kind"] == "callsite"
    )
    assert callsite["callsite_addr"] == 0x23F9
    assert callsite["failure"] == "callee_incomplete"


def test_emit_writes_report_and_bounded_summary(tmp_path, capsys) -> None:
    report_path = tmp_path / "diag.json"
    configure_failure_diagnostics_8616(report_path=report_path)
    _record(1, status="ok", elapsed=0.5)
    _record(
        2,
        status="validation_failed",
        terminal_failure=_terminal({
            "failure": "scope_unbound",
            "call_preservations": (
                {"callsite_addr": 0x23F9, "failure": "call_boundary_unproven"},
                {"callsite_addr": 0x23FE, "failure": "call_boundary_unproven"},
            ),
        }),
    )
    emitted = emit_failure_diagnostics_8616()
    assert emitted == report_path
    decoded = json.loads(report_path.read_text(encoding="utf-8"))
    assert decoded["schema"] == "inertia-failure-diagnostics/1"
    assert decoded["summary"]["unresolved"] == 1
    out = capsys.readouterr().err
    assert "first unresolved" in out
    assert "chain root" in out
    assert "downstream refusals: 1" in out
    assert str(report_path) in out
    assert len(out.splitlines()) <= 12
    # Emission is once-only.
    assert emit_failure_diagnostics_8616() is None


def test_emit_no_records_is_silent(tmp_path, capsys) -> None:
    configure_failure_diagnostics_8616(report_path=tmp_path / "diag.json")
    assert emit_failure_diagnostics_8616() is None
    assert not (tmp_path / "diag.json").exists()
    assert capsys.readouterr().err == ""


def test_provenance_records_loaded_modules() -> None:
    _record(
        1,
        status="validation_failed",
        terminal_failure=_terminal({"failure": "scope_unbound"}, layer="ir"),
    )
    report = build_failure_diagnostics_report_8616()
    provenance = report["provenance"]
    assert "inertia.cli" in provenance
    assert "inertia.ir" in provenance
    entry = provenance["inertia.cli"]
    assert entry["kind"] in ("native", "interpreted", "unknown", "not_imported")
    if entry["kind"] in ("native", "interpreted"):
        assert entry["origin_sha256"] and entry["origin"]
        assert entry["loader"]


def test_non_mapping_terminal_details_reported_without_invention() -> None:
    _record(
        1,
        status="validation_failed",
        terminal_failure=_terminal("opaque detail payload"),
    )
    report = build_failure_diagnostics_report_8616()
    record = report["first_unresolved"]
    assert record["details"] == "opaque detail payload"
    assert record["chain"][0]["kind"] == "terminal"
    assert "details" not in record["missing_diagnostics"]


def test_record_cap_bounds_collection() -> None:
    import inertia.cli.failure_diagnostics as diagnostics

    for index in range(3):
        _record(index)
    diagnostics._STATE_8616.dropped_records += 1  # simulate overflow bookkeeping
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["functions"] == 3
    assert report["summary"]["dropped_records"] == 1


def test_worker_record_export_import_roundtrip() -> None:
    """Records exported by a worker lane fold into the parent's report."""
    _record(0, status="ok")
    _record(
        1,
        status="refused",
        terminal_failure=_terminal({"callsite_addr": 0x23F9, "reason": "SCOPE_UNBOUND"}),
    )
    exported = export_diagnostics_records_8616()
    reset_failure_diagnostics_for_tests_8616()
    _record(0, status="ok")
    assert import_diagnostics_records_8616(exported) == 2
    assert import_diagnostics_records_8616("not-a-list") == 0
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["functions"] == 3
    assert report["summary"]["status_counts"] == {"ok": 2, "refused": 1}
    first = report["first_unresolved"]
    assert first["details"]["reason"] == "SCOPE_UNBOUND"
    assert len(report["failures"]) == 1
    assert len(report["resolved"]) == 2


def _load_source_module(name: str, relpath: str) -> object:
    """Load one owned module from source under its real import name.

    Registering in ``sys.modules`` before exec keeps pickle identity correct:
    a forked child resolves ``name.ClassName`` to this same source module.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, relpath)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    assert module.__file__.endswith(".py"), f"{name} must load from source"
    return module


@pytest.fixture(scope="module")
def source_modules() -> object:
    """Pinned coherent source cohort for boundary tests.

    The deployed ``.so`` cohort predates ``diagnostics_records``; the boundary
    tests exercise the real new constructor, so both owned modules load from
    source. ``cli_core`` is loaded after ``work_items`` so its import binds the
    source contract. Exact ``sys.modules`` entries restore on teardown.
    """
    originals = {}
    for name, relpath in (
        ("inertia.cli.work_items", "inertia/cli/work_items.py"),
        ("inertia.cli.cli_core", "inertia/cli/cli_core.py"),
    ):
        originals[name] = sys.modules.get(name)
        _load_source_module(name, relpath)
    yield {
        "work_items": sys.modules["inertia.cli.work_items"],
        "cli_core": sys.modules["inertia.cli.cli_core"],
    }
    for name, original in originals.items():
        if original is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = original


def _fork_child_result(FunctionWorkResult: object) -> object:
    """Replicate _finalize's attach inside a real forked worker.

    Returns a FunctionWorkResult through the production pickle boundary; the
    encoded diagnostics record attached here is the only copy that survives
    the child's exit.
    """
    from inertia.cli.fork_timeout import run_with_timeout_in_fork

    def _child() -> object:
        encoded = record_function_diagnostic_8616(
            index=7,
            function_addr=0x23F3,
            function_name="fn_23f3",
            status="refused",
            terminal_failure=_terminal({"callsite_addr": 0x23F9, "reason": "SCOPE_UNBOUND"}),
        )
        return FunctionWorkResult(
            index=7, status="refused", payload=None, debug_output="",
            function=None, function_cfg=None,
            diagnostics_records=(encoded,),
        )

    return run_with_timeout_in_fork(_child, timeout=60)


def test_fork_lane_result_transports_diagnostics(source_modules) -> None:
    """The fork IPC lane carries child diagnostics on FunctionWorkResult."""
    import os

    result = _fork_child_result(source_modules["work_items"].FunctionWorkResult)
    assert type(result).__module__ == "inertia.cli.work_items"
    merge_result_diagnostics_8616(result, function_addr=0x23F3, function_name="fn_23f3")
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["functions"] == 1
    failure = report["failures"][0]
    assert failure["details"]["reason"] == "SCOPE_UNBOUND"
    assert failure["function_addr_hex"] == "0x23f3"
    assert not failure["record_id"].startswith(f"{os.getpid()}:")


def test_serial_worker_json_boundary_transports(source_modules, tmp_path) -> None:
    """The real write/read result path carries diagnostics through JSON."""
    from types import SimpleNamespace

    cli_core = source_modules["cli_core"]
    work_items = source_modules["work_items"]
    encoded = record_function_diagnostic_8616(
        index=4,
        function_addr=0x26FA,
        function_name="fn_26fa",
        status="error",
        failure_stage="decompilation",
        terminal_failure=_terminal({"reason": "call_boundary_unproven", "callsite_addr": 0x23F9}),
    )
    result = work_items.FunctionWorkResult(
        index=4, status="error", payload="/* decompile failed */", debug_output="",
        function=None, function_cfg=None,
        diagnostics_records=(encoded,),
    )
    result_path = tmp_path / "26fa.result.json"
    cli_core._write_serial_clean_worker_result_8616(result, project=None, result_path=result_path)

    reset_failure_diagnostics_for_tests_8616()
    item = SimpleNamespace(
        index=4, function=SimpleNamespace(addr=0x26FA, name="fn_26fa"), function_cfg=None,
    )
    rebuilt = cli_core._read_serial_clean_worker_result_8616(
        result_path, item=item, debug_output="",
    )
    assert rebuilt.diagnostics_records
    merge_result_diagnostics_8616(rebuilt, function_addr=0x26FA, function_name="fn_26fa")
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["functions"] == 1
    failure = report["failures"][0]
    assert failure["details"]["reason"] == "call_boundary_unproven"
    assert failure["verdict"] == "unresolved"


def test_merge_records_parent_side_when_nothing_transported() -> None:
    """A result reaching the parent unrecorded gets an honest sparse record."""
    from types import SimpleNamespace

    result = SimpleNamespace(
        index=3, status="timeout", failure_stage="decompilation", elapsed=120.0,
        from_cache=False, skip_heavy_fallbacks=False, same_family_retry_stops=0,
        fallback_family_labels=(), execution_origin=None,
        diagnostics_records=(),
    )
    merge_result_diagnostics_8616(result, function_addr=0x26FA, function_name="fn_26fa")
    report = build_failure_diagnostics_report_8616()
    failure = report["first_unresolved"]
    assert failure["status"] == "timeout"
    assert "terminal_failure" in failure["missing_diagnostics"]
    assert "deadline_exhaustion_detail" in failure["missing_diagnostics"]


def test_merge_dedupes_already_recorded_id() -> None:
    """Local records attached to a result are not counted twice on merge."""
    from types import SimpleNamespace

    encoded = _record(0, status="ok")
    result = SimpleNamespace(diagnostics_records=(encoded,))
    merge_result_diagnostics_8616(result)
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["functions"] == 1


def test_native_provenance_correspondence_is_unknown_without_receipt(tmp_path, monkeypatch) -> None:
    """A loaded .so never implies source correspondence without a receipt."""
    import sys

    import inertia.cli.failure_diagnostics as diagnostics

    origin = tmp_path / "fixture.so"
    origin.write_bytes(b"native provenance fixture")
    monkeypatch.setitem(sys.modules, "fixture_native", SimpleNamespace(__file__=str(origin)))
    native = diagnostics._module_provenance_8616("fixture_native")
    assert native["kind"] == "native"
    assert native["source_correspondence"] == "unknown_no_build_receipt"
    source = diagnostics._module_provenance_8616("inertia.cli.failure_diagnostics")
    assert source["kind"] == "interpreted"
    assert source["source_correspondence"] == "interpreted"


def test_tail_validation_modes_mark_helper_model_evidence() -> None:
    """Model-derived validation stays labeled, not read as binary validation."""
    _record(
        0, status="ok",
        tail_validation_status="stable",
        tail_validation_modes=("helper_model",),
    )
    report = build_failure_diagnostics_report_8616()
    record = report["resolved"][0]
    assert record["tail_validation_modes"] == ["helper_model"]


def test_skipped_status_is_separate_verdict_not_resolved() -> None:
    """A skipped function is an intentional non-attempt, never a success."""
    _record(0, status="skipped")
    _record(1, status="ok")
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["skipped"] == 1
    assert len(report["skipped"]) == 1
    assert len(report["resolved"]) == 1
    assert report["skipped"][0]["verdict"] == "skipped"
    assert report["skipped"][0]["unresolved"] is False


def test_skipped_with_terminal_failure_stays_unresolved() -> None:
    """A terminal failure cannot disappear behind a skipped status."""
    _record(
        0, status="skipped",
        terminal_failure=_terminal({"reason": "admission_expired"}),
    )
    report = build_failure_diagnostics_report_8616()
    assert report["summary"]["unresolved"] == 1
    assert report["summary"]["skipped"] == 0
    failure = report["failures"][0]
    assert failure["status"] == "skipped"
    assert failure["verdict"] == "unresolved"
    assert failure["details"]["reason"] == "admission_expired"


def test_missing_status_records_unresolved_honestly() -> None:
    """A result with no status text is unresolved, not silently resolved."""
    _record(0, status=None)
    report = build_failure_diagnostics_report_8616()
    failure = report["first_unresolved"]
    assert failure["verdict"] == "unresolved"
    assert failure["status"] == "None"


def test_emit_default_writes_run_report_under_cache(tmp_path, capsys, monkeypatch) -> None:
    """Without --diagnostics-report, emit still retains a machine report."""
    monkeypatch.delenv("INERTIA_DIAGNOSTICS_REPORT", raising=False)
    monkeypatch.chdir(tmp_path)
    _record(0, status="ok")
    emitted = emit_failure_diagnostics_8616()
    expected_dir = tmp_path / ".cache" / "inertia-diagnostics"
    assert emitted is not None
    assert emitted.parent == expected_dir
    assert emitted.name.startswith("run-")
    decoded = json.loads(emitted.read_text(encoding="utf-8"))
    assert decoded["schema"] == "inertia-failure-diagnostics/1"
    assert decoded["summary"]["functions"] == 1


def test_direct_worker_transports_terminal_cause(source_modules, tmp_path):
    """A direct-address clean worker must retain the cause through parent import."""
    cli = source_modules["cli_core"]
    run = cli._DirectAddrCliRun8616(context=None)
    run.status = "validation_failed"
    run.func = SimpleNamespace(addr=0x26FA, name="fn_26fa")
    run.payload = "opaque failure"
    run.direct_debug_output = ""
    run.direct_project = SimpleNamespace()
    run.direct_tail_validation_snapshot = {"status": "failed"}
    run._elapsed = 1.25
    run._byte_count = 2
    run._block_count = 1
    run.direct_terminal_failure = _terminal(
        {"refusals": [{"kind": "terminal_jump_selector_window_unproved", "block_addr": 0x26FB}]},
        layer="semantics", function_addr=0x26FA,
    )
    assert run.run_8616_part5_8616_b0() is None
    path = tmp_path / "failure.result.json"
    cli._write_serial_clean_worker_result_8616(run.direct_result, project=None, result_path=path)
    reset_failure_diagnostics_for_tests_8616()
    item = SimpleNamespace(index=4, function=run.func, function_cfg=None)
    result = cli._read_serial_clean_worker_result_8616(path, item=item, debug_output="")
    merge_result_diagnostics_8616(result, function_addr=run.func.addr, function_name=run.func.name)
    report = build_failure_diagnostics_report_8616()
    summary, failures = report["summary"], report["failures"]
    assert isinstance(summary, dict) and summary["functions"] == 1
    assert isinstance(failures, list) and len(failures) == 1
    failure = failures[0]
    assert failure["terminal"]["layer"] == "semantics"
    assert failure["details"]["refusals"][0]["block_addr"] == 0x26FB
    assert failure["index"] == 4
    assert failure["execution_origin"] == "clean_process"


@pytest.mark.parametrize(
    ("first", "last", "expected", "layer"),
    [
        ("stable", "changed", "changed", "postprocess"),
        ("changed", "changed", "changed", "structuring"),
        ("conditional", "changed", "changed", "postprocess"),
        ("conditional", "conditional", "conditional", None),
        ("stable", "stable", None, None),
    ],
)
def test_parent_retains_unattached_validation_evidence(first, last, expected, layer):
    """A conditional stage alone cannot identify the terminal cause."""
    result = SimpleNamespace(
        index=1, status="validation_failed", failure_stage=None, elapsed=0.1,
        from_cache=False, skip_heavy_fallbacks=False, same_family_retry_stops=0,
        fallback_family_labels=(), execution_origin="clean_process",
        diagnostics_records=(),
        tail_validation={
            "structuring": {"status": first, "mode": "live_out", "summary_text": "first"},
            "postprocess": {"status": last, "mode": "helper_model", "verdict": "last"},
        },
    )
    merge_result_diagnostics_8616(result, function_addr=123)
    failure = build_failure_diagnostics_report_8616()["first_unresolved"]
    assert failure["tail_validation_modes"] == ["helper_model", "live_out"]
    assert failure["tail_validation_status"] == expected
    assert failure["terminal"]["layer"] == layer
    assert ("terminal_failure" in failure["missing_diagnostics"]) == (layer is None)
