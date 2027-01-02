"""Focused checks for the declared entry replay diagnostic."""

from types import SimpleNamespace
from typing import cast

import pytest

from inertia.pipeline.errors import PipelineHardError
from tests.ir.test_declared_entry_pipeline_attach import installed_leaf as installed_leaf
from tools.dev import repro_entry_projection as probe


def test_warm_replay_keeps_modes_separate_and_stops_at_first_failure(monkeypatch):
    view = SimpleNamespace(boundary=object(), source_artifact=object())
    entry = cast(probe.DeclaredEntryPipeline8616, SimpleNamespace(scope=object(), view=view))
    target = probe.EntryProjectionMode8616.CALL_TARGETS
    control = probe.EntryProjectionMode8616.CONTROL_ONLY
    failure = probe.IRBoundaryCoverageFailure8616.PROJECT_MISMATCH
    modes = []

    def consume(project, boundary, artifact, scoped_view, scope, *, projection_mode):
        assert (boundary, artifact, scoped_view, scope) == (view.boundary, view.source_artifact, view, entry.scope)
        modes.append(projection_mode)
        cause = failure if len(modes) == 3 else None
        return SimpleNamespace(coverage=SimpleNamespace(failure=cause), projection=None if cause else object())

    monkeypatch.setattr(probe, "consume_scoped_ir_boundary_projection_8616", consume)
    rows = probe.replay(object(), entry, target)
    assert modes == [target, control, target]
    assert [row.iteration for row in rows] == [1, 1, 2]
    assert rows[-1].failure is failure
    assert all(row.elapsed_s >= 0 for row in rows)


def test_control_only_replays_once_per_iteration(monkeypatch):
    view = SimpleNamespace(boundary=object(), source_artifact=object())
    entry = cast(probe.DeclaredEntryPipeline8616, SimpleNamespace(scope=object(), view=view))
    result = SimpleNamespace(coverage=SimpleNamespace(failure=None), projection=object())
    monkeypatch.setattr(probe, "consume_scoped_ir_boundary_projection_8616", lambda *a, **kw: result)
    rows = probe.replay(object(), entry, probe.EntryProjectionMode8616.CONTROL_ONLY)
    assert [row.iteration for row in rows] == [1, 2]
    assert all(row.failure is None for row in rows)


def test_missing_projection_is_not_a_successful_replay(monkeypatch):
    view = SimpleNamespace(boundary=object(), source_artifact=object())
    entry = cast(probe.DeclaredEntryPipeline8616, SimpleNamespace(scope=object(), view=view))
    result = SimpleNamespace(coverage=SimpleNamespace(failure=None), projection=None)
    monkeypatch.setattr(probe, "consume_scoped_ir_boundary_projection_8616", lambda *a, **kw: result)
    with pytest.raises(RuntimeError, match="no projection"):
        probe.replay(object(), entry, probe.EntryProjectionMode8616.CONTROL_ONLY)


@pytest.mark.parametrize("tail", [False, True])
def test_setup_refusal_preserves_structured_cause_and_exception(monkeypatch, tmp_path, capsys, tail):
    import json
    import sys
    from hashlib import sha256

    binary = tmp_path / "fixture.exe"
    binary.write_bytes(b"MZ")
    declaration = tmp_path / "fixture.json"
    declaration.write_bytes(b"{}")
    monkeypatch.setattr(sys, "argv", ["probe", str(binary), str(declaration), "0x42", *(["--tail-premise"] if tail else [])])
    boot = SimpleNamespace(image=SimpleNamespace(load_segment=0), entry=SimpleNamespace(linear=lambda: 0))
    monkeypatch.setattr(probe, "read_project_input", lambda *a: SimpleNamespace(boot=boot))
    monkeypatch.setattr("inertia.cli.project_loading._build_project", lambda *a, **kw: object())
    failure = PipelineHardError("refusal", layer="ir", function_addr=66, details={"pending": [67]})

    def refuse(*args):
        raise failure

    monkeypatch.setattr(probe, "tail_premise" if tail else "prepare_declared_entry_pipeline_8616", refuse)
    with pytest.raises(PipelineHardError) as caught:
        probe.main()
    assert caught.value is failure
    report = json.loads(capsys.readouterr().out)
    assert report["details"] == {"pending": [67]}
    assert report["binary_sha256"] == sha256(b"MZ").hexdigest()
    assert report["declaration_sha256"] == sha256(b"{}").hexdigest()
    assert report["census_summary"] == {"first_exhaustion": None, "first_deadline": None, "repeated_sites": []}
    assert report["function_addr"] == report["address"] == 66


def test_unproved_entry_keeps_selector_budget_and_obligation_coordinates() -> None:
    from inertia.ir.declared_entry_pipeline import UnprovedDeclaredEntry8616
    from inertia.ir.declared_selector_invariant import (
        Cohort,
        DeclaredSegmentInvariant,
        InvariantStatus,
        Obligation,
        ObligationKind,
    )
    from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616

    with segment_call_dependency_traversal_scope_8616() as traversal:
        traversal.census_work_units = 123
        empty = Cohort(0, 0, 0, 0)
        selector = DeclaredSegmentInvariant(
            stores=empty, controls=empty, surfaces=empty, store_rows=(), call_edges=(), terminal_edges=(),
            fetched_span_count=0, bound_entry_selectors={}, declared_entry=66, admission=None,
            status=InvariantStatus.REFUSED, work_units=9, shared_work_units=0,
            obligations=(Obligation(ObligationKind.BUDGET_EXCEEDED, 66, None, "shared"),),
        )
    entry = cast(UnprovedDeclaredEntry8616, SimpleNamespace(
        view=SimpleNamespace(failure=None), selector_scope=selector,
    ))
    report = probe.unproved_details(entry)
    assert report["selector_status"] == "refused"
    assert report["work_units"] == 9
    assert report["shared_work_units"] == 123
    assert report["obligations"] == [
        {"kind": "budget_exceeded", "function_addr": 66, "instruction_addr": None, "detail": "shared"},
    ]


def test_first_census_limit_preserves_local_and_shared_order():
    from dataclasses import replace

    ok = probe.InvocationCensusObservation8616(1, 2, None, None, 20, 20, 80, 100, 1, 1, 1, 1, 0, 0.1)
    refused = replace(ok, failure=probe.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED)
    local = replace(refused, function_addr=3, local_work_units=21, shared_work_units=98)
    shared = replace(refused, shared_work_units=101)
    nested = replace(shared, caller_edge=(10, 11))
    for failure, key in ((probe.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED, "first_exhaustion"),
                         (probe.Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED, "first_deadline")):
        stop = probe.census_summary([replace(nested, failure=failure)])[key]
        assert (stop["caller_function_addr"], stop["caller_callsite_addr"]) == (10, 11)
    assert probe.census_summary([ok])["first_exhaustion"] is None
    report = probe.census_summary([ok, ok, local, shared])
    assert report["first_exhaustion"] == {"index": 2, "local_excess": 1, "shared_excess": 0}
    assert report["repeated_sites"] == [{"function_addr": 1, "callsite_addr": 2, "visits": 3}]
    assert probe.census_summary([shared])["first_exhaustion"] == {
        "index": 0, "local_excess": 0, "shared_excess": 1,
    }
    # A nested refusal may surface before the parent's own limits were reached.
    assert probe.census_summary([refused])["first_exhaustion"] == {
        "index": 0, "local_excess": 0, "shared_excess": 0,
    }


@pytest.mark.parametrize("lane", ["conditions", "near"])
def test_declared_diagnostics_use_finalized_cli_project(monkeypatch, tmp_path, lane):
    """All declared diagnostics require CLI lifter and compiler helper setup."""
    from inertia.cli import project_loading
    from tools.dev import repro_condition_registers, repro_near_call_stack_effect
    from tools.dosunit.catalog import real16_declared_input

    binary, declared = tmp_path / "fixture.exe", tmp_path / "fixture.json"
    binary.write_bytes(b"MZ")
    boot = SimpleNamespace(image=SimpleNamespace(load_segment=0x100), entry=SimpleNamespace(linear=lambda: 0x1020))

    def read(*_):
        return SimpleNamespace(boot=boot)

    def stop(path, *, real16_declared_input, force_blob, base_addr, entry_point):
        assert (path, real16_declared_input) == (binary, declared)
        assert (force_blob, base_addr, entry_point) == (False, 0x100, 0x1020)
        raise PipelineHardError("verified loader", layer="ir", function_addr=0x1020)

    monkeypatch.setattr(project_loading, "_build_project", stop)
    monkeypatch.setattr(real16_declared_input, "read_declared_real16_input_8616", read)
    monkeypatch.setattr(repro_condition_registers, "read_declared_real16_input_8616", read)
    with pytest.raises(PipelineHardError, match="verified loader"):
        if lane == "conditions":
            repro_condition_registers._scan(binary, declared)
        else:
            repro_near_call_stack_effect._probe(binary, declared, [], None)


@pytest.mark.parametrize("flag,key", [("--switch-dispatch", "switch_dispatch"), ("--near-return", "near_return"),
                                      ("--switch-entry-guard", "switch_dispatch"),
                                      ("--call-path", "call_path")])
def test_cli_refuses_undeclared_head(monkeypatch, tmp_path, capsys, flag, key):
    """A loaded project alone cannot authorize a switch replay."""
    import json
    import sys

    from inertia.ir.declared_call_path import CallPathFailure8616
    from inertia.ir.declared_return_replay import ReturnFailure8616
    from inertia.ir.declared_switch_dispatch import SwitchFailure8616

    binary = tmp_path / "fixture.exe"
    binary.write_bytes(b"MZ")
    boot = SimpleNamespace(image=SimpleNamespace(load_segment=0x100), entry=SimpleNamespace(linear=lambda: 0x1020))
    monkeypatch.setattr(probe, "read_project_input", lambda *_: SimpleNamespace(boot=boot))
    monkeypatch.setattr(probe.project_loading, "_build_project", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(sys, "argv", ["probe", str(binary), str(binary), "0x1020", flag])
    assert probe.main() == 1
    report = json.loads(capsys.readouterr().out)
    assert report["address"] == 0x1020
    if key == "call_path":
        assert report[key]["failure"] == CallPathFailure8616.AUTHORITY
        assert report[key]["root"] is None and not report[key]["calls"]
        return
    expected = ReturnFailure8616.AUTHORITY if key == "near_return" else SwitchFailure8616.AUTHORITY
    assert report[key]["failure"] == expected
    assert not report[key]["registers" if key == "near_return" else "targets"]


@pytest.mark.parametrize("changed", [False, True])
def test_tail_premise_checks_the_live_projection(installed_leaf, monkeypatch, changed):
    """Measure a real pipeline prefix and reject an image changed before premise consumption."""
    from inertia.validation import declared_entry_premise

    project, _, _ = installed_leaf
    observe = declared_entry_premise.collect_entry_premise_8616
    if changed:
        def invalidate(project, codegen):
            project.loader.memory.store(0x1020, b"\x90")
            return observe(project, codegen)

        monkeypatch.setattr(declared_entry_premise, "collect_entry_premise_8616", invalidate)
    report = probe.tail_premise(project, 0x1020)
    assert report.conditional is (not changed)
    assert report.receipt is not None
    expected = declared_entry_premise.EntryPremiseStatus8616
    assert report.receipt.status is (expected.REFUSED if changed else expected.CONDITIONAL)
    assert report.prefix_s >= 0 and report.fingerprint_s >= 0 and report.premise_s >= 0
    assert report.to_dict()["receipt"] == report.receipt.to_dict()


def _boot_launch(tmp_path, code):
    """Bind a small executable to an authentic launch receipt for the CLI."""
    import struct

    from tools.compiler_toolchain.tests.test_static_launch_services import _test_launch
    from tools.dosunit.catalog.real16_kvikdos_input import write_launch_receipt

    data = bytearray(128)
    struct.pack_into("<14H", data, 0, 0x5A4D, 128, 1, 0, 2, 8, 65535, 5, 32, 0, 3, 1, 28, 0)
    data[51:51 + len(code)] = code
    binary = tmp_path / "TEST.EXE"
    binary.write_bytes(data)
    launch = _test_launch(tmp_path, bytes(data))
    boot = launch.program_boot(binary)
    assert boot is not None
    receipt = write_launch_receipt(tmp_path, launch, boot)
    root = boot.entry.linear()
    return binary, receipt, root


def test_independent_child_cli_binds_only_the_selected_record(tmp_path, monkeypatch, capsys):
    """The universal record is distinct from an authenticated entry or a complete return."""
    import json
    import sys

    binary, receipt, root = _boot_launch(tmp_path, bytes.fromhex("e80100c3 e80100c3 c3"))
    argv = ["repro", str(binary), str(receipt), hex(root + 4), "--boot-independent-child", hex(root + 4)]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as error:
        probe.main()
    assert error.value.code == 2
    argv.extend(["--boot-call", hex(root)])
    assert probe.main() == 0
    report = json.loads(capsys.readouterr().out)["boot_call"]
    assert report["status"] == probe.BootCallStatus.INDEPENDENT_RECORD_PROVED
    assert report["independent_child"]["target_addr"] == root + 8
    assert "domain" not in report


@pytest.mark.parametrize("offset", [0, 1])
def test_boot_call_uses_a_verified_launch_and_exact_target(tmp_path, monkeypatch, capsys, offset):
    """A nearby label cannot substitute for the encoded near-call destination."""
    import json
    import sys

    binary, receipt, root = _boot_launch(tmp_path, bytes.fromhex("e80100c3c3"))
    monkeypatch.setattr(sys, "argv", ["repro", str(binary), str(receipt), hex(root + 4 + offset),
                                     "--boot-call", hex(root)])
    code = probe.main()
    result = json.loads(capsys.readouterr().out)["boot_call"]
    assert code == offset, result["domain"]["failure"] if result["domain"] else result["status"]
    assert result["site"] == root
    if offset:
        assert result["status"] == "edge_mismatch"
        assert result["domain"] is None
    else:
        assert result["status"] == "proved"
        assert result["domain"]["callsite_addr"] == root
        receipt.write_bytes(receipt.read_bytes() + b" ")
        with pytest.raises(ValueError, match="digest mismatch"):
            probe.main()


def test_nested_startup_record_exposes_each_census(monkeypatch):
    """Keep the cost of every replay and reject a site outside the direct caller."""
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    project, boundary, _, boot = _prefix_world(nested=True)
    _install(monkeypatch, project, boundary, boot)
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, child_site=0x1041)
    assert status is probe.BootCallStatus.CHILD_BOUND
    assert evidence["child_site"] == 0x1041
    assert any(row["callsite_addr"] == 0x1041 for row in evidence["censuses"])
    assert evidence["census_summary"]["first_exhaustion"] is None
    status, _ = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, child_site=0x1042)
    assert status is probe.BootCallStatus.REFUSED


@pytest.mark.parametrize("returns", [True, False])
def test_boot_return_checks_the_enclosing_exit(monkeypatch, returns):
    """A bound call alone cannot prove a return from a halted callee."""
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    project, boundary, _, boot = _prefix_world(returns=returns, nested=returns)
    _install(monkeypatch, project, boundary, boot)
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, prove_return=True)
    if returns:
        assert status is probe.BootCallStatus.RETURN_PROVED
        assert evidence["censuses"][-1]["callsite_addr"] == 0x1044
    else:
        assert status is not probe.BootCallStatus.RETURN_PROVED


def test_boot_call_matches_worker_native_request_lifetime(monkeypatch):
    """Even a refused source runs in a bounded request and releases its facts."""
    from inertia.ir import entry_domain_call_preservation as entries
    from inertia.ir import native_import_surface_cache as cache

    sessions = []

    def missing_source(project):
        sessions.append(cache._ACTIVE.get())
        return None

    monkeypatch.setattr(entries, "_invocation_premise_source_8616", missing_source)
    for _ in range(2):
        assert probe.boot_call(object(), 1, 2, 3) == (probe.BootCallStatus.SOURCE_MISSING, None)
        assert cache._ACTIVE.get() is None
    assert all(session is not None for session in sessions)
    assert sessions[0] is not sessions[1]
    with cache.native_import_request_8616():
        parent = cache._ACTIVE.get()
        probe.boot_call(object(), 1, 2, 3)
        assert sessions[-1] is parent


def test_boot_return_shares_the_worker_request_ledger(monkeypatch):
    """The nested return is proved inside the declared-entry request traversal.

    A standalone probe opens the production allowance (128000 shared units,
    25000 selector-batch units, 50 s) instead of one default ledger per
    top-level derivation, and an ambient request is inherited unchanged.
    """
    import time

    from inertia.ir import real16_boot_return as returns
    from inertia.ir import segment_call_preservation as scopes
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    project, boundary, _, boot = _prefix_world(nested=True)
    _install(monkeypatch, project, boundary, boot)
    seen = []

    def refused(project, link, resolver):
        traversal = scopes._AMBIENT_DEPENDENCY_TRAVERSAL_8616.get()
        seen.append(None if traversal is None else (
            traversal.census_work_limit, traversal.selector_batch_work_limit, traversal.census_deadline,
        ))
        return None

    monkeypatch.setattr(returns, "prove_nested_boot_return_8616", refused)
    started = time.monotonic()
    status, _ = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, prove_return=True)
    finished = time.monotonic()
    assert status is probe.BootCallStatus.REFUSED
    assert scopes._AMBIENT_DEPENDENCY_TRAVERSAL_8616.get() is None
    [(limit, batch, deadline)] = seen
    assert (limit, batch) == (128000, 25000)
    assert started <= deadline <= finished + 50.0
    with scopes.segment_call_dependency_traversal_scope_8616(census_work_limit=1000) as outer:
        probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, prove_return=True)
        assert seen[-1][0] == 1000
        assert scopes._AMBIENT_DEPENDENCY_TRAVERSAL_8616.get() is outer


@pytest.mark.parametrize("returns", [True, False])
def test_managed_boot_call_requires_prior_return(monkeypatch, returns):
    """Only the managed intake can cross a returning ancestor before this call."""
    from tests.ir.test_raw_boot_call_prefix import CALLSITE, HEAD, _install, _prefix_world

    project, boundary, _, boot = _prefix_world(returns=returns)
    _install(monkeypatch, project, boundary, boot)
    raw, _ = probe.boot_call(project, HEAD, CALLSITE, 0x1080)
    assert raw is probe.BootCallStatus.REFUSED
    status, evidence = probe.boot_call(project, HEAD, CALLSITE, 0x1080, managed=True)
    assert (status is probe.BootCallStatus.PROVED) is returns
    assert evidence["censuses"]
    assert evidence["shared_work"]["units"] >= evidence["censuses"][-1]["shared_work_units"]
    if returns:
        assert evidence["domain"]["callsite_addr"] == CALLSITE


def test_managed_boot_call_reports_inherited_deadline(monkeypatch):
    """An expired outer request cannot be presented as a semantic counterexample."""
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616
    from tests.ir.test_raw_boot_call_prefix import CALLSITE, HEAD, _install, _prefix_world

    project, boundary, _, boot = _prefix_world()
    _install(monkeypatch, project, boundary, boot)
    with declared_entry_dependency_traversal_scope_8616() as outer:
        outer.census_deadline = 0.0
        status, evidence = probe.boot_call(project, HEAD, CALLSITE, 0x1080, managed=True)
    assert evidence["census_deadline_expired"]
    assert status is not probe.BootCallStatus.PROVED


def test_first_census_deadline_survives_later_retries():
    """Report the earliest expired census independently of work and semantic refusals."""
    from dataclasses import replace

    failure = probe.Real16InvocationFailure8616
    row = probe.InvocationCensusObservation8616(
        0x223E, 0x2329, failure.CENSUS_DEADLINE_EXCEEDED, None, 13122, 20000, 58720, 128000,
        1, 1, 1, 0, 1, 0.2,
    )
    semantic = replace(row, failure=failure.CALL_BOUNDARY_UNPROVEN, elapsed_s=70)
    work = replace(row, failure=failure.CENSUS_WORK_EXCEEDED, local_work_units=20054)
    later = replace(row, callsite_addr=0x2277)
    assert probe.census_summary([semantic, work])["first_deadline"] is None
    report = probe.census_summary([semantic, row, later])
    assert report["first_exhaustion"] is None
    assert report["first_deadline"] == {"index": 1, "function_addr": 0x223E, "callsite_addr": 0x2329}
    both = probe.census_summary([work, row])
    assert both["first_exhaustion"]["index"] == 0
    assert both["first_deadline"] == report["first_deadline"]


@pytest.mark.parametrize("returns", [True, False])
def test_boot_return_with_prefix_proves_both_callees(monkeypatch, returns):
    """Bind the earlier native CALL before deriving the queried return."""
    from tests.ir.test_raw_boot_call_prefix import CALLSITE, HEAD, PREFIX_CALL, _install, _prefix_world

    project, boundary, _, boot = _prefix_world(returns=returns)
    _install(monkeypatch, project, boundary, boot)
    from inertia.ir import real16_boot_return as returns_owner

    # The minimal MZ fixture has no kvikdos launch policy. Enable only
    # scheduling eligibility. Both return proofs still use the real bytes.
    monkeypatch.setattr(returns_owner, "startup_policy", lambda _environment: object())
    status, evidence = probe.boot_call(project, HEAD, CALLSITE, 0x1080, prove_return=True, with_prefix=True)
    if returns:
        assert status is probe.BootCallStatus.RETURN_PROVED
        assert evidence["prefix_sites"] == (PREFIX_CALL,)
        phases = evidence["work_checkpoints"]
        assert [row["stage"] for row in phases] == ["start", "prefix", "parent", "finish"]
        assert phases[1]["shared_units"] > phases[0]["shared_units"]
        assert phases[2]["shared_units"] > phases[1]["shared_units"]
        assert all(row["remaining_units"] == row["shared_limit"] - row["shared_units"] for row in phases)
        assert [row["elapsed_s"] for row in phases] == sorted(row["elapsed_s"] for row in phases)
        sites = [row["callsite_addr"] for row in evidence["censuses"]]
        assert sites.index(PREFIX_CALL) < sites.index(CALLSITE)
    else:
        assert status is probe.BootCallStatus.PREFIX_UNBOUND
        assert evidence["prefix_sites"] == ()


def test_boot_with_prefix_requires_an_isolated_return_query(monkeypatch):
    """A prefix cannot silently change managed or raw domain intake."""
    import sys

    monkeypatch.setattr(sys, "argv", ["probe", "x.exe", "x.json", "1", "--boot-call", "2",
                                     "--boot-managed", "--boot-with-prefix"])
    with pytest.raises(SystemExit) as error:
        probe._parse_args()
    assert error.value.code == 2


def test_boot_with_prefix_reports_inherited_deadline(monkeypatch):
    """A caller-prefix miss on an expired ledger cannot establish a semantic refusal."""
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616
    from tests.ir.test_raw_boot_call_prefix import CALLSITE, HEAD, _install, _prefix_world

    project, boundary, _, boot = _prefix_world()
    _install(monkeypatch, project, boundary, boot)
    with declared_entry_dependency_traversal_scope_8616() as outer:
        outer.census_deadline = 0.0
        outer.census_work_units = 137
        status, evidence = probe.boot_call(project, HEAD, CALLSITE, 0x1080, prove_return=True, with_prefix=True)
    assert evidence["census_deadline_expired"]
    marks = evidence["work_checkpoints"]
    assert marks[0]["shared_units"] == 137
    assert all(row["deadline_expired"] for row in marks)
    assert all(row["stage"] != "parent" for row in marks)
    assert status is not probe.BootCallStatus.RETURN_PROVED


def test_summary_includes_nested_budget_site_only_for_work_refusal():
    from dataclasses import replace

    from inertia.ir.real16_invocation_domain import InvocationBudgetSite8616

    row = probe.InvocationCensusObservation8616(
        1, 2, probe.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED, None,
        21, 20, 81, 100, 1, 0, 0, 0, 0, 0.1, InvocationBudgetSite8616(3, 4, 5, 6),
    )
    assert probe.census_summary([row])["first_exhaustion"]["budget_site"] == {
        "function_addr": 3, "block_addr": 4, "instruction_addr": 5, "row_index": 6,
    }
    assert probe.census_summary([replace(row, failure=None)])["first_exhaustion"] is None


@pytest.mark.parametrize(("code", "offset", "proven"), [
    ("5b ffe3", 1, True), ("8f060601 ff260601", 4, True), ("8f060601 8907 ff260601", 6, False),
])
def test_boot_continuation_isolates_native_return_form(monkeypatch, code, offset, proven):
    """An intact spill can prove a return. An indirect store may destroy it."""
    from inertia.frontend.x86_16.frontend_near_return_continuation import NearReturnContinuationFailure8616
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    project, boundary, _, boot = _prefix_world(callee_code=bytes.fromhex(code))
    _install(monkeypatch, project, boundary, boot)
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, continuation=True)
    assert status is (probe.BootCallStatus.CONTINUATION_PROVED if proven else probe.BootCallStatus.REFUSED)
    assert evidence["raw_fact_count"] == evidence["normalized_fact_count"] == evidence["classified_fact_count"] == 1
    assert (evidence["materialized_count"], evidence["failure_count"]) == (int(proven), int(not proven))
    record, = evidence["records"]
    assert record["terminal_addr"] == 0x1040 + offset
    assert record["failure"] == (None if proven else NearReturnContinuationFailure8616.MEMORY_FORM_UNPROVED.value)
    assert probe.boot_call(project, HEAD, PREFIX_CALL, 0x1080, continuation=True) == (probe.BootCallStatus.EDGE_MISMATCH, None)


def test_boot_continuation_does_not_promote_an_empty_inventory(monkeypatch):
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    project, boundary, _, boot = _prefix_world()
    _install(monkeypatch, project, boundary, boot)
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, continuation=True)
    assert status is probe.BootCallStatus.NO_CONTINUATION_CANDIDATE
    assert not evidence["records"]
    with pytest.raises(ValueError):
        probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, continuation=True, prove_return=True)


@pytest.mark.parametrize("options", [[], ["--boot-call", "2", "--boot-return"], ["--boot-call", "2", "--boot-with-prefix"]])
def test_boot_continuation_requires_an_isolated_call(monkeypatch, options):
    import sys

    monkeypatch.setattr(sys, "argv", ["probe", "x.exe", "x.json", "1", "--boot-continuation", *options])
    with pytest.raises(SystemExit) as error:
        probe._parse_args()
    assert error.value.code == 2


@pytest.mark.parametrize("extra", [0, 7])
def test_managed_work_includes_charges_outside_census_rows(monkeypatch, extra):
    """Even an empty census list must distinguish exact limit from overrun."""
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616
    from tests.ir.test_raw_boot_call_prefix import CALLSITE, HEAD, _install, _prefix_world

    project, boundary, _, boot = _prefix_world()
    _install(monkeypatch, project, boundary, boot)
    with declared_entry_dependency_traversal_scope_8616() as outer:
        outer.census_deadline = 0.0
        outer.census_work_units = outer.census_work_limit + extra
        _, evidence = probe.boot_call(project, HEAD, CALLSITE, 0x1080, managed=True)
        assert evidence["census_summary"]["first_exhaustion"] is None
        assert evidence["shared_work"] == {
            "units": outer.census_work_units, "limit": outer.census_work_limit, "excess": extra,
        }


@pytest.mark.parametrize("reason, field", [
    (probe.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED, "first_exhaustion"),
    (probe.Real16InvocationFailure8616.CENSUS_DEADLINE_EXCEEDED, "first_deadline"),
])
def test_resource_stop_summary_preserves_the_inner_call(reason, field):
    """The target of the census and the call being checked are different coordinates."""
    from inertia.ir.real16_invocation_domain import InvocationCensusPhase8616, InvocationResourceStop8616

    row = probe.InvocationCensusObservation8616(
        1, 50, reason, None, 21, 20, 81, 100, 0, 0, 0, 0, 0, 0.1,
        resource_stop=InvocationResourceStop8616(InvocationCensusPhase8616.CALLEE_BYTES, 13, 40),
    )
    found = probe.census_summary([row])[field]
    assert found["callsite_addr"] == 50
    assert found["resource_stop"] == {"phase": "callee_bytes", "start_units": 13, "callsite_addr": 40}


@pytest.mark.parametrize(("child", "bound"), [(0x1043, True), (0x1044, False)])
def test_nested_child_after_mandatory_call(monkeypatch, child, bound):
    """A later child requires the same preceding CALL as the enclosing return proof."""
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    caller = bytes.fromhex("e83d00 e83a00 c3")
    project, boundary, _, boot = _prefix_world(callee_code=caller)
    _install(monkeypatch, project, boundary, boot, nested_end=0x1040 + len(caller))
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, child_site=child, child_prefix=True)
    assert evidence["child_prefix_only"] is True
    assert status is (probe.BootCallStatus.CHILD_PREFIX_PROVED if bound else probe.BootCallStatus.REFUSED)
    if bound:
        sites = [row["callsite_addr"] for row in evidence["censuses"]]
        assert sites.index(0x1040) < sites.index(child)


def test_child_prefix_cannot_stand_in_for_a_return():
    """A prefix needs a CALL coordinate even if an enclosing return was requested."""
    with pytest.raises(ValueError, match="prefix"):
        probe.boot_call(None, 1, 2, 3, prove_return=True, child_prefix=True)


def test_nested_prefix_consumes_independent_loop_return(monkeypatch):
    """A native RET can justify crossing the queried CALL on its own backedge."""
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    caller = bytes.fromhex("55 8bec 83ec04 c746fc0000 eb03 ff46fc 837efc0c 7d05 e82700 ebf2 8be5 5d c3")
    project, boundary, _, boot = _prefix_world(callee_code=caller, authenticated_memory=True)
    _install(monkeypatch, project, boundary, boot, nested_end=0x1040 + len(caller))
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, child_site=0x1056, child_prefix=True)
    assert status is probe.BootCallStatus.CHILD_PREFIX_PROVED
    row = evidence["censuses"][-1]
    assert row["callsite_addr"] == 0x1056
    assert row["raw_fact_count"] == row["materialized_count"] > 0
    assert row["failure_count"] == 0


@pytest.mark.parametrize(("code", "site", "target"), [
    ("e83d00c3", 0x1040, 0x1080),
    ("e8d0ffc3", 0x1040, 0x1013),
    ("e83d00c3", 0x1041, None),
])
def test_independent_child_record_preserves_selector_refusal(monkeypatch, code, site, target):
    """Distinguish a backward edge needing CS evidence from a missing CALL and a universal leaf."""
    from inertia.ir.entry_domain_call_preservation import EntryDomainCallPreservationFailure8616
    from inertia.semantics.direct_near_call_target_binding import DirectNearCallTargetBindingFailure8616
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    caller = bytes.fromhex(code)
    project, boundary, _, boot = _prefix_world(callee_code=caller)
    _install(monkeypatch, project, boundary, boot, nested_end=0x1040 + len(caller))
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, independent_child=site)
    if target is None:
        assert status is probe.BootCallStatus.CENSUS_MISSING
        return
    assert evidence["target_addr"] == target
    assert evidence["raw_fact_count"] == 1
    if target == 0x1013:
        assert evidence["classified_fact_count"] == evidence["materialized_count"] == 0
        assert status is probe.BootCallStatus.REFUSED
        assert evidence["failure"] is EntryDomainCallPreservationFailure8616.SELECTOR_WINDOW_UNPROVED
        assert evidence["binding_failure"] is DirectNearCallTargetBindingFailure8616.SELECTOR_WINDOW_UNPROVED
        assert evidence["failure_count"] == 1
    else:
        assert status is probe.BootCallStatus.INDEPENDENT_RECORD_PROVED
        assert evidence["materialized_count"] == 1
        assert evidence["binding_failure"] is None


def test_native_entry_switch_proposal_cannot_supply_a_boundary_witness(monkeypatch):
    """Even a valid table under one selector cannot certify the entire near-call window."""
    from inertia.frontend.x86_16.near_call_entry_context import NativeNearCallEntryFailure8616
    from tests.ir.test_raw_boot_call_prefix import _VALID_SWITCH, _install, _prefix_world

    caller = bytes.fromhex("e8d1ff e8ceff c3")
    project, boundary, _, boot = _prefix_world(
        callee_code=caller, earlier_leaf=bytes.fromhex("31c0e88700eb65"),
        child_code=_VALID_SWITCH, authenticated_memory=True,
    )
    _install(monkeypatch, project, boundary, boot, nested_end=0x1040 + len(caller))
    status, report = probe.native_entry(project, 0x1014, 0x100)
    assert status is probe.NativeEntryStatus.PROVISIONAL
    assert report["provisional_edges"] == 2
    assert isinstance(report["incoming"], list)
    assert isinstance(report["preparation"], dict)
    assert [r["site"] for r in report["incoming"]] == [0x1040, 0x1043]
    assert report["incoming"][0]["selector_high"] == 0x101
    assert report["preparation"]["entry_refusal"]["failure"] == NativeNearCallEntryFailure8616.BOUNDARY_WITNESS_UNAVAILABLE
    assert probe.native_entry(project, 0x1014, 0x101)[0] is probe.NativeEntryStatus.NO_BOUNDARY
    assert probe.native_entry(project, 0x1015, 0x100)[0] is probe.NativeEntryStatus.NO_INCOMING


def test_native_entry_cli_distinguishes_preparation_from_boot_replay(tmp_path, monkeypatch, capsys):
    """An indexed backward jump to a RET is a private preparation. Missing entries cannot pass."""
    import json
    import sys

    binary, receipt, root = _boot_launch(tmp_path, bytes.fromhex("e80a00c3 c3 9090909090909090 ebf5"))
    argv = ["repro", str(binary), str(receipt), hex(root + 13), "--native-entry"]
    monkeypatch.setattr(sys, "argv", argv)
    assert probe.main() == 0
    report = json.loads(capsys.readouterr().out)["native_entry"]
    assert report["status"] == probe.NativeEntryStatus.PREPARED
    assert report["preparation"]["conditional_only"] is True
    assert report["incoming"][0]["site"] == root
    argv[3] = hex(root + 5)
    assert probe.main() == 1
    assert json.loads(capsys.readouterr().out)["native_entry"]["status"] == probe.NativeEntryStatus.NO_INCOMING


def test_managed_caller_cli_binds_nested_site(tmp_path, monkeypatch, capsys):
    """A nested managed demand needs the decoded caller and preserves the launch root."""
    import json
    import sys

    binary, receipt, root = _boot_launch(tmp_path, bytes.fromhex("e80100c3 e80100c3 c3"))
    argv = ["repro", str(binary), str(receipt), hex(root + 8), "--boot-call", hex(root + 4),
            "--boot-caller", hex(root + 4)]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as error:
        probe.main()
    assert error.value.code == 2
    argv.append("--boot-managed")
    assert probe.main() == 0
    report = json.loads(capsys.readouterr().out)["boot_call"]
    assert report["status"] == probe.BootCallStatus.PROVED
    assert (report["root"], report["caller"]) == (root, root + 4)
    argv[-2] = hex(root)
    assert probe.main() == 1
    assert json.loads(capsys.readouterr().out)["boot_call"]["status"] == probe.BootCallStatus.EDGE_MISMATCH


def test_boot_view_requires_return_and_retains_parent_refusal(tmp_path, monkeypatch, capsys):
    """CLI mode validation and earlier failures survive the added view check."""
    import json
    import sys

    binary, receipt, root = _boot_launch(tmp_path, bytes.fromhex("e80100c3 e80100c3 c3"))
    argv = ["repro", str(binary), str(receipt), hex(root + 4), "--boot-call", hex(root), "--boot-view"]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as error:
        probe.main()
    assert error.value.code == 2
    argv.append("--boot-return")
    assert probe.main() == 1
    report = json.loads(capsys.readouterr().out)["boot_call"]
    assert report["status"] == probe.BootCallStatus.PARENT_UNBOUND
    assert report["return"]["scoped_view"] == {}


def test_boot_view_does_not_promote_a_bare_return(monkeypatch):
    """A proven RET alone cannot certify a scoped jump application."""
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, _install, _prefix_world

    project, boundary, _, boot = _prefix_world(returns=True, nested=True)
    _install(monkeypatch, project, boundary, boot)
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, 0x1040, prove_return=True, prove_view=True)
    assert status is probe.BootCallStatus.VIEW_REFUSED
    assert evidence is not None
    details = evidence["scoped_view"]
    assert isinstance(details, dict)
    assert details["jump_stats"]["materialized_count"] == 0


def test_boot_view_applies_the_guarded_caller_jump(monkeypatch):
    """Exercise the CLI proof route on all three siblings without needing DOSBox."""
    from tests.ir.test_raw_boot_call_prefix import HEAD, PREFIX_CALL, PREFIX_CALLEE, _guarded_return_world

    project, _, _, _ = _guarded_return_world(monkeypatch)
    status, evidence = probe.boot_call(project, HEAD, PREFIX_CALL, PREFIX_CALLEE, prove_return=True, prove_view=True)
    assert status is probe.BootCallStatus.VIEW_APPLIED
    assert evidence is not None
    details = evidence["scoped_view"]
    assert isinstance(details, dict)
    assert details["proof_scope_is_consuming"] is True
    assert details["jump_stats"]["materialized_count"] == 1
    assert details["jump_stats"]["failure_count"] == 0


def test_guarded_entry_probe_derives_boot_site_without_declaring_it(monkeypatch):
    """Find a native incoming row and keep its conditional application distinct from admission."""
    from tests.ir.test_raw_boot_call_prefix import PREFIX_CALLEE, _guarded_return_world

    project, _, _, _ = _guarded_return_world(monkeypatch)
    status, report = probe.native_entry(project, PREFIX_CALLEE, 0x100, guarded=True)
    assert status is probe.NativeEntryStatus.GUARDED_VIEW
    assert status is not probe.NativeEntryStatus.PREPARED
    details = report["guarded_view"]
    assert isinstance(details, dict)
    assert details["jump_stats"]["materialized_count"] == 1
    assert details["proof_scope_is_consuming"]


def test_guarded_entry_cli_refuses_two_launch_calls(tmp_path, monkeypatch, capsys):
    """Choosing the first of two encoded callers would erase the other entry state."""
    import json
    import sys

    from inertia.ir.guarded_boot_view import GuardedBootStatus

    binary, receipt, root = _boot_launch(tmp_path, bytes.fromhex("e80500 e80200 c390 c3"))
    monkeypatch.setattr(sys, "argv", ["repro", str(binary), str(receipt), hex(root + 8), "--guarded-entry"])
    assert probe.main() == 1
    report = json.loads(capsys.readouterr().out)["native_entry"]
    assert [row["site"] for row in report["incoming"]] == [root, root + 3]
    assert report["guarded_view"]["status"] == GuardedBootStatus.ENTRY_UNBOUND
