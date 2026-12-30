"""Focused checks for the declared entry replay diagnostic."""

from types import SimpleNamespace
from typing import cast

import pytest

from inertia.pipeline.errors import PipelineHardError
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


def test_setup_refusal_preserves_structured_cause_and_exception(monkeypatch, tmp_path, capsys):
    import json
    import sys

    binary = tmp_path / "fixture.exe"
    binary.write_bytes(b"MZ")
    monkeypatch.setattr(sys, "argv", ["probe", str(binary), "fixture.json", "0x42"])
    boot = SimpleNamespace(image=SimpleNamespace(load_segment=0), entry=SimpleNamespace(linear=lambda: 0))
    monkeypatch.setattr(probe, "read_declared_real16_input_8616", lambda *a: SimpleNamespace(boot=boot))
    monkeypatch.setattr(probe, "build_declared_project_8616", lambda *a, **kw: object())
    failure = PipelineHardError("refusal", layer="ir", function_addr=66, details={"pending": [67]})

    def refuse(*args):
        raise failure

    monkeypatch.setattr(probe, "prepare_declared_entry_pipeline_8616", refuse)
    with pytest.raises(PipelineHardError) as caught:
        probe.main()
    assert caught.value is failure
    report = json.loads(capsys.readouterr().out)
    assert report["details"] == {"pending": [67]}
    assert report["function_addr"] == report["address"] == 66


def test_unproved_entry_keeps_selector_budget_and_obligation_coordinates() -> None:
    from inertia.ir.declared_entry_pipeline import UnprovedDeclaredEntry8616
    from inertia.ir.declared_selector_invariant import InvariantStatus, Obligation, ObligationKind

    selector = SimpleNamespace(
        status=InvariantStatus.REFUSED, work_units=9, shared_work_units=123,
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
