"""Compiled dispatch survival for the postprocess pass-run machinery."""
from __future__ import annotations


def _make_run():
    from types import SimpleNamespace

    from inertia.postprocess.decompiler_postprocess_stage import _PostprocessPassRun8616

    codegen = SimpleNamespace(cfunc=SimpleNamespace(functy=None))
    from inertia.postprocess.pass_transaction import PostprocessPassTransactionState8616

    transaction_state = PostprocessPassTransactionState8616(None, False)
    return _PostprocessPassRun8616(
        project=object(),
        codegen=codegen,
        validation_enabled=False,
        per_pass_validation_enabled=False,
        pass_timeout_seconds=0,
        timeout_continue_passes=frozenset(),
        trace_func_addr=None,
        transaction_state=transaction_state,
        rollback_snapshots=SimpleNamespace(
            acquired=[],
            stats=lambda: "snapshot-stats",
            acquire=lambda factory: None,
            invalidate=lambda reason: None,
        ),
        optimization_witnesses=SimpleNamespace(
            current_or_build=lambda builder: ("witness",),
            invalidate=lambda: None,
        ),
    )


def test_apply_step_bound_method_dispatch_survives_compiled_call() -> None:
    """Parent red: the phase() dispatch must not dereference a corrupted callable.

    Under the Cython-compiled tree the bound-method loop inside
    ``_PostprocessPassRun8616.apply_step_8616`` crashed with a corrupted
    callable (SIGSEGV, gdb frames at the ``result = phase()`` call). Even a
    refusing dummy state must produce a typed refusal, never a native crash.
    """
    run = _make_run()
    probe: list[str] = []

    def step() -> bool:
        probe.append("called")
        return False

    result = run.apply_step_8616("probe_pass", step)
    assert isinstance(result, bool)
    assert probe == ["called"]


def test_pass_trace_distinguishes_changes_from_continuation(tmp_path, monkeypatch) -> None:
    """A second successful pass must not inherit an earlier accepted change."""
    import json

    run = _make_run()
    run.trace_func_addr = 0x1234
    monkeypatch.setenv("INERTIA_DEBUG_PASS_TIMES", str(tmp_path / "timing"))
    assert run.apply_step_8616("first", lambda: True)
    assert run.apply_step_8616("second", lambda: False)
    path = tmp_path / "timing.decisions.jsonl"
    first, second = [json.loads(line) for line in path.read_text().splitlines()]
    assert first["accepted_change"] is True
    assert second == {
        "function_addr": 0x1234,
        "pass_name": "second",
        "terminal_gate": "finished",
        "preflight_action": "execute",
        "accepted_change": False,
        "continue_pipeline": True,
        "restored": False,
        "timed_out": False,
    }


def test_timeout_decision_is_distinct_from_accepted_change(tmp_path, monkeypatch) -> None:
    """A pass that aborts the pipeline must leave its own terminal record."""
    import json

    from inertia.cli.runtime_support import AnalysisTimeout

    def abort() -> bool:
        raise AnalysisTimeout("test timeout")

    run = _make_run()
    monkeypatch.setenv("INERTIA_DEBUG_PASS_TIMES", str(tmp_path / "timing"))
    assert not run.apply_step_8616("probe_pass", abort)
    decision = json.loads((tmp_path / "timing.decisions.jsonl").read_text())
    assert decision["terminal_gate"] == "execution"
    assert decision["timed_out"] is True
    assert decision["accepted_change"] is False
    assert decision["continue_pipeline"] is False
