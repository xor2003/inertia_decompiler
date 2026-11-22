"""Compiled dispatch survival for the postprocess pass-run machinery."""
from __future__ import annotations


def _make_run():
    from types import SimpleNamespace

    from inertia.postprocess.decompiler_postprocess_stage import _PostprocessPassRun8616

    codegen = SimpleNamespace(cfunc=SimpleNamespace(functy=None))
    accepted: list[str] = []
    transaction_state = SimpleNamespace(
        known_cycle_path=False,
        accepted_changed=False,
        last_changed_pass=None,
        record_cycle_path=lambda value: None,
        accept_change=accepted.append,
    )
    return _PostprocessPassRun8616(
        project=object(),
        codegen=codegen,
        validation_enabled=False,
        per_pass_validation_enabled=False,
        pass_timeout_seconds=0,
        timeout_continue_passes=False,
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
