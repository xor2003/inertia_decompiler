"""Scoped call-input rescue after a regeneration.

Layer: Tests/Lowering.
Responsibility: reprove authentic publications after the codegen replaces the solved IR.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from inertia.lowering.call_stack_input_replay import run_call_stack_input_aware_lowering_8616
from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
from inertia.lowering.scoped_call_overlay import effective_scoped_call_inputs_8616, retained_scoped_call_overlay_8616
from inertia.pipeline.call_stack_input_outcome import CallStackInputStatus8616
from inertia.validation.validation_call_stack_inputs import CallContextRefusal8616, validate_call_stack_inputs_8616
from tests.lowering.test_scoped_call_stack_inputs import (
    _declared_lane_codegen,
    _regenerate_declared_lane_source,
)

pytestmark = pytest.mark.decompiler


def test_a_regenerated_source_re_materializes_the_rescued_contexts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller regenerated after its rescue proves its calls again instead of refusing the tree.

    The retained overlay names the artifact it was built for, so the next lowering
    of the regenerated source rechecks the retained bindings on the new projection. The contexts of
    the first one are this owner's publications: they are unwrapped to their calls
    and materialized again over the fresh proof, and the later consumer runs.
    """
    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _projection = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    first = retained_scoped_call_overlay_8616(codegen)
    assert first is not None
    _regenerate_declared_lane_source(codegen)
    consumed: list[bool] = []

    def consume() -> bool:
        """A later source-backed consumer that changes nothing."""
        consumed.append(True)
        return False

    assert not run_call_stack_input_aware_lowering_8616(codegen, consume)

    assert consumed == [True]
    second = retained_scoped_call_overlay_8616(codegen, codegen._inertia_vex_ir_artifact)
    assert second is not None and second is not first
    assert second.context.bindings is first.context.bindings
    assert second.context.deadline == first.context.deadline
    verdict = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert not verdict.issue_tokens() and verdict.materialized_count == 1


def test_expired_publication_requires_an_independent_rescue(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only a new projection and a complete new rescue may rebuild an expired publication."""
    import time

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    first = retained_scoped_call_overlay_8616(codegen)
    assert first is not None
    clock = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: clock() + 61)
    assert first.context.expired_8616
    assert retained_scoped_call_overlay_8616(codegen) is None
    assert effective_scoped_call_inputs_8616(codegen, first.solved_artifact, None, None) == (None, None)
    _regenerate_declared_lane_source(codegen)
    with monkeypatch.context() as disabled:
        disabled.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "0")
        current = codegen._inertia_vex_ir_artifact
        assert effective_scoped_call_inputs_8616(codegen, current, None, None) == (None, None)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    second = retained_scoped_call_overlay_8616(codegen, codegen._inertia_vex_ir_artifact)
    assert second is not None and second.context.bindings is not first.context.bindings
    assert first.context.expired_8616
    verdict = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert not verdict.issue_tokens() and verdict.materialized_count == 1


@pytest.mark.parametrize("expire", [True, False], ids=["expiry", "withdrawal"])
def test_warm_tail_summary_rechecks_scoped_authority(monkeypatch: pytest.MonkeyPatch, expire: bool) -> None:
    """A cached success must track both proof revocation and renewed availability."""
    import time

    from inertia.validation.tail_validation import collect_x86_16_tail_validation_summary

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED

    def issues() -> tuple[str, ...]:
        return collect_x86_16_tail_validation_summary(codegen.project, codegen).call_interface_issues

    assert not issues()
    assert not issues()
    assert codegen._inertia_tail_validation_last_summary_cache_hit
    with monkeypatch.context() as change:
        if expire:
            clock = time.monotonic
            change.setattr(time, "monotonic", lambda: clock() + 61)
        else:
            change.delattr(codegen, "_inertia_scoped_call_stack_overlay_8616")
        warm = issues()
        codegen._inertia_tail_validation_summary_cache["boundary_entries"].clear()
        fresh = issues()
        assert fresh and warm == fresh
    assert not issues()


def test_invalid_input_observation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Retain the rejected marker site without promoting it to a proven source."""
    import time

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    trace = tmp_path / "times"
    monkeypatch.setenv("INERTIA_DEBUG_PASS_TIMES", str(trace))
    root = codegen.cfunc.statements
    assert not validate_call_stack_inputs_8616(codegen, root).issues
    clock = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: clock() + 61)
    observed = validate_call_stack_inputs_8616(codegen, root)
    assert observed.issue_tokens() == ("call_stack_input_invalid@unknown", "call_stack_input_missing@0x1023")
    invalid, missing = observed.issues
    assert invalid.reason is CallContextRefusal8616.CAPTURE_UNAVAILABLE
    assert invalid.marker_site == 0x1023
    assert missing.reason is None
    assert "site=0x1023 reason=capture_unavailable source_match=True expired=True" in trace.read_text()


def test_rescue_uses_one_dependency_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rescued planning and capture share one request, never a later lowering."""
    from inertia.alias.scoped_call_stack_context import ScopedCallStackContext8616
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    original = ScopedCallStackContext8616.call_deltas_for
    requests = []

    def observe(self, *args, **kwargs):
        with declared_entry_dependency_traversal_scope_8616() as request:
            requests.append(request)
            return original(self, *args, **kwargs)

    monkeypatch.setattr(ScopedCallStackContext8616, "call_deltas_for", observe)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    assert len(requests) >= 2
    assert requests[-2] is requests[-1]
    first = requests[-1]
    requests.clear()
    lower_call_stack_inputs_8616(codegen)
    assert requests and all(request is not first for request in requests)


def test_scoped_native_fact_lifetime(monkeypatch: pytest.MonkeyPatch) -> None:
    """Standalone proof phases own fresh native facts and respect a surrounding request."""
    from inertia.alias.scoped_call_stack_context import ScopedCallStackContext8616
    from inertia.ir.native_import_surface_cache import native_import_request_8616, native_terminal_fact_store_8616

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    original = ScopedCallStackContext8616.call_deltas_for
    stores = []

    def observe(self, *args, **kwargs):
        stores.append(native_terminal_fact_store_8616())
        return original(self, *args, **kwargs)

    monkeypatch.setattr(ScopedCallStackContext8616, "call_deltas_for", observe)
    assert native_terminal_fact_store_8616() is None
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    assert stores[-1] is not None and stores[-2] is stores[-1]
    planning = stores[-1]
    assert native_terminal_fact_store_8616() is None
    stores.clear()
    root = codegen.cfunc.statements
    assert not validate_call_stack_inputs_8616(codegen, root).issues
    assert stores and stores[0] is not None and stores[0] is not planning
    assert native_terminal_fact_store_8616() is None
    stores.clear()
    with native_import_request_8616():
        outer = native_terminal_fact_store_8616()
        assert not validate_call_stack_inputs_8616(codegen, root).issues
        assert stores and all(store is outer for store in stores)
    assert native_terminal_fact_store_8616() is None


@pytest.mark.parametrize("replace_source", [True, False])
def test_narrow_regeneration_rechecks_call_source(monkeypatch: pytest.MonkeyPatch, replace_source: bool) -> None:
    """Source replacement requires fresh lowering even without a syntax change."""
    import time

    from inertia.structuring import decompiler_structuring_stage as stage

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    first = retained_scoped_call_overlay_8616(codegen)
    assert first is not None
    clock = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: clock() + 61)
    if replace_source:
        _regenerate_declared_lane_source(codegen)
    changed = stage._post_regen_narrow_lowering_replay_8616(stage.StructuringLoweringReplayImpact8616.NONE, codegen)
    assert changed is replace_source
    current = retained_scoped_call_overlay_8616(codegen, codegen._inertia_vex_ir_artifact)
    assert first.context.expired_8616
    assert (current is not None) is replace_source
    verdict = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert bool(verdict.issues) is not replace_source
    assert not stage._post_regen_narrow_lowering_replay_8616(stage.StructuringLoweringReplayImpact8616.NONE, codegen)


@pytest.mark.parametrize("expire", [False, True])
def test_overlay_request_lifetime(monkeypatch: pytest.MonkeyPatch, expire: bool) -> None:
    """One request spans binding and context proof, never a later rescue or a late result."""
    import time

    import inertia.lowering.scoped_call_overlay as overlays
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    codegen, _ = _declared_lane_codegen(4)
    source = codegen._inertia_vex_ir_artifact
    coordinates = overlays.prove_scoped_call_stack_coordinates_8616
    context = overlays.prove_scoped_call_stack_context_8616
    clock = time.monotonic
    requests = []

    def record_coordinates(*args, **kwargs):
        with declared_entry_dependency_traversal_scope_8616() as request:
            requests.append(request)
            return coordinates(*args, **kwargs)

    def record_context(*args, **kwargs):
        with declared_entry_dependency_traversal_scope_8616() as request:
            requests.append(request)
            result = context(*args, **kwargs)
            assert result is not None
            if expire:
                monkeypatch.setattr(time, "monotonic", lambda: clock() + 61)
            return result

    monkeypatch.setattr(overlays, "prove_scoped_call_stack_coordinates_8616", record_coordinates)
    monkeypatch.setattr(overlays, "prove_scoped_call_stack_context_8616", record_context)
    first = overlays.rescue_scoped_call_overlay_8616(codegen, source, budget=60.0)
    if expire:
        assert first is None
        attempt = overlays.retained_scoped_call_rescue_attempt_8616(codegen, source)
        assert attempt is not None and attempt.status is overlays.ScopedCallRescueStatus8616.EXPIRED
        assert overlays.rescue_scoped_call_overlay_8616(codegen, source, budget=60.0) is None
        assert len(requests) == 2
        return
    assert first is not None
    assert len(requests) == 2 and requests[0] is requests[1]
    second = overlays.rescue_scoped_call_overlay_8616(codegen, source, budget=60.0)
    assert second is not None and second is not first
    assert len(requests) == 4 and requests[2] is requests[3] and requests[2] is not requests[0]


def test_expired_capture_cannot_certify_unchanged_wrappers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Rollback cannot certify equivalent arguments from two unavailable captures."""
    import time

    from inertia.validation.tail_validation import (
        collect_x86_16_tail_validation_summary,
        compare_x86_16_tail_validation_summaries,
    )

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    collect = collect_x86_16_tail_validation_summary
    compare = compare_x86_16_tail_validation_summaries
    live = collect(codegen.project, codegen)
    assert not compare(live, live)["changed"]
    clock = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: clock() + 61)
    expired = collect(codegen.project, codegen)
    restored = collect(codegen.project, codegen)
    assert expired.call_interface_issues == restored.call_interface_issues
    assert expired.unavailable_call_captures == restored.unavailable_call_captures
    assert not live.unavailable_call_captures
    assert restored.as_dict()["unavailable_call_captures"] == ("capture_unavailable(marker=0x1023)",)
    verdict = compare(expired, restored)
    assert verdict["status"] == "failed"
    assert verdict["changed"]
    assert "capture_unavailable(marker=0x1023)" in verdict["semantic_failures"]["call_interfaces"]


def test_summary_shares_live_caller_only_during_one_collection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Entry and call-input checks share replay, including on a warm summary cache."""
    from inertia.ir.real16_invocation_domain import Real16InvocationDomain8616
    from inertia.validation import tail_validation as validation

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    overlay = retained_scoped_call_overlay_8616(codegen)
    assert overlay is not None
    caller = overlay.caller_scope
    original = Real16InvocationDomain8616._replay_complete_8616
    premise = validation.collect_entry_premise_8616
    visits = []

    def count(scope):
        if scope is caller:
            visits.append(scope)
        return original(scope)

    def check_caller(project, current):
        # This small fixture supplies no segment artifact. Exercise its real
        # caller proof at the point where a declared premise consumes it.
        assert caller.complete
        return premise(project, current)

    monkeypatch.setattr(Real16InvocationDomain8616, "_replay_complete_8616", count)
    monkeypatch.setattr(validation, "collect_entry_premise_8616", check_caller)
    for expected in (1, 2):
        result = validation.collect_x86_16_tail_validation_summary(codegen.project, codegen)
        assert not result.unavailable_call_captures
        assert not result.call_interface_issues
        assert len(visits) == expected

    def drift_after_entry(project, current):
        receipt = check_caller(project, current)
        project.loader.memory.store(0x1076, b"\x2b\xd9")
        return receipt

    monkeypatch.setattr(validation, "collect_entry_premise_8616", drift_after_entry)
    drifted = validation.collect_x86_16_tail_validation_summary(codegen.project, codegen)
    assert drifted.call_interface_issues
    assert validation.compare_x86_16_tail_validation_summaries(result, drifted)["changed"]
