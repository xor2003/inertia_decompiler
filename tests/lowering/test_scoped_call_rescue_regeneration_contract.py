"""Scoped call-input rescue after a regeneration.

Layer: Tests/Lowering.
Responsibility: reprove authentic publications after the codegen replaces the solved IR.
"""

from __future__ import annotations

import pytest

from inertia.lowering.call_stack_input_replay import run_call_stack_input_aware_lowering_8616
from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
from inertia.lowering.scoped_call_overlay import effective_scoped_call_inputs_8616, retained_scoped_call_overlay_8616
from inertia.pipeline.call_stack_input_outcome import CallStackInputStatus8616
from inertia.validation.validation_call_stack_inputs import validate_call_stack_inputs_8616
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
