"""The open contract of the scoped call-input rescue after a regeneration.

Layer: Tests/Lowering.
Responsibility: hold the red ``invalid_binding`` contract of the scoped rescue
outside the fast ownership targets (they admit no ``xfail``), so that the repair
of that contract is red before and green after on this test. The passing
control lives with the owner: ``test_scoped_call_stack_inputs.py`` keeps
``test_contexts_that_are_not_this_owners_publications_stay_refused_after_a_regeneration``.
"""

from __future__ import annotations

import pytest

from inertia.lowering.call_stack_input_replay import run_call_stack_input_aware_lowering_8616
from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
from inertia.pipeline.call_stack_input_outcome import CallStackInputStatus8616
from inertia.validation.validation_call_stack_inputs import validate_call_stack_inputs_8616
from tests.lowering.test_scoped_call_stack_inputs import (
    _declared_lane_codegen,
    _regenerate_declared_lane_source,
)

pytestmark = pytest.mark.decompiler


@pytest.mark.xfail(
    strict=True,
    reason="call inputs: after a regeneration the rescue builds a fresh context and the "
    "lowering refuses invalid_binding against the first context's wrappers",
)
def test_a_regenerated_source_re_materializes_the_rescued_contexts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller regenerated after its rescue proves its calls again instead of refusing the tree.

    The retained overlay names the artifact it was built for, so the next lowering
    of the regenerated source rescues again under a fresh context. The contexts of
    the first one are this owner's publications: they are unwrapped to their calls
    and materialized again over the fresh proof, and the later consumer runs.
    """
    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _projection = _declared_lane_codegen(4)
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    _regenerate_declared_lane_source(codegen)
    consumed: list[bool] = []

    def consume() -> bool:
        """A later source-backed consumer that changes nothing."""
        consumed.append(True)
        return False

    assert not run_call_stack_input_aware_lowering_8616(codegen, consume)

    assert consumed == [True]
    verdict = validate_call_stack_inputs_8616(codegen, codegen.cfunc.statements)
    assert not verdict.issue_tokens() and verdict.materialized_count == 1
