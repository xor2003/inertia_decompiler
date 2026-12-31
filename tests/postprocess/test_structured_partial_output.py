"""Preserve the last structured text on a terminal postprocess failure."""

from types import SimpleNamespace

import pytest

from inertia.pipeline.errors import PipelineHardError
from inertia.postprocess import decompiler_postprocess_stage as stage


@pytest.mark.parametrize("address", [0x1020, 0x2020, None])
def test_terminal_error_keeps_only_matching_structured_text(address: int | None) -> None:
    """A failed rewrite cannot replace the current function with damaged or foreign text."""
    project = SimpleNamespace(_inertia_partial_codegen_text=None)
    before = "int example(void) { return helper(7); }"
    codegen = SimpleNamespace(text=before)
    error = PipelineHardError("call inputs refused", layer="types:call_stack_inputs", function_addr=address)
    with pytest.raises(PipelineHardError) as raised, stage._retain_structured_partial_8616(project, codegen, 0x1020):
        codegen.text = "incomplete"
        raise error
    assert raised.value is error
    assert project._inertia_partial_codegen_text == (None if address == 0x2020 else before)


def test_success_does_not_publish_partial_text() -> None:
    """Normal completion must leave the diagnostic output channel alone."""
    project = SimpleNamespace(_inertia_partial_codegen_text=None)
    with stage._retain_structured_partial_8616(project, SimpleNamespace(text="before"), 0x1020):
        pass
    assert project._inertia_partial_codegen_text is None


def test_expired_current_proof_stops_discard_retries(monkeypatch):
    import time
    from unittest.mock import Mock

    from inertia.lowering.call_stack_inputs import lower_call_stack_inputs_8616
    from inertia.lowering.scoped_call_overlay import scoped_call_source_expired_8616
    from inertia.pipeline.call_stack_input_outcome import CallStackInputStatus8616
    from tests.lowering.test_scoped_call_stack_inputs import (
        _declared_lane_codegen,
        _regenerate_declared_lane_source,
    )

    monkeypatch.setenv("INERTIA_SCOPED_CALL_RESCUE_BUDGET", "60")
    codegen, _ = _declared_lane_codegen(4)
    codegen._inertia_structuring_validation_failed = False
    assert lower_call_stack_inputs_8616(codegen).status is CallStackInputStatus8616.MATERIALIZED
    assert not scoped_call_source_expired_8616(codegen)
    clock = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: clock() + 61)
    log = Mock()
    result = stage._collect_discard_salvages_8616(
        SimpleNamespace(codegen=codegen),
        validation_mode=None,
        snapshot_function_info={},
        destructive_discard_delta=False,
        destructive_salvage_family=None,
        function=None,
        log=log,
    )
    assert result == stage._DiscardSalvageResult8616()
    log.warning.assert_called_once_with(
        "Skipped postprocess rollback salvage because the current scoped call proof expired"
    )
    assert scoped_call_source_expired_8616(codegen)
    _regenerate_declared_lane_source(codegen)
    assert not scoped_call_source_expired_8616(codegen)
