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
