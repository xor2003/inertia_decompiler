"""Preserve the source of a refused stack effect across the call boundary."""

import pytest

from inertia.cli.project_loading import _build_project_from_bytes
from inertia.frontend.x86_16.compat import apply_x86_16_compatibility
from inertia.ir.vex_terminal_jump import TerminalJumpRefusalReason8616
from inertia.semantics.callee_stack_effects import (
    CalleeStackCallFailure8616,
    prove_direct_callee_stack_effect_8616,
)
from inertia.semantics.callsite_summary import CallsiteMachineFrameKind8616

pytestmark = pytest.mark.decompiler


def test_selector_dependent_callee_jump_retains_ir_refusal() -> None:
    """A jump over a paragraph boundary can wrap in a different CS window."""
    apply_x86_16_compatibility()
    code = bytes.fromhex("e8 01 00 c3 eb 0a") + b"\x90" * 10 + b"\xc3"
    project = _build_project_from_bytes(code, base_addr=0x10000, entry_point=0x10000)
    result = prove_direct_callee_stack_effect_8616(
        project, 0x10000, 0x10003, 0x10004, CallsiteMachineFrameKind8616.NEAR,
    )
    assert result.failure is CalleeStackCallFailure8616.IR_UNAVAILABLE
    assert result.return_sp_delta is None
    (reason,) = result.ir_refusals
    assert reason.kind == TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED
    assert reason.block_addr == 0x10004


def test_stack_position_reports_callee_refusal(caplog: pytest.LogCaptureFixture) -> None:
    """Report the failing CALL, target, and refused block together."""
    from inertia.ir.call_stack_coordinates import IRCallStackCoordinates8616
    from inertia.ir.core import IRBlock, IRCallStackEffect8616, IRInstr, IRRefusal
    from inertia.lowering import call_stack_inputs
    from inertia.semantics.callee_stack_effects import CalleeStackCallResult8616

    reason = IRRefusal(TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED, "selector_dependent", 0x10006)
    proof = CalleeStackCallResult8616(
        object(), 0x10000, 0x10003, 0x10004, CallsiteMachineFrameKind8616.NEAR,
        None, CalleeStackCallFailure8616.IR_UNAVAILABLE, 1, 1, 0, 0, 1, (reason,),
    )
    coords = IRCallStackCoordinates8616(0x10000, target_addr=0x10004, callee_sp_proof=proof)
    effect = IRCallStackEffect8616(stack_coordinates=coords)
    call = IRInstr("CALL", None, (), addr=0x10000, call_stack_effect=effect)
    from inertia.pipeline.call_stack_input_outcome import CallStackInputFailure8616

    probe = IRInstr("CALL", None, (), addr=0xFFFD)
    block = IRBlock(0xFFFD, (probe, call))
    failure = CallStackInputFailure8616.POSITION_UNPROVEN
    result = call_stack_inputs._failed_collection_outcome_8616(
        [(block, 0, probe), (block, 1, call)], 0, 1, failure,
    )
    assert result.failure is failure
    assert "call=0x10000 target=0x10004 block=0x10006" in caplog.text
    assert TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED.value in caplog.text


@pytest.mark.parametrize(("middle", "expected"), [("0ee80c00c3", 2), ("50e80c00c3", None)])
def test_nested_stack_effect_requires_real_cs_push(middle: str, expected: int | None) -> None:
    """Only the CS push can supply the second return word for a nested RETF."""
    from tests.semantics.test_call_stack_coordinates import _world
    from tests.semantics.test_callee_stack_effects import _nested_image

    apply_x86_16_compatibility()
    code = _nested_image("e80d00c3", middle, "cb")
    project, _, _, _ = _world(code, 0x1000)
    result = prove_direct_callee_stack_effect_8616(
        project, 0x1000, 0x1003, 0x1010, CallsiteMachineFrameKind8616.NEAR,
    )
    assert result.body is not None
    assert result.return_sp_delta == expected
