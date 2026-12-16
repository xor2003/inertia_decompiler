"""Regression coverage for the near-call proof receipt."""

import json

from inertia.ir.core import IRRefusal
from inertia.semantics.call_stack_coordinates import CallsiteMachineFrameKind8616
from inertia.semantics.callee_stack_effects import CalleeStackCallFailure8616, CalleeStackCallResult8616
from tools.dev.repro_near_call_stack_effect import _call_report


def test_missing_ir_retains_each_block_refusal_in_order() -> None:
    refusals = (IRRefusal("selector", "ambiguous destination", 48), IRRefusal("coverage", "gap", 63))
    effect = CalleeStackCallResult8616(
        object(), 16, 19, 32, CallsiteMachineFrameKind8616.NEAR, None,
        CalleeStackCallFailure8616.IR_UNAVAILABLE, 1, 1, 0, 0, 1, refusals,
    )
    receipt = json.loads(json.dumps(_call_report(effect)))
    assert receipt["complete"] is False
    assert receipt["failure_chain"][0]["reason"] == "ir_unavailable"
    assert receipt["cause"] == {
        "stage": "callee_ir", "reason": "selector", "refusals": [row.to_dict() for row in refusals],
    }
