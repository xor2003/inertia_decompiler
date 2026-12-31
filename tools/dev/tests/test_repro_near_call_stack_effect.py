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


def test_boundary_inventory_cannot_promote_a_missing_proof() -> None:
    from inertia.cli.project_loading import _build_project_from_bytes
    from inertia.semantics.callee_stack_effects import prove_direct_callee_stack_effect_8616
    from tools.dev.repro_near_call_stack_effect import _diagnose_call

    for condition in (0x73, 0x7D):
        data = bytes.fromhex("83fb02") + bytes([condition]) + bytes.fromhex(
            "09d1e32effa70f00 c3c3c3 0c000d00 e8eaff c3"
        )
        project = _build_project_from_bytes(data, base_addr=0x1000, entry_point=0x1013)
        effect = prove_direct_callee_stack_effect_8616(
            project, 0x1013, 0x1016, 0x1000, CallsiteMachineFrameKind8616.NEAR,
        )
        for cs in (None, 0x100, 0x101):
            report = _diagnose_call(effect, cs)
            observations = report.pop("boundary_observations")
            assert report == _call_report(effect)
            assert not report["complete"]
            assert report["return_sp_delta"] is None
            expected = [0x100C, 0x100D] if condition == 0x73 and cs == 0x100 else []
            assert [edge["target"] for edge in observations["conditional_edges"]] == expected


def test_helper_observation_requires_matching_bytes_and_never_infers_delta() -> None:
    from inertia.cli.project_loading import _build_project_from_bytes
    from inertia.semantics.callee_stack_effects import prove_direct_callee_stack_effect_8616
    from tools.dev.repro_near_call_stack_effect import _diagnose_call

    for pop in (0x59, 0x58):
        data = bytes.fromhex("e80100c3") + bytes([pop]) + bytes.fromhex(
            "8bdc2bd8720a3b1eb60072048be3ffe1ebfe"
        )
        project = _build_project_from_bytes(data, base_addr=0x1000, entry_point=0x1000)
        effect = prove_direct_callee_stack_effect_8616(
            project, 0x1000, 0x1003, 0x1004, CallsiteMachineFrameKind8616.NEAR,
        )
        report = _diagnose_call(effect, None)
        helper = report["boundary_observations"]["helper"]
        if pop == 0x59:
            assert helper["kind"] == "STACK_PROBE"
            assert helper["matched_bytes"] == 17
        else:
            assert helper is None
        assert report["return_sp_delta"] is None
        assert report["complete"] is False
