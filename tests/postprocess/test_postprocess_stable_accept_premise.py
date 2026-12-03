"""An accepted postprocess delta keeps the stage's retained entry premise.

The final gates recognize a conditional function only from a complete
same-premise receipt: a stage entry marked ``stable`` must carry no premise.
The acceptance arm that reclassifies a consumed delta as benign therefore
publishes ``conditional`` for a premise-bound comparison and ``stable`` only
for an unconditional one.
"""

from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from typing import Any

import pytest

from inertia.cli.generated_c_artifacts import conditional_tail_snapshot_8616
from inertia.postprocess import decompiler_postprocess_stage as post_stage
from inertia.validation.declared_entry_premise import valid_entry_premise_projection_8616
from inertia.validation.tail_validation import x86_16_tail_validation_result_preserves_behavior

pytestmark = pytest.mark.decompiler


def _premise() -> dict[str, object]:
    """Build one valid declared-entry receipt for a conditional function."""
    payload = {"declaration": {"entry_offset": 858, "name": "sub_22aa"}}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return {
        "status": "conditional",
        "payload": payload,
        "sha256": hashlib.sha256(encoded.encode()).hexdigest(),
    }


def _changed_validation(premise: dict[str, object] | None) -> dict[str, Any]:
    """Build the comparison result one acceptance arm consumes (a lost stack write)."""
    validation: dict[str, Any] = {
        "changed": True,
        "status": "changed",
        "mode": "live_out",
        "summary_text": "stack_writes: -stack_slot:SS:BP-0xc:size2",
        "delta": {
            "stack_writes": {"added": (), "removed": ("stack_slot:SS:BP-0xc:size2",)},
        },
    }
    if premise is not None:
        validation["entry_premise"] = premise
    return validation


def _accept(premise: dict[str, object] | None) -> tuple[SimpleNamespace, dict[str, Any]]:
    """Run the acceptance arm with text regeneration suppressed; return its owner and function info."""
    owner = SimpleNamespace(
        codegen=SimpleNamespace(_inertia_postprocess_regeneration_disabled=True),
        project=SimpleNamespace(),
    )
    function_info: dict[str, Any] = {}
    post_stage._postprocess_stable_accept_8616(owner, _changed_validation(premise), function_info)
    return owner, function_info


def _projections(owner: SimpleNamespace, function_info: dict[str, Any]) -> list[Any]:
    """Return the stage entry as published to the function info, the codegen and the project."""
    published = owner.project._inertia_last_tail_validation_snapshot
    assert isinstance(published, dict)
    return [
        function_info["x86_16_tail_validation"]["postprocess"],
        owner.codegen._inertia_tail_validation_snapshot["postprocess"],
        published["postprocess"],
    ]


def test_accepted_delta_keeps_a_retained_premise_conditional() -> None:
    """A premise-bound comparison stays conditional in every published projection."""
    premise = _premise()
    assert valid_entry_premise_projection_8616(premise)
    owner, function_info = _accept(premise)

    for entry in _projections(owner, function_info):
        assert entry["changed"] is False
        assert entry["status"] == "conditional"
        assert entry["entry_premise"] == premise
        assert "delta" not in entry
        assert x86_16_tail_validation_result_preserves_behavior(entry) is True
    entry = owner.project._inertia_last_tail_validation_snapshot["postprocess"]
    assert conditional_tail_snapshot_8616({"structuring": entry, "postprocess": entry}) is True


def test_accepted_delta_without_premise_stays_stable() -> None:
    """An unconditional comparison keeps its stable, premise-free receipt."""
    owner, function_info = _accept(None)

    for entry in _projections(owner, function_info):
        assert entry["status"] == "stable"
        assert entry["changed"] is False
        assert "entry_premise" not in entry
        assert x86_16_tail_validation_result_preserves_behavior(entry) is True
    entry = owner.project._inertia_last_tail_validation_snapshot["postprocess"]
    # A premise-free receipt is a plain pass for this stage, never a conditional one.
    assert conditional_tail_snapshot_8616({"structuring": entry, "postprocess": entry}) is False


def test_gates_refuse_a_stable_entry_that_carries_a_premise() -> None:
    """The consumer contract: a stable-marked entry with a premise is no receipt."""
    incoherent = {"changed": False, "status": "stable", "entry_premise": _premise()}
    assert x86_16_tail_validation_result_preserves_behavior(incoherent) is False
    conditional_stage = dict(incoherent, status="conditional")
    assert conditional_tail_snapshot_8616({"structuring": conditional_stage, "postprocess": incoherent}) is False
