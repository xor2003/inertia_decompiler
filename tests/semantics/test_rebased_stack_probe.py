"""Check live stack probe proof for a function sliced out of an executable."""

from dataclasses import replace
from typing import Any

import pytest

from inertia.cli.project_loading import _build_project_from_bytes
from inertia.semantics.call_stack_coordinates import _stack_probe_contract_coordinates_8616
from inertia.semantics.callsite_summary import CallsiteSummary8616

pytestmark = pytest.mark.decompiler

def test_rebased_probe_retains_original_body_and_rechecks_both_calls():
    """An identical rel16 call can reach a helper outside the local slice."""
    origin = 0x2800
    local = 0x1000
    caller = bytes.fromhex("b80600 e81a00 c3")
    probe = bytes.fromhex("59 8bdc 2bd8 720a 3b1e c202 7204 8be3 ffe1")
    parent = _build_project_from_bytes(
        caller.ljust(32, b"\x90") + probe + bytes.fromhex("ebfe 909090"), base_addr=origin, entry_point=origin,
    )
    project: Any = _build_project_from_bytes(caller, base_addr=local, entry_point=local)
    project._inertia_original_project = parent
    project._inertia_original_linear_delta = origin - local
    summary = CallsiteSummary8616(
        local + 3, origin + 32, local + 6, "call", 0, (), None, None, None,
        stack_probe_helper=True, stack_probe_allocation_size=6,
    )

    def collect(current=summary, retained=None):
        return _stack_probe_contract_coordinates_8616(
            project, current, 6, None, None, None, retained, retained is not None,
        )

    result = collect()
    assert result is not None
    proof = result.callee_sp_proof
    assert proof.project is project
    assert proof.callsite_addr == local + 3
    assert proof.body.coverage.boundary.project is parent
    assert result.callsite_addr == local + 3
    assert result.net_sp_delta == -6
    assert result.has_proven_sp_delta
    project._inertia_original_project = None
    assert not result.has_proven_sp_delta
    project._inertia_original_project = parent
    assert collect(retained=proof).callee_sp_proof is proof
    # A returning failure tail can clobber BP and bypass the allocation.
    parent.loader.memory.store(origin + 49, bytes.fromhex("bdefbe ffe1"))
    assert collect() is None
    assert not result.has_proven_sp_delta
    parent.loader.memory.store(origin + 49, bytes.fromhex("ebfe"))
    assert collect(replace(summary, target_addr=origin + 33)) is None
    project._inertia_original_linear_delta += 1
    assert collect() is None
    project._inertia_original_linear_delta -= 1
    for image, addr in ((parent, origin + 4), (project, local + 4),
                        (parent, origin + 1), (project, local + 1), (parent, origin + 32)):
        memory = image.loader.memory
        original = memory.load(addr, 1)
        memory.store(addr, b"\x90")
        assert collect() is None
        assert collect(retained=proof) is None
        assert not result.has_proven_sp_delta
        memory.store(addr, original)
