"""Keep alternate x86 decodes distinct while proving common terminal paths."""

import pytest

from inertia.cli.project_loading import _build_project_from_bytes
from inertia.frontend.x86_16.frontend_instruction_reachability import collect_instruction_reachability_8616
from inertia.semantics.terminal_stack_cleanup import terminal_stack_cleanup_at_address_8616

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("encoded,cleanup", [
    ("75 01 3d d0 e8 24 01 cb", 0),
    ("75 01 3d d0 e8 24 01 ca 04 00", 4),
    ("75 01 b8 c3 90 cb", None),
    ("75 01 3d d0 e8 ff e0", None),
])
def test_return_paths_require_independent_decodes_with_a_common_terminal(encoded, cleanup):
    """A branch inside CMP's immediate can rejoin, return separately or escape."""
    data = bytes.fromhex(encoded)
    project = _build_project_from_bytes(data, base_addr=0x1000, entry_point=0x1000)
    paths = collect_instruction_reachability_8616(
        project, entry=0x1000, region_start=0x1000, region_end=0x1000 + len(data),
    )
    assert not paths.complete
    assert paths.failure_count > 0
    result = terminal_stack_cleanup_at_address_8616(project, 0x1000)
    assert result.complete is (cleanup is not None)
    assert result.consistent_cleanup == cleanup
    if cleanup is not None:
        assert result.consistent_return_frame_kind is not None
        assert result.consistent_return_frame_kind.value == "far"
        assert result.consistent_return_operand_bits == 16


@pytest.mark.parametrize(("alternate", "delta"), [("24 13", 2), ("50 90", None)])
def test_independent_join_preserves_both_instruction_streams(alternate: str, delta: int | None) -> None:
    """A separately reached join closes both decodes, including any alternate PUSH."""
    from inertia.frontend.x86_16.compat import apply_x86_16_compatibility
    from inertia.semantics.callee_stack_effects import prove_direct_callee_stack_effect_8616
    from inertia.semantics.callsite_summary import CallsiteMachineFrameKind8616

    apply_x86_16_compatibility()
    data = bytes.fromhex(f"e8 01 00 c3 75 05 72 01 3d {alternate} 40 c3")
    project = _build_project_from_bytes(data, base_addr=0x1000, entry_point=0x1000)
    paths = collect_instruction_reachability_8616(
        project, entry=0x1004, region_start=0x1000, region_end=0x1000 + len(data),
    )
    assert paths.complete
    assert {(0x1008, 0x100B), (0x1009, 0x100B)} <= set(paths.successor_edges)
    assert (0x1008, 0x1009) not in paths.successor_edges
    assert {0x1008, 0x1009, 0x100B} <= set(paths.reachable_instruction_addrs)
    result = prove_direct_callee_stack_effect_8616(
        project, 0x1000, 0x1003, 0x1004, CallsiteMachineFrameKind8616.NEAR,
    )
    assert result.body is not None
    assert result.return_sp_delta == delta
