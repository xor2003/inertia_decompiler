"""Focused tests for typed external tail-call inventory.

Layer: postprocess evidence consumption
Responsibility: preserve every frontend-proven callsite in validation inventory.
"""

from types import SimpleNamespace

import pytest
from angr.block import CapstoneInsn
from capstone import CS_ARCH_X86, CS_MODE_16, Cs

import inertia.lowering.analysis_helpers as analysis_helpers
import inertia.postprocess.decompiler_postprocess_calls as calls


def test_all_function_callsites_include_frontend_proven_tail_call(monkeypatch) -> None:
    """Count an external tail jump separately from an ordinary machine call."""
    function = SimpleNamespace(get_call_sites=lambda: (0x1001,))
    project = SimpleNamespace(arch=SimpleNamespace(name="86_16"))
    monkeypatch.setattr(
        calls,
        "collect_neighbor_call_targets",
        lambda _function: (
            SimpleNamespace(callsite_addr=0x1001),
            SimpleNamespace(callsite_addr=0x1010),
        ),
    )

    assert calls._all_function_callsite_addrs_8616(project, function) == (0x1001, 0x1010)


def test_tail_jump_target_requires_sidecar_function_entry_evidence() -> None:
    """Do not misclassify an IDA function chunk as a separate tail-called function."""
    project = SimpleNamespace(
        _inertia_lst_metadata=SimpleNamespace(function_entry_addrs=frozenset({0x103CA, 0x14590})),
    )

    assert analysis_helpers._tail_jump_target_is_function_entry_8616(project, 0x103CA) is True
    assert analysis_helpers._tail_jump_target_is_function_entry_8616(project, 0x14590) is True
    assert analysis_helpers._tail_jump_target_is_function_entry_8616(project, 0x10E35) is False


@pytest.mark.parametrize("tail_kind", [
    analysis_helpers.CallTargetKind8616.DIRECT_NEAR_TAIL_JUMP,
    analysis_helpers.CallTargetKind8616.DIRECT_FAR_TAIL_JUMP,
    analysis_helpers.CallTargetKind8616.STORED_NEAR_TAIL_JUMP,
])
@pytest.mark.parametrize("proven_entry", [True, False])
def test_neighbor_inventory_preserves_tail_kind_after_cfg_patching(
    tail_kind: analysis_helpers.CallTargetKind8616, proven_entry: bool,
) -> None:
    """Keep decoded tail origin when CFG exposes the jump as a callsite."""
    kinds = analysis_helpers.CallTargetKind8616
    jump_bytes = {
        kinds.DIRECT_NEAR_TAIL_JUMP: "e9 ed 3f",
        kinds.DIRECT_FAR_TAIL_JUMP: "ea 00 00 00 05",
        kinds.STORED_NEAR_TAIL_JUMP: "ff 26 00 02",
    }
    block_bytes = {0x1010: jump_bytes[tail_kind]}
    if tail_kind is kinds.STORED_NEAR_TAIL_JUMP:
        block_bytes[0x1000] = "c7 06 00 02 00 40"

    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    decoded: dict[int, SimpleNamespace] = {}
    for address, data in block_bytes.items():
        instructions = tuple(decoder.disasm(bytes.fromhex(data), address))
        assert len(instructions) == 1
        decoded[address] = SimpleNamespace(
            capstone=SimpleNamespace(insns=tuple(CapstoneInsn(insn) for insn in instructions)),
        )

    def block(address: int, *, opt_level: int = 0) -> SimpleNamespace:
        assert opt_level == 0
        return decoded[address]

    project = SimpleNamespace(
        arch=SimpleNamespace(name="86_16"),
        loader=SimpleNamespace(main_object=SimpleNamespace(
            linked_base=0x1000,
            min_addr=0x1000,
            max_addr=0x7FFF,
            initial_register_values={"cs": 0x100},
        )),
        factory=SimpleNamespace(block=block),
        _inertia_lst_metadata=SimpleNamespace(
            function_entry_addrs={0x5000} if proven_entry else {0x6000},
        ),
    )
    function = SimpleNamespace(
        addr=0x1000,
        project=project,
        block_addrs_set=tuple(sorted(decoded)),
        get_call_sites=lambda: (0x1010,),
        get_call_target=lambda _address: 0x5000,
        get_call_return=lambda _address: 0x1013,
    )

    targets = analysis_helpers.collect_neighbor_call_targets(function)

    assert len(targets) == 1
    assert targets[0].callsite_addr == 0x1010
    assert targets[0].target_addr == 0x5000
    expected_kind = tail_kind if proven_entry else analysis_helpers.CallTargetKind8616.CFG_RESOLVED_CALL
    assert targets[0].kind is expected_kind
    assert targets[0].return_addr == (None if proven_entry else 0x1013)


def test_tail_seed_projects_to_owned_callsite_summary() -> None:
    """Give later consumers typed evidence for a decoded external tail jump."""
    seed = analysis_helpers.CallTargetSeed(
        callsite_addr=0x103C6,
        target_addr=0x14590,
        return_addr=None,
        kind=analysis_helpers.CallTargetKind8616.DIRECT_NEAR_TAIL_JUMP,
    )

    summary = calls._tail_call_summary_from_seed_8616(seed)

    assert summary is not None
    assert summary.callsite_addr == seed.callsite_addr
    assert summary.target_addr == seed.target_addr
    assert summary.kind == seed.kind.value
    assert summary.arg_count == 0
    assert summary.return_used is False
