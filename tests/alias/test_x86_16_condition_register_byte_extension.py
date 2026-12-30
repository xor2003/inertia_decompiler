"""Prove zero-extended condition values from independently reaching bytes."""

import pytest

from inertia.alias.condition_register_bindings import (
    ConditionRegisterSourceBindingVerdict8616,
    bind_condition_register_sources_8616,
)
from inertia.cli.project_loading import _build_project_from_bytes
from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.frontend_function_boundary import exact_function_range_boundary_8616
from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import IRBinaryValue, IRValue, MemSpace


@pytest.fixture(scope="module", autouse=True)
def _initialize_native_frontend() -> None:
    """Install near-branch resolution even when this module runs alone."""
    apply_x86_16_bootstrap()


def _bind(prefix, register="ax", compare="83 f8 01", width_bits=16, *, joined=False):
    """Use native decoded CFG facts, with the comparison in another block."""
    base = 0x1000
    producer = base + len(prefix) + 2
    code = prefix + bytes.fromhex("eb 00 " + compare + " 75 01 c3 c3")
    project = _build_project_from_bytes(code, base_addr=base, entry_point=base)
    function = exact_function_range_boundary_8616(project, base, base + len(code))
    assert function is not None
    assert producer in function.block_addrs_set
    if joined:
        assert set(function.predecessors_by_block[base + 10]) == {base + 2, base + 7}
    assert set(function.predecessors_by_block[producer]) == {base + 10 if joined else base}
    condition = ConditionIR(
        op="ne",
        lhs=IRValue(MemSpace.REG, name=register, size=width_bits // 8),
        rhs=IRValue(MemSpace.CONST, const=1, size=width_bits // 8),
        width_bits=width_bits,
        source=("cmp", "jne"),
        producer_insn=producer,
        src_insn=producer + len(bytes.fromhex(compare)),
        block_addr=producer,
        producer_semantics=("cmp_reg_imm16", register, 1),
    )
    expected = bind_condition_register_sources_8616(function, (condition,))
    cfg = project.analyses.CFGFast(normalize=True, force_complete_scan=False)
    recovered = cfg.kb.functions[base]
    assert producer in recovered.block_addrs_set
    for node in recovered.graph.nodes:
        if node.addr == producer or (joined and node.addr == base + 10):
            assert {pred.addr for pred in recovered.graph.predecessors(node)} == set(
                function.predecessors_by_block[node.addr]
            )
    actual = bind_condition_register_sources_8616(recovered, (condition,))
    assert actual == expected
    return actual


@pytest.mark.parametrize(
    ("register", "load", "clear", "compare"),
    [
        ("ax", "8a 46 08", "2a e4", "83 f8 01"),
        ("bx", "8a 5e 08", "30 ff", "83 fb 01"),
        ("cx", "8a 4e 08", "30 ed", "83 f9 01"),
        ("dx", "8a 56 08", "30 f6", "83 fa 01"),
    ],
)
@pytest.mark.parametrize("clear_first", [False, True])
def test_zero_extended_register_binds_exact_byte(register, load, clear, compare, clear_first):
    """Disjoint byte definitions prove a word irrespective of their order."""
    prefix = bytes.fromhex(f"{clear} {load}" if clear_first else f"{load} {clear}")
    result = _bind(prefix, register, compare)

    assert result.verdict is ConditionRegisterSourceBindingVerdict8616.MATERIALIZED
    binding, = result.conditions[0].register_bindings
    assert binding.register_name == register
    assert binding.value == IRBinaryValue(
        "and",
        IRValue(MemSpace.SS, name="bp", offset=8, size=1),
        IRValue(MemSpace.CONST, const=0xFF, size=2),
        size=2,
    )
    assert result.stats.classified_fact_count == result.stats.materialized_count == 1
    assert result.stats.failure_count == 0


@pytest.mark.parametrize(
    "prefix",
    [
        "8a 46 08",  # AH remains unknown.
        "2a e4",  # AL remains unknown.
        "8a 46 08 b4 01",  # Nonzero AH is not zero extension.
        "8a 46 08 2a e4 fe c4",  # Later high-byte write.
        "8a 46 08 2a e4 fe c0",  # Later low-byte update.
        "8a 46 08 2a e4 c6 46 08 05",  # Memory no longer equals saved AL.
        "26 a0 34 12 2a e4",  # ES is not a proven DS storage source.
    ],
)
def test_byte_extension_refuses_incomplete_or_changed_sources(prefix):
    """A missing lane or stale memory must stay unknown."""
    result = _bind(bytes.fromhex(prefix))

    assert result.verdict is ConditionRegisterSourceBindingVerdict8616.UNKNOWN_REFUSE
    assert not result.conditions[0].register_bindings
    assert result.stats.materialized_count == 0
    assert result.stats.failure_count == 1


@pytest.mark.parametrize("left,right", [(8, 8), (8, 10), (10, 8)])
def test_byte_sources_join_across_both_cfg_arms(left, right):
    """Every incoming path must agree on the same byte storage."""
    prefix = bytes.fromhex(f"74 05 8a 46 {left:02x} eb 03 8a 46 {right:02x} 2a e4")
    result = _bind(prefix, joined=True)
    if left != right:
        assert result.verdict is ConditionRegisterSourceBindingVerdict8616.UNKNOWN_REFUSE
        assert not result.conditions[0].register_bindings
        assert result.stats.materialized_count == 0
        assert result.stats.failure_count == 1
        return

    assert result.verdict is ConditionRegisterSourceBindingVerdict8616.MATERIALIZED
    binding, = result.conditions[0].register_bindings
    assert binding.value.lhs == IRValue(MemSpace.SS, name="bp", offset=8, size=1)


def test_cleared_ah_does_not_prove_upper_eax_word():
    """AX byte coverage must never manufacture a 32-bit register value."""
    result = _bind(bytes.fromhex("8a 46 08 2a e4"), "eax", "66 83 f8 01", 32)

    assert result.verdict is ConditionRegisterSourceBindingVerdict8616.UNKNOWN_REFUSE
    assert not result.conditions[0].register_bindings


def test_zero_extended_global_byte_keeps_ds_identity():
    """Word reconstruction must not flatten or relabel the source segment."""
    result = _bind(bytes.fromhex("a0 34 12 2a e4"))

    assert result.verdict is ConditionRegisterSourceBindingVerdict8616.MATERIALIZED
    binding, = result.conditions[0].register_bindings
    assert binding.value.lhs == IRValue(MemSpace.DS, offset=0x1234, size=1)
