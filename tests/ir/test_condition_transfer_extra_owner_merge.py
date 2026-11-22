"""Regression: authenticated-extra-owner fact canonicalization in
condition_transfer (POINT jcc provenance-duplication defect).

An authenticated extra block (membership census absent from func.blocks) may
decode an extent terminating at an instruction already owned by a canonical
block; facts identical in every ConditionIR field except block_addr must
merge to the canonical owner. Genuinely different facts must remain.
"""
from inertia.ir.condition_ir import ConditionIR
from inertia.lowering import condition_transfer as ct


def _cond(**kw):
    base = {
        "op": "slt", "lhs": "L", "rhs": "R", "width_bits": 16,
        "source": ("cmp", "jl"), "producer_insn": 0x1F79, "src_insn": 0x1F7C,
        "block_addr": 0x1F76, "taken_target": 0x2001,
        "fallthrough_target": 0x1F7E, "operand_bind_insn": None,
    }
    base.update(kw)
    return ConditionIR(**base)


def _ownership(extra=()):
    return ct._ConditionFunctionOwnership8616(
        decoded_block_addrs=frozenset(), conditional_owners={},
        register_topology=None, relift_blocks=(),
        extra_block_addrs=frozenset(extra))


def _merge(retained, extra):
    return ct._merge_extra_owner_fact_duplicates_8616(
        list(retained), _ownership(extra))


def test_identical_extra_merges_to_canonical():
    canon = _cond(block_addr=0x1F76)
    extra = _cond(block_addr=0x1F73)
    merged, dropped = _merge([canon, extra], extra=(0x1F73,))
    assert dropped == 1 and merged == [canon]


def test_differing_fields_stay_conflict():
    canon = _cond(block_addr=0x1F76)
    for kw in (
        {"op": "sgt"}, {"rhs": "OTHER"}, {"producer_insn": 0x1F7A},
        {"taken_target": 0x3000}, {"operand_bind_insn": 0x1F7B},
        {"fallthrough_target": 0x1F7F}, {"width_bits": 8},
        {"source": ("cmp", "jge")},
        {"register_bindings": (object(),)},
        {"relative_edge": object()},
        {"producer_semantics": {"k": 1}},
    ):
        merged, dropped = _merge(
            [canon, _cond(block_addr=0x1F73, **kw)], extra=(0x1F73,))
        assert dropped == 0 and len(merged) == 2, kw


def test_unhashable_operands_do_not_crash_or_merge_wrongly():
    canon = _cond(block_addr=0x1F76, lhs={"seg": "ss", "off": -2}, rhs=[8])
    same = _cond(block_addr=0x1F73, lhs={"seg": "ss", "off": -2}, rhs=[8])
    merged, dropped = _merge([canon, same], extra=(0x1F73,))
    assert dropped == 1 and merged == [canon]
    diff = _cond(block_addr=0x1F73, lhs={"seg": "ss", "off": -3}, rhs=[8])
    merged, dropped = _merge([canon, diff], extra=(0x1F73,))
    assert dropped == 0 and len(merged) == 2


def test_unique_extra_without_canonical_is_kept():
    only = _cond(block_addr=0x1F73)
    merged, dropped = _merge([only], extra=(0x1F73,))
    assert dropped == 0 and merged == [only]


def test_ambiguous_canonical_owner_keeps_all():
    a, b, e = (_cond(block_addr=x) for x in (0x1F76, 0x1F77, 0x1F73))
    merged, dropped = _merge([a, b, e], extra=(0x1F73,))
    assert dropped == 0 and len(merged) == 3


def test_unauthenticated_twin_not_merged():
    canon = _cond(block_addr=0x1F76)
    twin = _cond(block_addr=0x1F77)
    merged, dropped = _merge([canon, twin], extra=(0x1F73,))
    assert dropped == 0 and len(merged) == 2


def test_output_order_stable():
    canon = _cond(block_addr=0x1F76)
    extra = _cond(block_addr=0x1F73)
    other = _cond(block_addr=0x1F80, src_insn=0x1F90, producer_insn=0x1F8E)
    merged, dropped = _merge([other, extra, canon], extra=(0x1F73,))
    assert dropped == 1 and merged == [other, canon]


def test_stats_count_merge():
    retained = [_cond(block_addr=0x1F76), _cond(block_addr=0x1F73)]
    ownership = _ownership(extra=(0x1F73,))
    merged, dropped = ct._merge_extra_owner_fact_duplicates_8616(
        retained, ownership)
    assert dropped == 1 and len(merged) == 1
    stats = ct._ConditionOwnershipStats8616(
        raw_fact_count=2, normalized_fact_count=2, classified_fact_count=2,
        materialized_count=1, failure_count=0, merged_duplicate_count=1)
    assert stats.merged_duplicate_count == 1
