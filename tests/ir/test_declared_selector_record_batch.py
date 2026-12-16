"""Layer: IR tests.
Responsibility: preserve selector-record batch cardinality and native mutation refusal.
"""
from dataclasses import replace
from functools import wraps

import pytest

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("mutation", ["none", "late_record", "late_index", "native", "foreign_scope", "duplicates", "mixed_foreign", "mixed_full_native", "mixed_full_index"])
def test_native_record_batch(mutation: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two native calls share authority while all late corruptions refuse."""
    from inertia.ir import declared_selector_call_preservation as collector
    from inertia.ir.entry_domain_call_preservation import consume_entry_selector_call_preservation_batch_8616
    from tests.ir.test_forward_declared_call_scope import _collect, _forward_world
    from tests.ir.test_scoped_selector_callee import _prove

    world = _forward_world(helper_bytes=b"\xc3")
    scope = _prove(world)
    records = collector.collect_declared_selector_call_preservations_8616(world[0], scope)
    assert len(records) == 2 and all(row.failure is None for row in records)
    assert all(row.callee is None for row in records)
    if mutation in ("mixed_full_native", "mixed_full_index"):
        full = _collect(world)[0]
        assert full.callee is not None
        records = (replace(records[0], callee=full.callee), records[1])
        assert records[0].complete_for_selector(scope)
    offered_scope = replace(scope) if mutation == "foreign_scope" else scope
    offered = (records[0], records[0]) if mutation == "duplicates" else records
    if mutation == "mixed_foreign":
        offered = (records[0], replace(records[1], artifact=replace(records[1].artifact)))
    fired = []
    original = collector._bound_record_8616

    @wraps(original)
    def mutate_after_bound_record(
        project: object, scope: collector.DeclaredSegmentInvariant, index: collector.DecodedDirectCallsiteIndex8616,
        entry: collector.DecodedDirectCallsite8616, projection: collector.DeclaredSelectorCallsite8616,
        callee: object, *, index_facts: object = None, callee_facts: object = None,
        position: collector._CallerInstructionPosition8616 | None = None,
    ) -> collector.EntryDomainCallPreservation8616 | collector._PreparedCall8616:
        result = original(
            project, scope, index, entry, projection, callee,
            index_facts=index_facts, callee_facts=callee_facts, position=position,
        )
        if not fired:
            fired.append(True)
            if mutation == "late_record":
                object.__setattr__(records[0], "materialized_count", 0)
            elif mutation in ("late_index", "mixed_full_index"):
                records[0].index._entries_by_normalized_target.clear()
            elif mutation in ("native", "mixed_full_native"):
                world[0].loader.memory.store(0x1050, b"\x90")
        return result

    monkeypatch.setattr(collector, "_bound_record_8616", mutate_after_bound_record)
    verdicts = consume_entry_selector_call_preservation_batch_8616(offered, offered_scope)
    assert len(verdicts) == len(offered)
    expected = (True, True) if mutation == "none" else (True, False) if mutation == "mixed_foreign" else (False, False)
    assert verdicts == expected
    if mutation in ("late_record", "late_index", "native", "mixed_full_native", "mixed_full_index"):
        assert fired == [True]
