"""Parent controls for consistent root accounting and bounded census allocation."""

from dataclasses import replace

import pytest

from tests.fixtures.segment_nonleaf_test_helpers import _Chain, call_preservation


@pytest.mark.parametrize("budget", (1, 2))
def test_constructor_and_revalidation_share_root_budget(budget: int) -> None:
    """Construction cannot report acceptance that immediately fails revalidation."""
    chain = _Chain()
    closure = chain.mid_closure()
    with call_preservation.segment_call_dependency_traversal_scope_8616() as construction:
        construction.remaining_proofs = budget
        proof = chain.root_proof(closure)
        assert construction.remaining_proofs == 0

    expected = budget == 2
    expected_failure = (
        None if expected else call_preservation.SegmentCallPreservationFailure8616.DEPENDENCY_BUDGET_EXHAUSTED
    )
    assert proof.failure is expected_failure
    with call_preservation.segment_call_dependency_traversal_scope_8616() as revalidation:
        revalidation.remaining_proofs = budget
        assert proof.complete is expected
        assert revalidation.remaining_proofs == 0
    assert proof.materialized_count == int(expected)
    assert proof.failure_count == int(not expected)


def test_root_proof_refuses_changed_mid_call_bytes() -> None:
    """Changing the encoded call invalidates the previously covered callee body."""
    chain = _Chain()
    closure = chain.mid_closure()
    assert chain.root_proof(closure).complete

    chain.project.loader.memory.store(0x2001, b"\xfe")

    assert not chain.cov_mid.complete
    proof = chain.root_proof(closure)
    assert proof.failure is call_preservation.SegmentCallPreservationFailure8616.COVERAGE_INCOMPLETE
    assert not proof.complete


@pytest.mark.parametrize("field", ("census", "proofs"))
def test_oversized_census_is_refused_by_resource_guard(field: str) -> None:
    """Oversized retained tuples refuse before building per-call lookup tables."""
    chain = _Chain()
    closure = chain.mid_closure()
    if field == "census":
        closure = replace(closure, callsite_addrs=tuple(range(257)))
    else:
        state = replace(closure.state, call_preservations=(chain.mid_leaf_proof,) * 257)
        closure = replace(closure, state=state)
    proof = chain.root_proof(closure)
    assert proof.failure is call_preservation.SegmentCallPreservationFailure8616.DEPENDENCY_BUDGET_EXHAUSTED
    assert not proof.complete


@pytest.mark.parametrize("field", ("coverage", "state"))
def test_malformed_leaf_closure_is_refused_before_dereference(field: str) -> None:
    """The retained-field guard also covers a leaf with no dependency census."""
    chain = _Chain()
    closure = replace(chain.leaf_closure, **{field: None})
    proof = call_preservation.prove_segment_call_preservation_8616(
        chain.cov_mid, closure, chain.index, 0x2000,
    )
    assert proof.failure is call_preservation.SegmentCallPreservationFailure8616.DEPENDENCY_STALE
    assert not proof.complete
