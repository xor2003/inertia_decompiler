"""Admission for optional second-pass CALL proofs never grants a proof."""
from dataclasses import dataclass, replace
from types import SimpleNamespace

import pytest

from inertia.ir import entry_domain_call_preservation as calls
from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616

Failure = calls.EntryDomainCallPreservationFailure8616
Phase = calls._CallCollectionPhase8616


@dataclass(frozen=True)
class _Record:
    binding: object
    failure: object = Failure.SELECTOR_WINDOW_UNPROVED


@pytest.mark.parametrize("control", [
    "defer", "success", "different", "fresh", "fits", "phase", "cheaper", "other_failure", "unseen", "unbound",
])
def test_declared_retries_keep_work_for_independent_proofs(control):
    record = _Record(SimpleNamespace(target_addr=None if control == "unbound" else 42))
    scheduler = calls._DeclaredRetryWork8616()
    with segment_call_dependency_traversal_scope_8616(census_work_limit=30 if control == "fits" else 29) as traversal:
        def run():
            traversal.census_work_units += 10
            return replace(record, failure=Failure.CALLEE_INCOMPLETE)

        if control != "unseen":
            scheduler.attempt(record, Phase.COMPLETE, lambda: replace(record, failure=None))
        scheduler.attempt(record, Phase.COMPLETE, run)

        def next_attempt():
            if control == "cheaper":
                traversal.census_work_units += 9
                return replace(record, failure=Failure.CALLEE_INCOMPLETE)
            result = run()
            if control == "success":
                return replace(result, failure=None)
            if control == "other_failure":
                return replace(result, failure=Failure.DEPENDENCY_UNPROVEN)
            return result
        scheduler.attempt(record, Phase.COMPLETE, next_attempt)
        if control == "fresh":
            scheduler = calls._DeclaredRetryWork8616()
        if control == "different":
            record = _Record(SimpleNamespace(target_addr=43))
        phase = Phase.DECLARED_CALLEE if control == "phase" else Phase.COMPLETE
        before = traversal.census_work_units
        result = scheduler.attempt(record, phase, lambda: replace(record, failure=None))
        assert traversal.census_work_units == before
        if control == "defer":
            assert result.failure is Failure.RETRY_DEFERRED
            assert result.binding is record.binding
            assert record.failure is Failure.SELECTOR_WINDOW_UNPROVED
        else:
            assert result.failure is None
