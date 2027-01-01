"""An operation-local interval union preserves every protected native byte."""

import time

import pytest

from inertia.ir import real16_invocation_domain as owner
from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616

pytestmark = pytest.mark.decompiler


def _ctx(
    spans: list[tuple[int, int]], limit: int = 10000, deadline: float | None = None
) -> owner._PathCensusContext8616:
    """Provide a real census context the compiled guard accepts.

    The installed extension enforces ``ctx: _PathCensusContext8616`` at
    call time; a namespace fake cannot cross the boundary, so the fixture
    builds the authentic dataclass and varies only the resource fields
    this private guard consumes.
    """
    return owner._PathCensusContext8616(
        project=None, selector=0, image=None, boot=None, chain=None,
        call_preservations=(), entry_call_preservations=(),
        declared_services=(), environment_digest=None, environment=None,
        arena=None, service_consumptions=[], stop_block_addr=None,
        callsite_addr=None, callsite_call_state=None, callsite_memory=None,
        manifest=list(spans), machine_bytes={}, native_blocks={},
        checked_stores=0, censused_callees=set(), raw_facts=set(),
        normalized_facts=set(), classified_facts=set(),
        materialized_facts=set(), failures=0, work_units=0,
        work_limit=limit,
        deadline=time.monotonic() + 10 if deadline is None else deadline,
    )


@pytest.mark.parametrize(
    ("known", "unknown", "expected"),
    [
        ({}, set(), True),
        ({10: 0}, set(), False),
        ({}, {16}, False),
        ({17: 0}, {19}, True),
        ({}, {20}, False),
        ({21: 0}, set(), True),
    ],
)



def test_exact_overlap_and_boundary(known: dict[int, int], unknown: set[int], expected: bool) -> None:
    """Adjacent/overlapping intervals retain exact half-open byte protection."""
    spans = [(10, 3), (10, 3), (12, 3), (15, 2), (20, 1)]
    ctx = _ctx(spans)
    with segment_call_dependency_traversal_scope_8616():
        assert owner._feasibility_code_unmodified_8616(ctx, owner.PathMemory8616(known, set(unknown))) is expected
    assert ctx.manifest == spans


def test_union_is_exact_and_construction_is_charged() -> None:
    """Insertion and unique merges are charged before any protected-byte query."""
    ctx = _ctx([(10, 3), (10, 3), (12, 3), (15, 2), (20, 1)])
    with segment_call_dependency_traversal_scope_8616():
        assert owner._feasibility_protected_union_8616(ctx) == ((10, 17), (20, 21))
    assert ctx.work_units == 9


@pytest.mark.parametrize(("limit", "expected"), [(9, True), (8, False)])
def test_total_exact_limit(limit: int, expected: bool) -> None:
    """Equality with the existing work cap remains admitted; exceeding refuses."""
    ctx = _ctx([(10, 3), (10, 3), (12, 3), (15, 2), (20, 1)], limit=limit)
    with segment_call_dependency_traversal_scope_8616():
        assert owner._feasibility_code_unmodified_8616(ctx, owner.PathMemory8616()) is expected
    assert ctx.work_units == 9


def test_taint_expiry_and_exhaustion_refuse_before_construction() -> None:
    """Existing entry guards prevent work after expiry/taint/exhaustion."""
    cases = [
        (_ctx([(10, 1)]), owner.PathMemory8616(tainted=True)),
        (_ctx([(10, 1)], deadline=time.monotonic() - 1), owner.PathMemory8616()),
        (_ctx([(10, 1)], limit=-1), owner.PathMemory8616()),
    ]
    for ctx, memory in cases:
        with segment_call_dependency_traversal_scope_8616():
            assert not owner._feasibility_code_unmodified_8616(ctx, memory)
        assert ctx.work_units == 0


def test_nonpositive_extents_protect_no_bytes() -> None:
    """Original empty Python ranges remain empty, without inventing protection."""
    ctx = _ctx([(10, 0), (10, -2)])
    with segment_call_dependency_traversal_scope_8616():
        assert owner._feasibility_code_unmodified_8616(ctx, owner.PathMemory8616({10: 0}))
    assert ctx.work_units == 2


def test_total_work_reduces_duplicate_native_spans() -> None:
    """Saved byte visits exceed all charged insertion/merge construction work."""
    ctx = _ctx([(0x1000, 3)] * 100 + [(0x1002, 4)] * 80 + [(0x1010, 2)] * 3)
    with segment_call_dependency_traversal_scope_8616():
        assert owner._feasibility_code_unmodified_8616(ctx, owner.PathMemory8616())
    # 183 input insertions + 3 unique merges; the clean overlay needs no queries.
    assert ctx.work_units == 186


@pytest.mark.parametrize("inside", [None, "known", "unknown", "gap"])
def test_sparse_writes_straddling_code(inside: str | None) -> None:
    """Check both ledgers cheaply outside code and resolve interior holes exactly."""
    spans = [(1000 + 3 * i, 2) for i in range(200)]
    ctx = _ctx(spans)
    ctx.manifest = owner.FetchedCodeSpans8616(spans)
    known = {0: 1, 2000: 2}
    unknown = {999, 1600}
    if inside == "known":
        known[1000] = 3
    if inside == "unknown":
        unknown.add(1598)
    if inside == "gap":
        unknown.add(1002)
    with segment_call_dependency_traversal_scope_8616():
        memory = owner.PathMemory8616(known, unknown)
        assert owner._feasibility_code_unmodified_8616(ctx, memory) is (inside in (None, "gap"))
    if inside is None:
        assert len(known) + len(unknown) <= ctx.work_units < len(spans)


def test_sparse_write_exhaustion_refuses() -> None:
    """The second ledger walk must fit the same budget as the first."""
    ctx = _ctx([], limit=5)
    ctx.manifest = owner.FetchedCodeSpans8616((100 + i, 1) for i in range(20))
    with segment_call_dependency_traversal_scope_8616():
        memory = owner.PathMemory8616({0: 1, 130: 2}, {140})
        assert not owner._feasibility_code_unmodified_8616(ctx, memory)
        assert ctx.work_units > ctx.work_limit
