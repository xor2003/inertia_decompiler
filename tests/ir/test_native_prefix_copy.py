"""Detached native prefix selections preserve whole-block proof boundaries."""
import time
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest

from inertia.frontend.x86_16.bootstrap import apply_x86_16_bootstrap
from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616
from inertia.ir import native_import_surface_cache as cache
from inertia.ir import real16_invocation_domain as domain
from inertia.ir import vex_import as vex
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from tests.ir.test_native_import_surface_cache import _world


@pytest.fixture
def native_world() -> tuple[object, ExactFunctionRangeBoundary8616]:
    """Build two native blocks through the canonical registered lifter."""
    apply_x86_16_bootstrap()
    project, boundary, _calls, _request = _world(bytes.fromhex('b83412eb02909089d0c3'))
    assert len(boundary.blocks) == 2
    return project, boundary


def _select(project: object, boundary: ExactFunctionRangeBoundary8616,
            selected: frozenset[int] | None = None,
            terminal: tuple[int, int] | None = None, *,
            retain_cold_projection: bool = True, census_rows=None) -> cache.NativeCensusBlockSelection8616 | None:
    return cache._request_native_census_blocks_8616(
        project, boundary, vex._census_raw_native_blocks_8616,
        selected_blocks=selected,
        producers=(domain._census_reimport_8616, *vex._census_finishing_producers_8616(),
                   *vex._native_import_producers_8616()),
        terminal=terminal, retain_cold_projection=retain_cold_projection, census_rows=census_rows,
    )


def _prefix_len(block: object, stop: int) -> int:
    """Count rows an exact cutoff consumes, mirroring the census helper."""
    return sum(1 for row in block.instrs if row.addr <= stop)


def test_one_use_cold_prefix_detaches_once_and_cannot_poison_warm_selection(native_world, monkeypatch):
    """A selective terminal read may skip retention while keeping source and prefix evidence."""
    project, boundary = native_world
    head = boundary.addr
    copies = []
    detach = cache.deepcopy

    def observed(blocks, memo=None):
        if isinstance(blocks, dict):
            copies.append(set(blocks))
        return detach(blocks, memo)

    monkeypatch.setattr(cache, "deepcopy", observed)
    with cache.native_import_request_8616():
        prefix = _select(project, boundary, frozenset({head}), (head, head), retain_cold_projection=False)
        assert copies == [{head}]
        assert prefix is not None and prefix.prefix_rows == ((head, head),)
        assert prefix.source_binding is not None
        object.__setattr__(prefix.blocks[head].instrs[0], "addr", -1)
        full = _select(project, boundary)
        assert full is not None and full.blocks[head].instrs[0].addr == head
        copies.clear()
        warm = _select(project, boundary, frozenset({head}), (head, head), retain_cold_projection=False)
        assert warm is not None and set(warm.blocks) == {head}
        assert warm.prefix_rows == ((head, head),)
        assert copies == [{head}]


def test_cold_prefix_never_copies_unrequested_rows(native_world, monkeypatch):
    """The first prefix query must not clone unused blocks or terminal suffixes."""
    project, boundary = native_world
    head = boundary.addr
    copied_blocks = []
    original = cache.deepcopy

    def observe(value, memo=None):
        rows = value.values() if isinstance(value, dict) else value
        if isinstance(rows, (tuple, list)) or isinstance(value, dict):
            copied_blocks.extend(block for block in rows if isinstance(block, IRBlock))
        return original(value, memo)

    monkeypatch.setattr(cache, 'deepcopy', observe)
    with cache.native_import_request_8616():
        prefix = _select(project, boundary, selected=frozenset({head}), terminal=(head, head))
        assert prefix is not None and prefix.prefix_rows == ((head, head),)
        assert copied_blocks
        assert all(block.addr == head for block in copied_blocks)
        assert all(row.addr <= head for block in copied_blocks for row in block.instrs)
        prefix_work = prefix.work_units
        object.__setattr__(prefix.blocks[head].instrs[0], 'op', 'CORRUPTED_PREFIX')
        full = _select(project, boundary)
        assert full is not None and full.prefix_rows == ()
        assert full.source_binding is not None and prefix.source_binding is not None
        assert full.source_binding.key is prefix.source_binding.key
        assert set(full.blocks) == boundary.block_addrs_set
        assert full.blocks[head].instrs[0].op != 'CORRUPTED_PREFIX'
        assert len(full.blocks[head].instrs) > len(prefix.blocks[head].instrs)
        assert full.work_units > prefix_work


def test_terminal_prefix_copy_detaches_only_consumed_rows(native_world):
    """A valid cutoff returns only prefix rows; every row stays detached."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        full = _select(project, boundary)
        stop = head
        expected = _prefix_len(full.blocks[head], stop)
        assert 0 < expected < len(full.blocks[head].instrs)
        prefixed = _select(project, boundary, terminal=(head, stop))
        assert prefixed is not None
        assert prefixed.prefix_rows == ((head, stop),)
        full_block = full.blocks[head]
        prefix_block = prefixed.blocks[head]
        assert len(prefix_block.instrs) == expected
        assert all(row.addr <= stop for row in prefix_block.instrs)
        assert prefix_block.addr == full_block.addr
        assert prefix_block.refusals == full_block.refusals
        assert prefix_block.successor_addrs == full_block.successor_addrs
        assert all(row is not other for row, other in
                   zip(prefix_block.instrs, full_block.instrs[:expected], strict=True))
        # Detached-row isolation: mutating the returned copy cannot poison
        # the cached projection or a later selection.
        object.__setattr__(prefix_block.instrs[0], "addr", -1)
        again = _select(project, boundary, terminal=(head, stop))
        assert again is not None and again.blocks[head].instrs[0].addr == stop


def test_terminal_charge_reflects_actual_copy(native_world):
    """Only the eliminated suffix copy may disappear from the charge."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        full = _select(project, boundary)
        stop = head
        suffix = len(full.blocks[head].instrs) - _prefix_len(full.blocks[head], stop)
        assert suffix > 0
        hit_full = _select(project, boundary)
        hit_prefix = _select(project, boundary, terminal=(head, stop))
        assert hit_prefix is not None and hit_full is not None
        assert hit_full.work_units - hit_prefix.work_units == suffix


@pytest.mark.parametrize("bad", [
    "head", ("head",), ("head", "x"), ("x", 0), ("other", 0), ("head", -1), ("head", "last"),
])
def test_invalid_terminal_falls_back_to_full_copy(native_world, bad):
    """Missing, mistyped, out-of-selection or degenerate cutoffs never truncate."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        seeded = _select(project, boundary)
        rows = seeded.blocks[head].instrs
        resolved = tuple(
            rows[-1].addr if item == "last"
            else head if item == "head"
            else head + 0x8000 if item == "other"
            else item
            for item in bad
        )
        selected = _select(project, boundary, terminal=resolved)
        assert selected is not None
        assert selected.prefix_rows == ()
        assert len(selected.blocks[head].instrs) == len(rows)


def test_stop_at_last_row_is_degenerate_full_copy(native_world):
    """A cutoff at the final consumed row leaves nothing to eliminate."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        seeded = _select(project, boundary)
        last = seeded.blocks[head].instrs[-1].addr
        selected = _select(project, boundary, terminal=(head, last))
        assert selected is not None and selected.prefix_rows == ()
        assert len(selected.blocks[head].instrs) == len(seeded.blocks[head].instrs)


def test_prefix_block_binds_cutoff_but_never_whole(native_world):
    """A prefix copy binds exactly the consumed rows; a whole bind refuses."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        full = _select(project, boundary)
        stop = head
        prefixed = _select(project, boundary, terminal=(head, stop))
        artifact = full.blocks[head]
        native = prefixed.blocks[head]
        assert domain._native_block_bound_8616(native, artifact, stop_after=stop)
        assert not domain._native_block_bound_8616(native, artifact)


def test_full_and_foreign_selections_stay_whole(native_world):
    """Selections without a terminal keep every row, including after one."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        seeded = _select(project, boundary)
        _select(project, boundary, terminal=(head, head))
        ordinary = _select(project, boundary)
        partial = _select(project, boundary, selected=frozenset({head}))
        assert ordinary is not None and ordinary.prefix_rows == ()
        assert len(ordinary.blocks[head].instrs) == len(seeded.blocks[head].instrs)
        assert partial is not None and partial.prefix_rows == ()
        assert len(partial.blocks[head].instrs) == len(seeded.blocks[head].instrs)


def test_source_change_never_returns_stale_prefix_rows(native_world):
    """A changed operand byte must refuse or re-derive — never stale rows."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        first = _select(project, boundary)
        project.loader.memory.store(head + 1, b"\x90")
        second = _select(project, boundary, terminal=(head, head))
        # Production declines a mid-session byte change outright; a terminal
        # request must observe the identical refusal — never a stale copy.
        assert second is None or (
            second.source_binding is not None
            and second.source_binding.key != first.source_binding.key
        )


def test_suffix_calls_are_not_native_bound():
    first = IRInstr("CJMP", None, (), addr=10)
    before = IRInstr("CALL", None, (), addr=11)
    terminal = IRInstr("CALL", None, (), addr=12)
    suffix = IRInstr("CALL", None, (), addr=13)
    artifact = IRBlock(10, (first, before, terminal, suffix))
    native = IRBlock(10, (first, before, terminal))
    calls = domain._feasibility_call_rows_8616(
        {10: artifact}, {10: native}, frozenset({10}), 12,
        prefix_blocks=frozenset({10}),
    )
    assert id(before) in calls
    assert id(suffix) not in calls


@pytest.mark.parametrize("cached", [True, False])
def test_full_selection_clears_old_prefix_metadata(monkeypatch, cached):
    project = object()
    boundary = SimpleNamespace(project=project, addr=10)
    full = IRBlock(10, (IRInstr("CJMP", None, (), addr=10), IRInstr("STORE", None, (), addr=11)))
    ctx = SimpleNamespace(project=project, deadline=time.monotonic()+5,
        work_units=0, accounted_work_units=0, work_limit=20000,
        prefix_capture_requested=False, census_rows={}, prefix_native_entries={(10, 10): (boundary, 10)})
    if cached:
        monkeypatch.setattr(cache, "_request_native_census_blocks_8616",
                            lambda *_a, **_k: cache.NativeCensusBlockSelection8616({10: full}, 0))
    else:
        monkeypatch.setattr(domain, "_census_reimport_8616", lambda *_a: None)
        monkeypatch.setattr(domain, "_uncached_native_effect_blocks_8616", lambda *_a: {10: full})
    result = domain._native_effect_blocks_8616(ctx, boundary)
    assert result == {10: full}
    assert (10, 10) not in ctx.prefix_native_entries
    corrupt = replace(full, instrs=(full.instrs[0], IRInstr("CALL", None, (), addr=11)))
    prefixes = frozenset(block for function, block in ctx.prefix_native_entries if function == 10)
    calls = domain._feasibility_call_rows_8616(
        {10: corrupt}, result, frozenset({10}), 10, prefix_blocks=prefixes,
    )
    assert calls == {}, "the full native map must reject changed suffix effects"


def _repeated_store_context(prefix):
    """Build the native cutoff and resource surfaces consumed by the real importer."""
    project = object()
    boundary = SimpleNamespace(project=project, addr=prefix.addr)
    ctx = SimpleNamespace(
        project=project, deadline=time.monotonic() + 5, work_units=0,
        accounted_work_units=0, work_limit=20000, prefix_capture_requested=False, census_rows={},
        native_blocks={prefix.addr: {prefix.addr: prefix}},
        prefix_native_entries={(prefix.addr, prefix.addr): (boundary, prefix.addr)},
    )
    return ctx, boundary


def test_prefix_upgrade_repeated_store_requires_whole_block(monkeypatch):
    """A REP consumer upgrades to a detached full block before binding."""
    row = IRInstr("STORE", None, (), addr=10)
    suffix = IRInstr("CALL", None, (), addr=11)
    full = IRBlock(10, (row, suffix))
    artifact = IRFunctionArtifact(10, (full,))
    ctx, boundary = _repeated_store_context(IRBlock(10, (row,)))

    def select(project, bound, _builder, *, selected_blocks, terminal, **_kwargs):
        assert project is ctx.project and bound is boundary
        assert selected_blocks == frozenset({10}) and terminal is None
        return cache.NativeCensusBlockSelection8616({10: deepcopy(full)}, 0)

    monkeypatch.setattr(cache, "_request_native_census_blocks_8616", select)
    result, failure = domain._repeated_store_native_8616(ctx, artifact, full)
    assert failure is None and domain._native_block_bound_8616(result, full)
    assert result is not full
    assert ctx.native_blocks[10][10] is result
    assert not ctx.prefix_native_entries


@pytest.mark.parametrize("missing", [True, False])
def test_repeated_store_upgrade_cannot_authorize_missing_or_refused_rows(monkeypatch, missing):
    """A failed/missing full import cannot substitute the earlier prefix."""
    prefix = IRBlock(10, (IRInstr("STORE", None, (), addr=10),))
    full = replace(prefix, instrs=(*prefix.instrs, IRInstr("CALL", None, (), addr=11)))
    artifact = IRFunctionArtifact(10, (full,))
    ctx, boundary = _repeated_store_context(prefix)

    def select(project, bound, _builder, *, selected_blocks, terminal, **_kwargs):
        assert project is ctx.project and bound is boundary
        assert selected_blocks == frozenset({10}) and terminal is None
        if missing:
            return cache.NativeCensusBlockSelection8616({}, 0)
        raise ValueError("full native block unavailable")

    monkeypatch.setattr(cache, "_request_native_census_blocks_8616", select)
    result, failure = domain._repeated_store_native_8616(ctx, artifact, full)
    assert result is None
    assert failure is None if missing else failure is domain.Real16InvocationFailure8616.NATIVE_EFFECT_UNPROVEN
    assert not domain._native_block_bound_8616(result, full)
    assert ctx.native_blocks[10][10] is prefix


def test_cutoff_metadata_retains_unselected_and_other_function_entries():
    """Refreshing one selected block cannot erase another block's obligation."""
    boundary = SimpleNamespace(addr=10)
    ctx = SimpleNamespace(prefix_native_entries={(10, 10): (boundary, 10),
        (10, 20): (boundary, 20), (30, 10): (boundary, 10)})
    domain._record_native_prefix_selection_8616(ctx, boundary, {10: IRBlock(10)}, ())
    assert set(ctx.prefix_native_entries) == {(10, 20), (30, 10)}


def test_full_rows_are_shared_only_within_one_census_and_projection(native_world):
    project, boundary = native_world
    rows = {}
    with cache.native_import_request_8616():
        first = _select(project, boundary, census_rows=rows)
        again = _select(project, boundary, census_rows=rows)
        separate = _select(project, boundary, census_rows={})
        assert first and again and separate
        assert again.blocks is not first.blocks
        assert again.work_units == len(first.blocks) < separate.work_units
        for address, block in first.blocks.items():
            assert again.blocks[address] is block
            assert separate.blocks[address] is not block
        head = boundary.addr
        partial = _select(project, boundary, frozenset({head}), (head, head), census_rows=rows)
        assert partial and partial.blocks[head] is not first.blocks[head]
        assert partial.prefix_rows == ((head, head),)
    with cache.native_import_request_8616():
        fresh = _select(project, boundary, census_rows=rows)
        assert fresh and fresh.blocks[head] is not first.blocks[head]


def test_alternating_projections_keep_independent_detached_rows():
    """Two callers can alternate return premises for the same helper address."""
    rows = {}
    block = IRBlock(10, instrs=(IRInstr(op="RET", dst=None, args=(), addr=10),))
    first = cache._CensusProjection(object(), (), {10: block}, True, ())
    second = replace(first, key=object())

    def select(projection):
        return cache._detach_census_selection_8616(projection, projection.blocks, rows)

    a, cold = select(first)
    b, other = select(second)
    again, warm = select(first)
    assert a[10] is not block and b[10] is not a[10]
    assert again is not a and again[10] is a[10]
    assert warm == 1 < cold == other
    replaced, work = select(replace(first))
    assert replaced[10] is not a[10] and work == cold

    # Replacement and eviction must both require fresh detachment.
    for _ in range(cache._MAX_RECORDS):
        select(replace(first))
    assert len(rows) == cache._MAX_RECORDS
    evicted, work = select(first)
    assert evicted[10] is not a[10] and work == cold


def test_complete_block_subset_memo_cannot_substitute_another_selection(native_world):
    """Repeat full blocks only, with separate dictionaries and an exact membership check."""
    project, boundary = native_world
    rows = {}
    subset = frozenset({boundary.addr})
    with cache.native_import_request_8616():
        first = _select(project, boundary, subset, census_rows=rows)
        repeated = _select(project, boundary, subset, census_rows=rows)
        assert first and repeated
        assert repeated.blocks is not first.blocks
        assert repeated.blocks[boundary.addr] is first.blocks[boundary.addr]
        assert repeated.work_units < first.work_units
        empty = _select(project, boundary, frozenset(), census_rows=rows)
        assert empty and not empty.blocks
        restored = _select(project, boundary, subset, census_rows=rows)
        assert restored and set(restored.blocks) == subset
        separate = _select(project, boundary, subset, census_rows={})
        assert separate and separate.blocks[boundary.addr] is not restored.blocks[boundary.addr]


def test_census_memo_caps_total_detached_blocks(monkeypatch):
    """Small projections may coexist, but cannot pin unlimited detached rows."""
    monkeypatch.setattr(cache, "_MAX_BLOCKS", 3)
    rows = {}
    blocks = {n: IRBlock(n) for n in range(4)}
    first = cache._CensusProjection(object(), (), blocks, True, ())
    second = replace(first, key=object())
    select = cache._detach_census_selection_8616
    select(first, {0: blocks[0], 1: blocks[1]}, rows)
    select(second, {2: blocks[2], 3: blocks[3]}, rows)
    assert list(rows) == [id(second)]
    result, _ = select(first, blocks, rows)
    assert set(result) == set(blocks)
    assert list(rows) == [id(second)]


def test_terminal_growth_detaches_the_selection_once(native_world, monkeypatch):
    """A second terminal copies its selection once, keeping the full clone private."""
    project, boundary = native_world
    head = boundary.addr
    calls = []
    original = cache.deepcopy

    def observe(value, memo=None):
        if isinstance(value, dict):
            calls.append(set(value))
        return original(value, memo)

    monkeypatch.setattr(cache, "deepcopy", observe)
    with cache.native_import_request_8616():
        first = _select(project, boundary, frozenset({head}), (head, head), census_rows={})
        assert first and first.prefix_rows == ((head, head),)
        calls.clear()
        full = _select(project, boundary, None, (head, head + 3), census_rows={})
        assert full and not full.prefix_rows and len(full.blocks) == 2
        assert len(calls) == 1
        assert full.blocks[head] is not first.blocks[head]
        object.__setattr__(full.blocks[head].instrs[0], "addr", -1)
        again = _select(project, boundary, census_rows={})
        assert again and again.blocks[head].instrs[0].addr == head
        assert first.blocks[head].instrs[0].addr == head


def test_terminal_growth_declines_cold_and_observable_clones(native_world, monkeypatch):
    """Only an owned cache hit may transfer the private inventory."""
    project, boundary = native_world
    fetch = vex._census_raw_native_blocks_8616
    with cache.native_import_request_8616():
        cold, owned = vex._fetch_terminal_census_rows_8616(project, boundary, fetch)
        assert cold and not owned
        warm, owned = vex._fetch_terminal_census_rows_8616(project, boundary, fetch)
        assert warm and owned and warm[0] is not cold[0]
        supplied, owned = vex._fetch_terminal_census_rows_8616(project, boundary, lambda *_: cold)
        assert supplied is cold and not owned
        original = vex._copy_native_surface_8616
        monkeypatch.setattr(vex, "_copy_native_surface_8616", lambda surface: original(surface))
        for _ in range(2):
            rows, owned = vex._fetch_terminal_census_rows_8616(project, boundary, fetch)
            assert rows and not owned


def test_terminal_growth_retains_unpublished_blocks_from_owned_clone(native_world, monkeypatch):
    """A later terminal can read a private suffix without another full raw clone."""
    project, boundary = native_world
    head = boundary.addr
    tail = head + 7
    fetch = vex._fetch_terminal_census_rows_8616
    hits = []

    def observe(*args):
        rows, owned = fetch(*args)
        hits.append(owned)
        return rows, owned

    monkeypatch.setattr(vex, "_fetch_terminal_census_rows_8616", observe)
    with cache.native_import_request_8616():
        first = _select(project, boundary, frozenset({head}), (head, head), census_rows={})
        assert first and first.prefix_rows == ((head, head),)
        grown = _select(project, boundary, frozenset({head}), (head, head + 3), census_rows={})
        assert grown and not grown.prefix_rows and set(grown.blocks) == {head}
        assert hits == [True]
        object.__setattr__(grown.blocks[head].instrs[0], "addr", -1)
        later = _select(project, boundary, None, (tail, tail), census_rows={})
        assert later and later.prefix_rows == ((tail, tail),)
        assert later.blocks[head].instrs[0].addr == head
        assert hits == [True]


def test_warm_callee_keeps_unpublished_blocks_private(native_world, monkeypatch):
    """A warm nonterminal selection needs only its publication copy, even on first use."""
    project, boundary = native_world
    head = boundary.addr
    copies = []
    original = cache.deepcopy

    def observe(value, memo=None):
        if isinstance(value, dict):
            copies.append(set(value))
        return original(value, memo)

    monkeypatch.setattr(cache, "deepcopy", observe)
    with cache.native_import_request_8616():
        cold = vex._census_raw_native_blocks_8616(project, boundary)
        assert cold
        copies.clear()
        first = _select(project, boundary, frozenset({head}), census_rows={})
        assert first and set(first.blocks) == {head}
        assert copies == [{head}]
        object.__setattr__(first.blocks[head].instrs[0], "addr", -1)
        full = _select(project, boundary, census_rows={})
        assert full and len(full.blocks) == 2
        assert full.blocks[head].instrs[0].addr == head
        assert copies == [{head}, set(full.blocks)]


def test_complete_cold_selection_transfers_only_a_fresh_owned_clone(native_world):
    """Consume a complete clone once. Neither the source nor a later request can alias it."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        original = vex._census_raw_native_blocks_8616(project, boundary)
        assert original
        selected = frozenset(block.addr for block in original)
        first = _select(project, boundary, selected, retain_cold_projection=False, census_rows={})
        assert first and first.source_binding and not first.prefix_rows
        assert first.work_units <= 2 * len(selected)
        assert first.blocks[head] is not next(block for block in original if block.addr == head)
        object.__setattr__(first.blocks[head].instrs[0], "addr", -1)
        second = _select(project, boundary, selected, retain_cold_projection=False, census_rows={})
        assert second and second.blocks[head].instrs[0].addr == head
        partial = _select(project, boundary, selected, (head, head), retain_cold_projection=False, census_rows={})
        assert partial and partial.prefix_rows == ((head, head),)


def test_complete_cold_selection_detaches_borrowed_inventory(native_world, monkeypatch):
    """Even a complete set from a replacement fetch must remain private."""
    project, boundary = native_world
    with cache.native_import_request_8616():
        original = vex._census_raw_native_blocks_8616(project, boundary)
        assert original
        selected = frozenset(block.addr for block in original)
        monkeypatch.setattr(vex, "_fetch_terminal_census_rows_8616", lambda *_: (original, False))
        result = _select(project, boundary, selected, retain_cold_projection=False, census_rows={})
        assert result and result.work_units > 2 * len(selected)
        for block in original:
            assert result.blocks[block.addr] is not block


@pytest.mark.parametrize("borrowed", [False, True])
def test_one_shot_terminal_clone_avoids_second_graph_copy(native_world, monkeypatch, borrowed):
    """Transfer a private subset only once, keeping a borrowed graph and later wider reads isolated."""
    project, boundary = native_world
    head = boundary.addr
    with cache.native_import_request_8616():
        original = vex._census_raw_native_blocks_8616(project, boundary)
        assert original
        if borrowed:
            monkeypatch.setattr(vex, "_fetch_terminal_census_rows_8616", lambda *_: (original, False))
        memo = {}
        prefix = _select(project, boundary, frozenset({head}), (head, head),
                         retain_cold_projection=False, census_rows=memo)
        assert prefix and prefix.prefix_rows == ((head, head),) and not memo
        assert (prefix.work_units > len(original) + 1) is borrowed
        object.__setattr__(prefix.blocks[head].instrs[0], "addr", -1)
        assert next(b for b in original if b.addr == head).instrs[0].addr == head
        wider = _select(project, boundary, census_rows=memo)
        assert wider and wider.blocks[head].instrs[0].addr == head
        assert len(wider.blocks[head].instrs) > len(prefix.blocks[head].instrs)
