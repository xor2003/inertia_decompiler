"""A universal leaf callee's byte census settles once per traversal."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, cast

import pytest

from inertia.ir import native_import_surface_cache as surface_cache
from inertia.ir import real16_invocation_domain as owner
from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616
from tests.ir.test_feasibility_crossing_settlement import _block_of, _first_consult
from tests.ir.test_raw_callee_scoped_call_chain import (
    calls_with_unconditional_helper as calls_with_unconditional_helper,
)

pytestmark = pytest.mark.decompiler


def _census_input(monkeypatch: pytest.MonkeyPatch, world: tuple) -> tuple:
    """Return the branch world's census context and the proof of its CALL."""
    binding, instruction, _registers, _memory = _first_consult(monkeypatch, world)
    consumed = owner._consume_call_boundary_8616(binding.ctx, binding.artifact, _block_of(binding, instruction), instruction)
    assert consumed is not None
    return binding.ctx, consumed.proof


def _fresh(ctx: Any) -> Any:
    """Return a census context of the same authorities that has censused no callee."""
    return replace(
        ctx, censused_callees=set(), native_blocks={}, native_block_boundaries={},
        manifest=set(ctx.manifest), machine_bytes=dict(ctx.machine_bytes), work_units=0, work_limit=10**9,
    )


def _leaf(proof: Any) -> Any:
    """Return the proof's callee as a universal leaf closure."""
    leaf = owner._universal_leaf_closure_8616(proof.callee)
    assert leaf is not None
    return leaf


def _census(ctx: Any, proof: Any) -> Any:
    """Run one callee byte census and return the context's ledger."""
    assert owner._census_callee_bytes_8616(ctx, proof) is None
    return ctx


def _same_bytes(left: Any, right: Any, proof: Any) -> bool:
    """Return whether two contexts bound the same callee rows, spans and boundaries."""
    callee = proof.callee.coverage.artifact.function_addr
    left_blocks = {address: block.instrs for address, block in left.native_blocks[callee].items()}
    right_blocks = {address: block.instrs for address, block in right.native_blocks[callee].items()}
    return (
        left_blocks == right_blocks
        and left.censused_callees == right.censused_callees == {callee}
        and set(left.manifest) == set(right.manifest)
        and left.native_block_boundaries[callee] is right.native_block_boundaries[callee]
        and left.machine_bytes.items() >= right.machine_bytes.items()
    )


def test_a_universal_leaf_byte_census_settles_once_per_traversal(
    calls_with_unconditional_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The second census of the same leaf binds the bytes the first one derived."""
    ctx, proof = _census_input(monkeypatch, calls_with_unconditional_helper)
    leaf = _leaf(proof)
    reference = _census(_fresh(ctx), proof)
    assert owner._settled_leaf_callee_census_8616(_fresh(ctx), leaf) is None
    with segment_call_dependency_traversal_scope_8616():
        first = _census(_fresh(ctx), proof)
        settled = owner._settled_leaf_callee_census_8616(_fresh(ctx), leaf)
        assert settled is not None
        second = _census(_fresh(ctx), proof)
    assert _same_bytes(second, reference, proof)
    assert _same_bytes(first, reference, proof)
    assert second.work_units == len(settled.native) + len(settled.encoded) < reference.work_units
    assert second.native_blocks[proof.callee.coverage.artifact.function_addr] is not settled.native


def test_outside_a_traversal_no_byte_census_settles(
    calls_with_unconditional_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No traversal, no settled byte census: every context derives and pays for it."""
    ctx, proof = _census_input(monkeypatch, calls_with_unconditional_helper)
    leaf = _leaf(proof)
    first = _census(_fresh(ctx), proof)
    assert owner._settled_leaf_callee_census_8616(_fresh(ctx), leaf) is None
    second = _census(_fresh(ctx), proof)
    assert _same_bytes(second, first, proof)
    assert second.work_units == first.work_units


def test_a_callee_that_is_no_universal_leaf_byte_census_never_settles(
    calls_with_unconditional_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A closure with a nested CALL derives its bytes in every census."""
    ctx, proof = _census_input(monkeypatch, calls_with_unconditional_helper)
    leaf = _leaf(proof)
    nested = replace(cast(Any, proof), callee=replace(leaf, callsite_addrs=(0x1234,)))
    assert owner._universal_leaf_closure_8616(nested.callee) is None
    with segment_call_dependency_traversal_scope_8616():
        first = _census(_fresh(ctx), nested)
        assert owner._settled_leaf_callee_census_8616(_fresh(ctx), leaf) is None
        second = _census(_fresh(ctx), nested)
    assert _same_bytes(second, first, nested)
    assert second.work_units == first.work_units


def test_a_byte_census_under_another_context_authority_derives_again(
    calls_with_unconditional_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A context with another entry provenance never inherits the settled bytes."""
    ctx, proof = _census_input(monkeypatch, calls_with_unconditional_helper)
    leaf = _leaf(proof)
    stranger = _fresh(replace(ctx, environment_digest="another-launch"))
    with segment_call_dependency_traversal_scope_8616():
        first = _census(_fresh(ctx), proof)
        assert owner._settled_leaf_callee_census_8616(stranger, leaf) is None
        second = _census(stranger, proof)
    assert _same_bytes(second, first, proof)
    assert second.work_units == first.work_units


def test_a_byte_census_is_not_served_after_its_callee_surface_changes(
    calls_with_unconditional_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The settled bytes are served only while the callee's surface is still current."""
    ctx, proof = _census_input(monkeypatch, calls_with_unconditional_helper)
    leaf = _leaf(proof)
    with segment_call_dependency_traversal_scope_8616():
        first = _census(_fresh(ctx), proof)
        monkeypatch.setattr(surface_cache, "native_boundary_source_current_8616", lambda project, boundary: False)
        assert owner._settled_leaf_callee_census_8616(_fresh(ctx), leaf) is None
        second = _census(_fresh(ctx), proof)
    assert _same_bytes(second, first, proof)
    assert second.work_units == first.work_units


def test_same_census_retains_whole_leaf_only_while_all_addresses_are_complete(
    calls_with_unconditional_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A whole request uses the same address domain as a scoped selection."""
    ctx, proof = _census_input(monkeypatch, calls_with_unconditional_helper)
    leaf = _leaf(proof)
    artifact = leaf.coverage.artifact
    ctx = _census(_fresh(ctx), proof)
    retained = ctx.native_blocks[artifact.function_addr]
    work = ctx.work_units
    addresses = frozenset(block.addr for block in artifact.blocks)
    assert owner._censused_callee_blocks_cover_8616(ctx, leaf, addresses)
    assert owner._censused_callee_blocks_cover_8616(ctx, leaf, None)
    _census(ctx, proof)
    assert ctx.work_units == work
    assert ctx.native_blocks[artifact.function_addr] is retained

    address = artifact.blocks[-1].addr
    key = (leaf.coverage.boundary.addr, address)
    ctx.prefix_native_entries[key] = (leaf.coverage.boundary, address)
    assert not owner._censused_callee_blocks_cover_8616(ctx, leaf, None)
    assert not owner._censused_callee_blocks_cover_8616(ctx, leaf, addresses)
    del ctx.prefix_native_entries[key]
    with monkeypatch.context() as changed:
        changed.setattr(surface_cache, "native_boundary_source_current_8616", lambda project, boundary: False)
        assert not owner._censused_callee_blocks_cover_8616(ctx, leaf, None)
    del retained[address]
    assert not owner._censused_callee_blocks_cover_8616(ctx, leaf, None)
    assert not owner._censused_callee_blocks_cover_8616(ctx, leaf, addresses)


@pytest.mark.parametrize("stale", [False, True])
def test_settled_leaf_reauthenticates_its_source_for_prefix_capture(
    calls_with_unconditional_helper: tuple, monkeypatch: pytest.MonkeyPatch, stale: bool,
) -> None:
    ctx, proof = _census_input(monkeypatch, calls_with_unconditional_helper)
    address = _leaf(proof).coverage.artifact.function_addr

    def fresh():
        return replace(_fresh(ctx), prefix_capture_requested=True, prefix_sources=owner._PrefixSourceBindings8616())

    with surface_cache.native_import_request_8616(), segment_call_dependency_traversal_scope_8616():
        first = _census(fresh(), proof)
        source = first.prefix_sources.bindings[address]
        if stale:
            monkeypatch.setattr(surface_cache, "native_census_source_current_8616", lambda *_a, **_kw: False)
        second = _census(fresh(), proof)
        assert _same_bytes(second, first, proof)
        if stale:
            assert address not in second.prefix_sources.bindings
            assert not owner._censused_callee_blocks_cover_8616(second, _leaf(proof), None)
        else:
            assert second.prefix_sources.bindings[address].key is source.key
            assert owner._censused_callee_blocks_cover_8616(second, _leaf(proof), None)


@pytest.mark.parametrize("kind", ["nested", "absent", "leaf"])
def test_prefix_capture_only_retains_replayable_callees(
    calls_with_unconditional_helper: tuple, monkeypatch: pytest.MonkeyPatch, kind: str,
) -> None:
    """An unservable crossing must not spend the budget for a future extension."""
    binding, instruction, _, _ = _first_consult(monkeypatch, calls_with_unconditional_helper)
    ctx = replace(binding.ctx, prefix_capture_requested=True, prefix_call_consumptions=[])
    block = _block_of(binding, instruction)
    consumed = owner._consume_call_boundary_8616(ctx, binding.artifact, block, instruction)
    assert consumed is not None
    leaf = _leaf(consumed.proof)
    consumed = replace(consumed, preserved_registers=("cs",), selector_scope=None)
    if kind != "leaf":
        callee = None if kind == "absent" else replace(leaf, callsite_addrs=(0x1234,))
        consumed = replace(consumed, proof=replace(consumed.proof, callee=callee))
    before = ctx.work_units
    with segment_call_dependency_traversal_scope_8616():
        owner._record_prefix_call_8616(ctx, binding.artifact, block, instruction, consumed)
    assert ctx.prefix_capture_requested is (kind == "leaf")
    assert len(ctx.prefix_call_consumptions) == (kind == "leaf")
    assert ctx.work_units - before == (kind == "leaf")
