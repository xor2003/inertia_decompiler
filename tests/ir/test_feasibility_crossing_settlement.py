"""A feasibility crossing settles its callee part once per traversal."""

from __future__ import annotations

import time
from dataclasses import replace
from typing import Any, cast

import pytest

from inertia.ir import native_import_surface_cache as surface_cache
from inertia.ir import real16_invocation_domain as owner
from inertia.ir.entry_domain_call_preservation import EntryDomainCallPreservation8616
from inertia.ir.segment_call_preservation import segment_call_dependency_traversal_scope_8616
from tests.ir.test_native_call_feasibility import _binding_reaches_scratch, _branch_world
from tests.ir.test_raw_callee_scoped_call_chain import _collect
from tests.ir.test_raw_callee_scoped_call_chain import calls_with_pending_helper as calls_with_pending_helper

pytestmark = pytest.mark.decompiler


def _first_consult(monkeypatch: pytest.MonkeyPatch, world: tuple, *, prepared: bool = False) -> tuple:
    """Keep the binding and the incoming state of the branch world's first scratch consult."""
    real_scope = owner.invocation_feasible_scope_8616
    consults: list[tuple] = []

    def scope(**kwargs: Any) -> Any:
        binding = kwargs.get("apply_call")
        if binding is not None:
            def proxy(instruction: Any, registers: Any, memory: Any) -> Any:
                if not consults and _binding_reaches_scratch(binding, instruction):
                    consults.append((binding, instruction, dict(registers), memory.copy()))
                return binding(instruction, registers, memory)
            kwargs["apply_call"] = proxy
        return real_scope(**kwargs)

    monkeypatch.setattr(owner, "invocation_feasible_scope_8616", scope)
    assert _collect(world if prepared else _branch_world(world))
    assert len(consults) == 1
    binding, instruction, registers, memory = consults[0]
    binding.ctx.deadline = time.monotonic() + 60.0
    return binding, instruction, registers, memory


def _count_callee_simulations(monkeypatch: pytest.MonkeyPatch) -> list:
    """Return the sink that receives every context that simulates a callee."""
    real_simulate = owner._simulate_scope_8616
    sink: list = []

    def simulate(ctx: Any, artifact: Any, *args: Any, **kwargs: Any) -> Any:
        if kwargs.get("callsite_addr") is None:
            sink.append(ctx)
        return real_simulate(ctx, artifact, *args, **kwargs)

    monkeypatch.setattr(owner, "_simulate_scope_8616", simulate)
    return sink


def _known(memory: Any) -> dict:
    """Return an overlay's known bytes as a plain dictionary."""
    return dict(memory.known.items())


def test_an_identical_crossing_settles_its_callee_once_per_traversal(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The second identical crossing replays the first one's callee exits."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    simulations = _count_callee_simulations(monkeypatch)
    first, second = dict(registers), dict(registers)
    first_memory, second_memory = memory.copy(), memory.copy()
    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, first, first_memory) is True
        assert simulations
        assert binding(instruction, second, second_memory) is True
    assert len(simulations) == 1
    assert second == first
    assert _known(second_memory) == _known(first_memory)
    assert second_memory.unknown == first_memory.unknown


def test_outside_a_traversal_every_crossing_simulates_its_callee(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No traversal, no settled crossing."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    simulations = _count_callee_simulations(monkeypatch)
    assert binding(instruction, dict(registers), memory.copy()) is True
    assert binding(instruction, dict(registers), memory.copy()) is True
    assert len(simulations) == 2


def test_a_refreshed_record_of_the_same_call_is_served(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A collector that re-proves a record hands its retry another record object.

    The crossing is the same CALL to the same imported callee under the same
    state, so the settled callee part replays under the refreshed record.
    """
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    pool = binding.ctx.entry_call_preservations
    assert pool and all(type(record) is EntryDomainCallPreservation8616 for record in pool)
    refreshed = replace(binding, ctx=replace(
        binding.ctx, consumed_call_boundaries={}, entry_call_preservations=tuple(replace(record) for record in pool),
    ))
    refreshed.ctx.deadline = time.monotonic() + 60.0
    simulations = _count_callee_simulations(monkeypatch)
    first, second = dict(registers), dict(registers)
    first_memory, second_memory = memory.copy(), memory.copy()
    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, first, first_memory) is True
        assert refreshed(instruction, second, second_memory) is True
    assert len(simulations) == 1
    assert second == first
    assert _known(second_memory) == _known(first_memory)


def test_a_changed_incoming_state_is_simulated_again(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A crossing of the same CALL under another state is its own crossing."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    simulations = _count_callee_simulations(monkeypatch)
    changed = dict(registers)
    changed["ax"] = changed.get("ax", 0) ^ 1
    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, dict(registers), memory.copy()) is True
        binding(instruction, changed, memory.copy())
    assert len(simulations) == 2


def test_a_crossing_under_another_context_authority_is_simulated_again(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A context with another entry provenance never inherits the settled exits."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    simulations = _count_callee_simulations(monkeypatch)
    foreign = replace(binding.ctx, environment_digest="another-launch")
    stranger = replace(binding, ctx=foreign)
    foreign.deadline = time.monotonic() + 60.0
    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, dict(registers), memory.copy()) is True
        assert stranger(instruction, dict(registers), memory.copy()) is True
    assert len(simulations) == 2


def test_a_crossing_under_changed_effect_owners_is_simulated_again(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A callee part installed between two crossings is never bypassed."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    real_simulate = owner._simulate_scope_8616
    simulations = _count_callee_simulations(monkeypatch)

    def installed(ctx: Any, artifact: Any, *args: Any, **kwargs: Any) -> Any:
        if kwargs.get("callsite_addr") is None:
            simulations.append(ctx)
        return real_simulate(ctx, artifact, *args, **kwargs)

    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, dict(registers), memory.copy()) is True
        monkeypatch.setattr(owner, "_simulate_scope_8616", installed)
        assert binding(instruction, dict(registers), memory.copy()) is True
    assert len(simulations) == 2


def test_a_callee_that_is_no_universal_leaf_never_settles(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A closure with a nested CALL or a scoped return partition is always simulated."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    consumed = owner._consume_call_boundary_8616(binding.ctx, binding.artifact, _block_of(binding, instruction), instruction)
    assert consumed is not None and type(consumed.proof.callee) is owner.SegmentEffectClosureResult8616
    leaf = owner._universal_leaf_closure_8616(consumed.proof.callee)
    assert leaf is not None
    nested = replace(leaf, callsite_addrs=(0x1234,))
    scoped = replace(leaf, coverage=replace(leaf.coverage, scoped_view=object()))
    for callee in (nested, scoped):
        record = replace(cast(Any, consumed.proof), callee=callee)
        state = owner._PathState8616(dict(registers), memory.copy(), None)
        assert owner._settled_feasibility_callee_8616(binding.ctx, record, binding.artifact, instruction, state) is None
    assert owner._universal_leaf_closure_8616(nested) is None
    assert owner._universal_leaf_closure_8616(scoped) is None


def _block_of(binding: Any, instruction: Any) -> Any:
    """Return the caller block that owns ``instruction``."""
    return next(block for block in binding.artifact.blocks if any(row is instruction for row in block.instrs))


def test_a_crossing_is_not_served_after_its_callee_surface_changes(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The settled exits are served only while the callee's surface is still current."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    simulations = _count_callee_simulations(monkeypatch)
    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, dict(registers), memory.copy()) is True
        monkeypatch.setattr(surface_cache, "native_boundary_source_current_8616", lambda project, boundary: False)
        assert binding(instruction, dict(registers), memory.copy()) is True
    assert len(simulations) == 2


def test_a_refused_callee_part_never_settles(
    calls_with_pending_helper: tuple, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refusal is derived again; only a crossing that applied settles."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    simulations = _count_callee_simulations(monkeypatch)
    real_simulate = owner._simulate_scope_8616
    derivations: list = []

    def simulate(ctx: Any, artifact: Any, *args: Any, **kwargs: Any) -> Any:
        if kwargs.get("callsite_addr") is None:
            derivations.append(ctx)
            if len(derivations) == 1:
                return owner.Real16InvocationFailure8616.CENSUS_WORK_EXCEEDED
        return real_simulate(ctx, artifact, *args, **kwargs)

    monkeypatch.setattr(owner, "_simulate_scope_8616", simulate)
    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, dict(registers), memory.copy()) is False
        assert binding(instruction, dict(registers), memory.copy()) is True
        assert binding(instruction, dict(registers), memory.copy()) is True
    assert len(derivations) == 2
    assert len(simulations) == 1


def test_nested_leaf_replays_bytes_already_protected_by_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scratch manifest already includes the nested leaf but its byte map starts empty."""
    from tests.ir.test_raw_callee_scoped_call_chain import _calls_with_helper_8616

    world = _calls_with_helper_8616(bytes.fromhex("e80d00 c3"), leaf=bytes.fromhex("5b 0e 53 cb"), branch=True)
    binding, instruction, registers, memory = _first_consult(monkeypatch, world, prepared=True)
    simulate = owner._callee_effects_8616
    simulations = []

    def observe(ctx, proof, seed, **kwargs):
        if proof.callee.coverage.artifact.function_addr == 0x1020:
            simulations.append(seed)
        return simulate(ctx, proof, seed, **kwargs)

    monkeypatch.setattr(owner, "_callee_effects_8616", observe)
    first, second = dict(registers), dict(registers)
    first_memory, second_memory = memory.copy(), memory.copy()
    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, first, first_memory)
        assert binding(instruction, second, second_memory)
        assert first == second and first_memory == second_memory
        assert len(simulations) == 1
        changed = dict(registers, di=0x1234)
        assert binding(instruction, changed, memory.copy())
        assert changed["di"] == 0x1234
        assert len(simulations) == 2
        changed_memory = memory.copy()
        changed_memory.known[0x1300] = 3
        assert binding(instruction, dict(registers, di=0x1234), changed_memory)
        assert len(simulations) == 3
        # Restore the original state in the cache before leaving the traversal.
        assert binding(instruction, dict(registers), memory.copy())
        assert len(simulations) == 4
    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, dict(registers), memory.copy())
        assert len(simulations) == 5

        def refuse(ctx, proof, seed, *, caller=None, instruction=None):
            return owner.Real16InvocationFailure8616.CALLEE_WRITE_UNPROVEN

        monkeypatch.setattr(owner, "_callee_effects_8616", refuse)
        assert not binding(instruction, dict(registers), memory.copy())


def test_settled_leaf_protects_previously_covered_instructions(calls_with_pending_helper, monkeypatch):
    """An already protected instruction is still a dependency of later scratch crossings."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    prior_span = (0x1010, 2)
    binding.ctx.manifest.add(prior_span)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert binding(instruction, dict(registers), memory.copy())
        crossing, = traversal.feasibility_crossings.values()
        assert prior_span in crossing.fetched
        assert (0x1040, 3) not in crossing.fetched


@pytest.mark.parametrize("change", ["current", "overlap", "missing", "other", "limit", "partial"])
def test_leaf_transfer_needs_prior_materialization_and_all_current_store_checks(
    calls_with_pending_helper, monkeypatch, change,
):
    """Only an already covered leaf may consume detached exits and exact writes."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert binding(instruction, dict(registers), memory.copy())
        crossing, = traversal.feasibility_crossings.values()
        ctx = replace(binding.ctx, checked_stores=0, manifest={(0x1100, 1)})
        ctx.materialized_leaf = crossing.callee if change != "other" else None
        writes = ((0x10ff, 2 if change == "overlap" else 1),)
        crossing = replace(crossing, ordinary_writes=None if change == "missing" else writes)
        if change == "limit":
            ctx.work_limit = ctx.work_units
        if change == "partial":
            crossing = replace(crossing, exits={})
        result = owner._materialized_leaf_exits_8616(ctx, crossing)
        if change == "current":
            assert result == crossing.exits and result is not crossing.exits
            for address, state in result.items():
                assert state.memory is not crossing.exits[address].memory
                assert state.registers is not crossing.exits[address].registers
            assert ctx.checked_stores == 1
        else:
            assert result is None and ctx.checked_stores == 0


def test_actual_leaf_requires_full_transfer_before_same_seed_replay(calls_with_pending_helper, monkeypatch):
    """A scratch result cannot create actual facts or serve a changed input."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    consumed = owner._consume_call_boundary_8616(binding.ctx, binding.artifact, _block_of(binding, instruction), instruction)
    assert consumed is not None
    simulations = _count_callee_simulations(monkeypatch)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert binding(instruction, dict(registers), memory.copy())
        crossing, = traversal.feasibility_crossings.values()
        scratch = crossing.context
        assert owner._ordinary_leaf_writes_8616(replace(scratch, checked_stores=scratch.checked_stores + 1)) is None
        assert owner._ordinary_leaf_writes_8616(replace(scratch, service_consumptions=[object()])) is None
        ctx = replace(scratch, feasibility_parent=None, scratch_writes=None, checked_stores=0,
                      raw_facts=set(), normalized_facts=set(), classified_facts=set(), materialized_facts=set())
        simulations.clear()

        def transfer(seed):
            return owner._verified_leaf_transfer_8616(
                ctx, consumed.proof, consumed.proof.callee, seed, binding.artifact, instruction,
            )

        first = transfer(crossing.seed)
        assert len(simulations) == 1 and ctx.materialized_leaf is crossing.callee
        assert ctx.materialized_facts == scratch.materialized_facts and ctx.materialized_facts
        assert transfer(crossing.seed) == first
        assert len(simulations) == 1 and ctx.checked_stores == scratch.checked_stores * 2
        changed = dict(crossing.seed.registers)
        changed["ax"] = changed.get("ax", 0) ^ 1
        transfer(replace(crossing.seed, registers=changed))
        assert len(simulations) == 2


def test_nested_transfer_requires_the_exact_outer_call_frame_and_store_slice(
    calls_with_pending_helper, monkeypatch,
):
    """Reusing a nested return must protect inner writes and keep outer stores separate."""
    binding, instruction, registers, memory = _first_consult(monkeypatch, calls_with_pending_helper)
    with segment_call_dependency_traversal_scope_8616() as traversal:
        assert binding(instruction, dict(registers), memory.copy())
        crossing, = traversal.feasibility_crossings.values()
        frame = owner.NestedLeafFrame8616(crossing.callee, 1, 2, 3)
        scratch = replace(crossing.context, nested_leaf_frame=frame, feasibility_parent=instruction,
                          checked_stores=2, scratch_writes=[(0x1100, 1), (0x1200, 2)])
        nested = replace(crossing, context=scratch, nested_frame=frame, ordinary_writes=((0x1200, 2),))
        ctx = replace(scratch, feasibility_parent=None, crossing_row=(_block_of(binding, instruction), instruction, None),
                      checked_stores=0, scratch_writes=None, materialized_leaf=crossing.callee, manifest={(0x1100, 1)})
        assert owner._nested_crossing_bound_8616(ctx, nested)
        assert not owner._nested_crossing_bound_8616(replace(ctx, crossing_row=None), nested)
        assert not owner._nested_crossing_bound_8616(
            replace(ctx, crossing_row=(ctx.crossing_row[0], replace(instruction), None)), nested,
        )
        assert not owner._nested_crossing_bound_8616(replace(ctx, nested_leaf_frame=replace(frame, sp=4)), nested)
        assert owner._ordinary_leaf_writes_8616(scratch) is None
        assert owner._ordinary_leaf_writes_8616(scratch, 1) == nested.ordinary_writes
        assert owner._ordinary_leaf_writes_8616(replace(scratch, checked_stores=3), 1) is None
        assert owner._materialized_leaf_exits_8616(ctx, nested) == nested.exits
        assert ctx.checked_stores == 1
        ctx.manifest.add((0x1201, 1))
        assert owner._materialized_leaf_exits_8616(ctx, nested) is None
        assert ctx.checked_stores == 1


def test_actual_nested_leaf_rechecks_seeds_after_ordinary_materialization(monkeypatch):
    """A real far-return leaf runs once ordinarily and again on any changed entry."""
    from tests.ir.test_raw_callee_scoped_call_chain import _calls_with_helper_8616

    world = _calls_with_helper_8616(bytes.fromhex("e80d00 c3"), leaf=bytes.fromhex("5b 0e 53 cb"), branch=True)
    binding, instruction, registers, memory = _first_consult(monkeypatch, world, prepared=True)
    ctx = replace(binding.ctx, materialized_leaf=None, raw_facts=set(), normalized_facts=set(),
                  classified_facts=set(), materialized_facts=set())
    simulations = _count_callee_simulations(monkeypatch)

    def cross(inputs):
        output = dict(inputs)
        overlay = memory.copy()
        assert owner._cross_call_8616(
            ctx, binding.artifact, _block_of(binding, instruction), instruction, output, overlay,
        ) is None
        return output, overlay

    with segment_call_dependency_traversal_scope_8616():
        assert binding(instruction, dict(registers), memory.copy())
        simulations.clear()
        first = cross(registers)
        assert len(simulations) == 2
        assert ctx.materialized_leaf is not None
        assert cross(registers) == first
        assert len(simulations) == 3
        cross(dict(registers, di=0x1234))
        assert len(simulations) == 5
