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

    def observe(ctx, proof, seed):
        if proof.callee.coverage.artifact.function_addr == 0x1020:
            simulations.append(seed)
        return simulate(ctx, proof, seed)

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

        def refuse(ctx, proof, seed):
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
