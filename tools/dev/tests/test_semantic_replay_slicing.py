"""Sliced and unsliced comparison of the changed typed regions of every straight-line fixture.

Controls: the verdict on the slice and the verdict on the whole contract
agree for every straight fixture, and a sliced witness reproduces under the
whole contract. A lost flag dependency is found on a slice of two registers;
a dropped store keeps every store event, because the final registers agree;
a call response the source does not have is found with the call events kept;
a change that aligns nowhere and has no effect is not sliced; and the slice
names the boundaries before the selected one that nobody checked.
"""

from __future__ import annotations

import dataclasses

import pytest

from inertia.ir.core import IRInstr
from inertia.validation.symbolic_obligation import ObligationStatus8616, Z3SolverSession8616
from tools.dev.semantic_replay.check import (
    ADC16_STOP_ADDRESS,
    case_pair_8616,
    compare_views_8616,
    paired_views_8616,
    straight_pair_8616,
)
from tools.dev.semantic_replay.entry_contract import ADC16_ENTRY_CONTRACT_8616
from tools.dev.semantic_replay.families import EXPECTED_REGISTERS_8616, FAMILY_CASES_8616, family_region_8616
from tools.dev.semantic_replay.fixtures import (
    ADC16_BYTES,
    EncodedViews8616,
    lift_region_8616,
    lost_carry_mutant_8616,
    padded_region_8616,
)
from tools.dev.semantic_replay.slicing import (
    Boundary8616,
    SliceScope8616,
    observation_slice_8616,
    sliced_comparison_8616,
)

STRAIGHT_CASES_8616: tuple[str, ...] = tuple(name for name, family in FAMILY_CASES_8616.items() if not family.control)


def _trusted_8616(views: EncodedViews8616) -> list[tuple[str, object]]:
    """Return the trusted entry constraints of the real-mode contract for one pair of views."""
    return ADC16_ENTRY_CONTRACT_8616.domain_constraints(dict(views.inputs()))


@pytest.mark.parametrize("case", STRAIGHT_CASES_8616)
def test_the_slice_and_the_whole_contract_decide_the_same_for_every_straight_fixture(case: str) -> None:
    family = FAMILY_CASES_8616[case]
    source, mutant, views, lost, contract = case_pair_8616(case)
    assert isinstance(views, EncodedViews8616) and isinstance(lost, EncodedViews8616)
    # A mutant that changes an external call contract reaches the callee's registers without changing one instruction.
    contracts_changed = family.mutant_contracts is not None and tuple(mutant) == tuple(source)
    comparison = sliced_comparison_8616(source, mutant, views, lost, Z3SolverSession8616(5000), contract.domain_constraints(dict(views.inputs())), contracts_changed=contracts_changed)
    assert comparison.agree and comparison.witness_valid, comparison
    assert comparison.sliced.status is comparison.unsliced.status is ObligationStatus8616.COUNTEREXAMPLE
    # The detection point of the fixture is an observer the slice kept: it is the first difference on both views. A
    # changed call contract reaches the slice through the registers and the call events alone, so the slice finds the
    # stack pointer that inherits the change at the boundary.
    inherited = "sp" if contracts_changed else family.detected_at
    assert comparison.unsliced.first_observation == family.detected_at and comparison.sliced.first_observation == inherited, comparison


def _carry_pair_8616() -> tuple[tuple[IRInstr, ...], tuple[IRInstr, ...], EncodedViews8616, EncodedViews8616]:
    """Return the carry region, its typed lost-carry mutant and both views."""
    source = lift_region_8616(ADC16_BYTES, ADC16_STOP_ADDRESS)
    mutant = tuple(lost_carry_mutant_8616(source, ADC16_STOP_ADDRESS - 2))
    return source, mutant, EncodedViews8616(source, source), EncodedViews8616(source, mutant)


def test_a_lost_flag_dependency_is_found_on_a_slice_of_two_registers() -> None:
    source, mutant, views, lost = _carry_pair_8616()
    contract = views.observation_names()
    narrowed = observation_slice_8616(source, mutant, contract, stage=Boundary8616.WIDENING)
    # The changed carry lane reaches the high half and the flags it produces (and the guest register the lifter
    # derives from them), never the low half or an operand: the slice is strictly narrower than the contract.
    assert narrowed.scope is SliceScope8616.REGISTERS and {"dx", "flags"} <= set(narrowed.observers) and len(narrowed.changed) == 1
    assert set(narrowed.observers) < set(contract) and not {"ax", "bx", "cx"} & set(narrowed.observers)
    assert narrowed.unchecked_before == (Boundary8616.FRONTEND, Boundary8616.ALIAS)
    comparison = sliced_comparison_8616(source, mutant, views, lost, Z3SolverSession8616(5000), _trusted_8616(views))
    assert comparison.agree and comparison.witness_valid and comparison.sliced.first_observation == comparison.unsliced.first_observation == "dx"
    assert set(comparison.slice.observers) < set(contract) and comparison.sliced.witness and dict(comparison.sliced.witness)
    at_end = observation_slice_8616(source, mutant, contract, stage=Boundary8616.POSTPROCESS)
    assert at_end.unchecked_before == (Boundary8616.FRONTEND, Boundary8616.ALIAS, Boundary8616.WIDENING, Boundary8616.STRUCTURING)
    assert observation_slice_8616(source, mutant, contract, stage=Boundary8616.FRONTEND).unchecked_before == ()


def _dropped_8616(region: tuple[IRInstr, ...], op: str, occurrence: int) -> tuple[IRInstr, ...]:
    """Remove the ``occurrence``-th instruction of one operation from a typed region."""
    index = [position for position, item in enumerate(region) if item.op == op][occurrence]
    return (*region[:index], *region[index + 1:])


def test_a_dropped_store_keeps_every_store_event_because_the_registers_agree() -> None:
    family = FAMILY_CASES_8616["adjacent-bits"]
    twice = dataclasses.replace(
        family, source=bytes.fromhex("a31000a31000c3"), mutant=None, detected_at="store:0:data",
        typed_mutant=lambda region: _dropped_8616(_dropped_8616(region, "STORE", 0), "STORE", 0),
    )
    source, candidate, views, lost = straight_pair_8616(twice, ADC16_ENTRY_CONTRACT_8616)
    trusted = _trusted_8616(views)
    # The dropped word store is invisible in every final register: a slice of registers alone would miss it.
    assert compare_views_8616(views, lost, Z3SolverSession8616(5000), EXPECTED_REGISTERS_8616, premises=trusted).status is ObligationStatus8616.PROVED
    contract = paired_views_8616(views, lost).observation_names()
    narrowed = observation_slice_8616(source, candidate, contract, stage=Boundary8616.WIDENING)
    events = [name for name in narrowed.observers if ":" in name]
    assert narrowed.scope is SliceScope8616.EFFECTS and events and all(name.startswith("store:") for name in events)
    # Both stores hold the same bytes at the same address: only the site tells the dropped first store from the kept second one.
    assert any(name.startswith("store:0:") for name in events) and not any(name.startswith(("load:", "exit:")) for name in narrowed.observers)
    comparison = sliced_comparison_8616(source, candidate, views, lost, Z3SolverSession8616(5000), trusted)
    assert comparison.agree and comparison.witness_valid and comparison.sliced.first_observation == comparison.unsliced.first_observation == "store:0:data"


def test_a_call_response_the_source_does_not_have_is_found_with_the_call_events_kept() -> None:
    family = FAMILY_CASES_8616["nested-calls"]
    first = family.contracts[0]
    clobbered = dataclasses.replace(
        family, mutant=family.source, mutant_contracts=(dataclasses.replace(first, responses=(*first.responses, "dx")), family.contracts[1]),
    )
    source, candidate, views, lost = straight_pair_8616(clobbered, ADC16_ENTRY_CONTRACT_8616)
    assert tuple(source) == tuple(candidate)  # the caller changes only what the callee answers with
    contract = views.observation_names()
    narrowed = observation_slice_8616(source, candidate, contract, stage=Boundary8616.WIDENING, contracts_changed=True)
    assert narrowed.scope is SliceScope8616.EFFECTS and narrowed.changed == ()
    assert narrowed.observers == tuple(name for name in contract if not name.startswith(("load:", "store:", "exit:", "branch:")))
    assert any(name.startswith("call:") for name in narrowed.observers)
    comparison = sliced_comparison_8616(source, candidate, views, lost, Z3SolverSession8616(5000), _trusted_8616(views), contracts_changed=True)
    assert comparison.agree and comparison.witness_valid and comparison.sliced.first_observation == comparison.unsliced.first_observation == "dx"


def test_a_change_that_aligns_nowhere_and_has_no_effect_is_not_sliced() -> None:
    source, _mutant, views, _lost = _carry_pair_8616()
    padded = tuple(padded_region_8616(source))
    narrowed = observation_slice_8616(padded, source, views.observation_names(), stage=Boundary8616.WIDENING)
    assert narrowed.scope is SliceScope8616.UNALIGNED and narrowed.observers == views.observation_names()
    # The padding is dead: the whole contract proves the pair equal, and the unsliced decision is the sliced one.
    pair = EncodedViews8616(padded, source)
    comparison = sliced_comparison_8616(padded, source, pair, pair, Z3SolverSession8616(5000), _trusted_8616(pair))
    assert comparison.agree and comparison.sliced is comparison.unsliced and comparison.sliced.status is ObligationStatus8616.PROVED
    same = observation_slice_8616(source, source, views.observation_names(), stage=Boundary8616.WIDENING)
    assert same.changed == () and same.observers == () and same.scope is SliceScope8616.REGISTERS


def test_every_required_family_has_a_straight_fixture_or_a_path_set() -> None:
    straight = {FAMILY_CASES_8616[name].family for name in STRAIGHT_CASES_8616}
    control = {family.family for family in FAMILY_CASES_8616.values() if family.control}
    assert {"add-adc-sub-sbb", "inc-dec", "al-ah-ax", "ss-vs-ds", "lea-vs-mov", "push-pop", "nested-calls", "adjacent-fields"} <= straight
    # A path set is compared as the whole supported region; the slicing of a straight region never stands in for it.
    assert control == {"cmp-jcc", "loop-exits"} and all(family_region_8616(family.source, family.blocks) for family in FAMILY_CASES_8616.values() if family.control)
