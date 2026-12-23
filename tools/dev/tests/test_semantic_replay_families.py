"""Byte fixtures of the eleven required instruction families through the existing lifter and replay owner.

Controls: every family proves its own identity, detects its declared mutant
at the observation it declares, and shows its hand-worked passing input and
neighbor twice, through the symbolic prediction and through the existing
replay owner. A dropped call and an overwritten store are differences even
where the final registers agree. A swapped guard, a removed path and an early
return are detected through block reachability and path state, a contradictory
premise never passes and a bounded loop keeps its bound. The witness rules of
the entry contract reject memory and call inputs the owner cannot realize.
"""

from __future__ import annotations

import dataclasses
import pathlib
import subprocess
import sys
from collections.abc import Callable
from functools import cache

import pytest
import z3

from inertia.ir.core import IRInstr
from inertia.validation.symbolic_obligation import (
    ObligationResult8616,
    ObligationStatus8616,
    QueryStatus8616,
    Z3SolverSession8616,
)
from tools.dev.semantic_replay.bundle import ReplayStatus8616
from tools.dev.semantic_replay.check import (
    EXIT_DIFFERENCE,
    EXIT_SATISFIED,
    CaseReport8616,
    attempt_records_8616,
    case_pair_8616,
    compare_views_8616,
    evaluate_family_8616,
    paired_views_8616,
    predicted_state_8616,
    run_case,
    side_encoder_8616,
    straight_pair_8616,
)
from tools.dev.semantic_replay.entry_contract import (
    ADC16_ENTRY_CONTRACT_8616,
    WitnessRejection8616,
    WitnessRejectionKind8616,
    validate_witness_8616,
)
from tools.dev.semantic_replay.families import (
    EXPECTED_REGISTERS_8616,
    FAMILY_CASES_8616,
    FamilyCase8616,
    at_return_8616,
)
from tools.dev.semantic_replay.paths import PathSetViews8616
from tools.dev.semantic_replay.replay import backend_available, compare_witness_8616

REGISTER_CASES: tuple[str, ...] = tuple(sorted(FAMILY_CASES_8616))
UNBOUNDED_WITHOUT_CALLS: tuple[str, ...] = tuple(
    name for name, family in FAMILY_CASES_8616.items() if not family.contracts and not family.bounded
)


@pytest.fixture(scope="module")
def checked_case() -> Callable[[str], CaseReport8616]:
    """Share unchanged widening reports between read-only assertions within one test module.

    Controls that edit the fixture registry call run_case directly. Each replay
    still executes the original bytes, and audit-mode comparisons run independently.
    """
    @cache
    def checked(case: str) -> CaseReport8616:
        return run_case(case, stage="widening")

    return checked


def _statuses(family: FamilyCase8616) -> dict[str, ObligationResult8616]:
    """Return the obligation statuses of one family fixture under one retained session."""
    reports, _views, _lost = evaluate_family_8616(Z3SolverSession8616(5000), family)
    return {item.name: item.result for item in reports}


@pytest.mark.parametrize("case", REGISTER_CASES)
def test_every_family_proves_identity_detects_its_mutant_and_asserts_its_vectors(case: str, checked_case: Callable[[str], CaseReport8616]) -> None:
    family = FAMILY_CASES_8616[case]
    results = _statuses(family)
    assert results["identity"].status is ObligationStatus8616.PROVED and results["identity"].first_observation is None
    assert results["mutant"].status is ObligationStatus8616.COUNTEREXAMPLE
    assert results["mutant"].first_observation == family.detected_at and dict(results["mutant"].witness)
    for name in ("passing_input", "neighbor", "passing_replay", "neighbor_replay"):
        if name.endswith("_replay") and not family.replays:
            assert name not in results
            continue
        assert results[name].status is ObligationStatus8616.PROVED, (name, results[name].first_observation)
    report = checked_case(case)
    assert all(item.result.status.value == item.expected for item in report.obligations)
    assert report.witness and all(0 <= value < (1 << report.widths[name]) for name, value in report.witness.items())


@pytest.mark.skipif(not backend_available(), reason="the Unicorn real-mode backend is unavailable")
@pytest.mark.parametrize("case", UNBOUNDED_WITHOUT_CALLS)
def test_the_mutant_witness_reproduces_the_original_bytes(case: str, checked_case: Callable[[str], CaseReport8616]) -> None:
    report = checked_case(case)
    outcome = compare_witness_8616(FAMILY_CASES_8616[case].source, report.witness, report.prediction, report.contract)
    assert outcome.source_status is ReplayStatus8616.REPRODUCED, (outcome.replay_status, outcome.detail)


@pytest.mark.skipif(not backend_available(), reason="the Unicorn real-mode backend is unavailable")
def test_the_witness_replay_compares_the_stack_pointer_as_the_owner_observes_it_at_the_return(checked_case: Callable[[str], CaseReport8616]) -> None:
    family = FAMILY_CASES_8616["push-pop"]
    report = checked_case("push-pop")
    source, candidate = report.prediction["source"], report.prediction["candidate"]
    # The mutant adjusts the stack by one more word: for this witness the stack pointer is the only differing register.
    assert {name for name, value in source.items() if candidate.get(name) != value} == {"sp"} and candidate["sp"] == source["sp"] + 2
    outcome = compare_witness_8616(family.source, report.witness, report.prediction, report.contract)
    assert outcome.replay_status == "returned" and outcome.source_status is ReplayStatus8616.REPRODUCED
    assert outcome.candidate_status is ReplayStatus8616.MISMATCH_WITH_MODEL
    # The owner reports the state at the return, while the frame is still on the stack: the same rule the vectors use.
    assert at_return_8616(source)["sp"] == outcome.observed["sp"] == source["sp"] - 2
    # With the candidate's stack pointer replaced by the source's, nothing the owner observes differs any more.
    agreed = {"source": source, "candidate": {**candidate, "sp": source["sp"]}}
    assert compare_witness_8616(family.source, report.witness, agreed, report.contract).candidate_status is ReplayStatus8616.REPRODUCED


def test_a_segment_override_fixture_binds_ds_apart_from_ss_so_the_override_reads_another_byte(monkeypatch: pytest.MonkeyPatch) -> None:
    family = FAMILY_CASES_8616["ss-ds-override"]
    report = run_case("ss-ds-override", stage="widening")
    segments = dict(report.contract.segments)
    assert segments["ds"] - segments["ss"] == 0x1000 and dict(report.contract.fixed_registers)["ds"] == segments["ds"]
    # The published witness differs in the two bytes: the override reads the stack segment's, the mutant the data segment's.
    assert report.decisions == ("witness:registers:counterexample:ax",)
    assert report.witness["mem:ss:0010"] != report.witness["mem:ds:0010"] and report.prediction["source"]["ax"] != report.prediction["candidate"]["ax"]
    assert next(item for item in report.obligations if item.name == "mutant").result.first_observation == "load:0:space"
    # With both segment registers equal the spaces share one backing: the load still differs in its space, no register
    # differs, and the model of the first difference stands.
    monkeypatch.setitem(FAMILY_CASES_8616, "ss-ds-override", dataclasses.replace(family, fixed=()))
    equal = run_case("ss-ds-override", stage="widening")
    assert equal.decisions == ("witness:registers:proved:None",) and equal.witness_queries[-1].status is QueryStatus8616.UNSAT
    assert next(item for item in equal.obligations if item.name == "mutant").result.first_observation == "load:0:space"


def test_a_bounded_loop_publishes_a_witness_whose_source_path_returns(checked_case: Callable[[str], CaseReport8616]) -> None:
    report = checked_case("loop-pretest")
    _source, _mutant, views, _lost, contract = case_pair_8616("loop-pretest")
    assert isinstance(views, PathSetViews8616)
    inside = views.source.inside()
    assert inside is not None and {path.exit_target for path in views.source.returning()} == {None}
    assert report.decisions[0].startswith("witness:returning-path:counterexample:")
    # The witness takes a path of the source that returns: its boundary state is the state the replay owner reports.
    solver = z3.Solver()
    for name, term in views.inputs():
        solver.add(term == report.witness[name])
    solver.add(inside)
    assert solver.check() == z3.sat and views.source.truncated is False
    # Narrowed to a returning source path, the cut of the mutant's loop stays a difference: with a zero count the
    # source returns at once and the mutant loops past its bound. Every witness of such a difference returns on the source.
    narrowed = views.compare(views.source, views.candidate, Z3SolverSession8616(5000), contract.domain_constraints(dict(views.inputs())), within=inside)
    differences = [item for item in narrowed if item.result.status is ObligationStatus8616.COUNTEREXAMPLE]
    assert differences and any(item.name.startswith("coverage:jump") for item in differences)
    for item in differences:
        witness = dict(item.result.witness)
        taken = z3.Solver()
        for name, term in views.inputs():
            taken.add(term == witness.get(name, 0))  # an input the model left out is completed with zero
        taken.add(inside)
        assert taken.check() == z3.sat, item.name


def test_a_case_without_a_counterexample_publishes_no_witness(monkeypatch: pytest.MonkeyPatch) -> None:
    family = FAMILY_CASES_8616["lea-address"]
    monkeypatch.setitem(FAMILY_CASES_8616, "lea-address", dataclasses.replace(family, mutant=family.source, detected_at=None))
    report = run_case("lea-address", stage="widening")
    assert report.witness == {} and report.decisions == () and report.witness_queries == () and report.prediction == {}
    assert all(item.result.status is ObligationStatus8616.PROVED for item in report.obligations)


def test_the_queries_that_chose_the_witness_model_stay_with_the_attempt() -> None:
    report = run_case("lea-address", stage="widening")
    assert report.witness_queries and report.witness_queries[-1].status is QueryStatus8616.SAT
    records = attempt_records_8616(report)
    assert records.query_smt2 is not None and "; obligation witness-model: " in records.query_smt2
    assert all(query.smt2 in records.query_smt2 for query in report.witness_queries)


def _dropped_8616(region: tuple[IRInstr, ...], op: str, occurrence: int) -> tuple[IRInstr, ...]:
    """Remove the ``occurrence``-th instruction of one operation from a typed region."""
    index = [position for position, item in enumerate(region) if item.op == op][occurrence]
    return (*region[:index], *region[index + 1:])


def test_a_dropped_call_is_a_difference_even_where_the_registers_agree() -> None:
    family = FAMILY_CASES_8616["nested-calls"]
    silent = dataclasses.replace(
        family, contracts=(family.contracts[0], dataclasses.replace(family.contracts[1], responses=())),
        typed_mutant=lambda region: tuple(item for item in region if item.addr != 0x1003),  # the second call with its return push
    )
    _source, _mutant, views, lost = straight_pair_8616(silent, ADC16_ENTRY_CONTRACT_8616)
    session = Z3SolverSession8616(5000)
    registers = EXPECTED_REGISTERS_8616 + tuple(name for name, _bits in views.source_encoder.written_registers() if name not in EXPECTED_REGISTERS_8616)
    assert compare_views_8616(views, lost, session, registers).status is ObligationStatus8616.PROVED
    result = compare_views_8616(views, lost, session)
    # The dropped call leaves first without its return address push: those stores are the first difference in program order.
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE and result.first_observation == "store:2:data"
    calls = tuple(name for name in paired_views_8616(views, lost).observation_names() if name.startswith("call:"))
    dropped = compare_views_8616(views, lost, session, calls)
    assert dropped.status is ObligationStatus8616.COUNTEREXAMPLE and dropped.first_observation == "call:1:target"


def test_an_overwritten_store_is_a_difference_even_where_the_registers_and_memory_agree() -> None:
    family = dataclasses.replace(
        FAMILY_CASES_8616["adjacent-bits"], source=bytes.fromhex("a31000a31000c3"), mutant=None,
        typed_mutant=lambda region: _dropped_8616(_dropped_8616(region, "STORE", 0), "STORE", 0),
    )
    _source, _mutant, views, lost = straight_pair_8616(family, ADC16_ENTRY_CONTRACT_8616)
    session = Z3SolverSession8616(5000)
    assert [item.op for item in _mutant].count("STORE") == 2
    assert compare_views_8616(views, lost, session, EXPECTED_REGISTERS_8616).status is ObligationStatus8616.PROVED
    result = compare_views_8616(views, lost, session)
    # The stores hold the same bytes at the same address: the site of the first one names the dropped store.
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE and result.first_observation == "store:0:data"


def _path_case_8616(mutant: bytes, detected_at: str) -> FamilyCase8616:
    """Return the compare fixture with one changed mutant and its declared detection point."""
    return dataclasses.replace(FAMILY_CASES_8616["cmp-jcc-boundary"], mutant=mutant, detected_at=detected_at)


def test_a_removed_path_is_detected_through_the_reachability_of_its_block() -> None:
    results = _statuses(_path_case_8616(bytes.fromhex("39d8eb04b80100c3b80200c3"), "reach:0x1004:coverage"))
    assert results["identity"].status is ObligationStatus8616.PROVED
    assert results["mutant"].status is ObligationStatus8616.COUNTEREXAMPLE and results["mutant"].first_observation == "reach:0x1004:coverage"
    witness = dict(results["mutant"].witness)
    assert (witness["ax"] ^ 0x8000) >= (witness["bx"] ^ 0x8000)  # the witness takes the path the mutant removed


def test_an_early_return_is_detected_on_the_paired_path() -> None:
    results = _statuses(_path_case_8616(bytes.fromhex("39d87c04c3909090b80200c3"), "path:0x1000/taken>0x1004:ax"))
    assert results["mutant"].status is ObligationStatus8616.COUNTEREXAMPLE and results["mutant"].first_observation == "path:0x1000/taken>0x1004:ax"


def test_a_bounded_loop_keeps_its_bound_and_a_contradictory_premise_never_passes() -> None:
    family = FAMILY_CASES_8616["loop-exit-test"]
    reports, views, _lost = evaluate_family_8616(Z3SolverSession8616(5000), family)
    assert isinstance(views, PathSetViews8616) and views.source.visits == 2 and len(views.source.paths) == 3
    assert ("jump", 0x1000) in {(path.exit_kind, path.exit_target) for path in views.source.paths}
    named = {item.name: item for item in reports}
    assert "reach:0x1002" not in named
    assert all(item.result.status is ObligationStatus8616.PROVED for item in reports if item.name.startswith(("coverage", "reach")))
    contradictory = views.compare(views.source, views.source, Z3SolverSession8616(5000), [("contradiction", z3.BoolVal(False))])
    assert contradictory and all(item.result.status is ObligationStatus8616.INFEASIBLE for item in contradictory)
    boundary, _masks = predicted_state_8616(views, side_encoder_8616(views, {"ax": 0, "bx": 0, "cx": 3, "dx": 0, "flags": 0}), {"ax": 0, "bx": 0, "cx": 3, "dx": 0, "flags": 0})
    assert boundary["cx"] == 1  # the third iteration is beyond the bound


def test_the_entry_contract_rejects_memory_and_call_inputs_the_owner_cannot_realize() -> None:
    contract = ADC16_ENTRY_CONTRACT_8616
    validate_witness_8616(contract, {"ax": 1, "mem:ds:7f02": 1, "call0:ax": 2, "call0:flags": 0})
    for name, value, kind in (
        ("mem:ss:7f00", 0, WitnessRejectionKind8616.FIXED_INPUT), ("mem:ds:0010", 0x100, WitnessRejectionKind8616.OUT_OF_RANGE),
        ("call0:ip", 1, WitnessRejectionKind8616.UNKNOWN_INPUT), ("mem:zz:0010", 1, WitnessRejectionKind8616.UNKNOWN_INPUT),
        ("sp", 0x7EF0, WitnessRejectionKind8616.FIXED_INPUT), ("mem", 1, WitnessRejectionKind8616.UNKNOWN_INPUT),
    ):
        with pytest.raises(WitnessRejection8616) as caught:
            validate_witness_8616(contract, {name: value})
        assert caught.value.kind is kind, name


def _cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Run the operator interface in a fresh interpreter with the repository on its path."""
    environment = {"PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[3]), "PYTHON_JIT": "1", "PYTHONHASHSEED": "0", "PATH": "/usr/bin:/bin"}
    return subprocess.run([sys.executable, "-m", "tools.dev.semantic_replay", *arguments], capture_output=True, text=True, check=False, env=environment, timeout=300)


@pytest.mark.skipif(not backend_available(), reason="the Unicorn real-mode backend is unavailable")
def test_cli_checks_a_family_fixture_and_replays_its_witness(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    from tools.dev.semantic_replay.__main__ import main

    run = tmp_path / "run"
    assert main(["check", "--case", "push-pop", "--output", str(run)]) == EXIT_SATISFIED
    attempt = pathlib.Path(next(line.split(": ", 1)[1] for line in capsys.readouterr().out.splitlines() if line.startswith("attempt: ")))
    replayed = _cli("replay", "--bundle", str(attempt))
    assert replayed.returncode == EXIT_DIFFERENCE and "source=reproduced" in replayed.stdout, replayed.stdout + replayed.stderr


def test_every_symbolic_term_is_an_exact_width_bit_vector_and_every_guard_is_boolean() -> None:
    """Before a term is reused: an input lane is a bit vector of its width, never an unbounded integer, and a path guard is a Boolean.

    Overflow is decided by these widths (ADD AX,1 at 0xffff wraps to 0); the
    validation owner tests that vector and the wrong-width mutant.
    """
    _source, _mutant, views, _lost, _contract = case_pair_8616("cmp-jcc-boundary")
    assert isinstance(views, PathSetViews8616)
    inputs = views.inputs()
    assert inputs and all(z3.is_bv(term) and term.size() == 16 and not z3.is_int(term) for _name, term in inputs)
    guards = [path.guard for path in views.source.paths if path.guard is not None]
    assert guards and all(z3.is_bool(guard) for guard in guards)
    inside = views.source.inside()
    assert inside is not None and z3.is_bool(inside)
    for side in (views.source, views.candidate):
        for path in side.paths:
            for name, bits in path.encoder.written_registers():
                lane = path.encoder.read_register(name, bits)
                assert lane is not None and z3.is_bv(lane.value) and lane.value.size() == bits  # a written lane keeps the width it was written with
