"""Semantic replay harness: real lifter, typed mutant, existing Unicorn oracle, C reference, operator interface.

Controls: the identity of the real lifted region must be proved, a typed
lost-carry mutant must be the first difference at ``dx``, a decoded witness
must replay through the existing concrete owner and agree with the symbolic
source, a hand-written C reference must agree with the same source, a
reduction may remove only what leaves the earliest cause untouched, and every
command must publish a complete attempt or none. The checked-in regression
builds its fixtures from bytes and needs no ignored bundle.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import pathlib
import subprocess
import sys

import pytest
import z3

from inertia.ir.core import IRInstr, IRValue, MemSpace
from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationResult8616,
    ObligationStatus8616,
    QueryOutcome8616,
    QueryStatus8616,
    Z3SolverSession8616,
)
from tools.dev.semantic_replay import SCHEMA_VERSION
from tools.dev.semantic_replay.bundle import (
    AttemptKind8616,
    InventoryState8616,
    ProgressRecord8616,
    Provenance8616,
    ReplayStatus8616,
    load_attempt_8616,
    load_attempt_path_8616,
    publish_attempt_8616,
)
from tools.dev.semantic_replay.check import (
    EXIT_DIFFERENCE,
    EXIT_INCOMPLETE,
    EXIT_INVALID,
    EXIT_SATISFIED,
    CaseReport8616,
    ObligationReport8616,
    attempt_records_8616,
    case_pair_8616,
    compare_views_8616,
    exit_code_8616,
    paired_views_8616,
    predicted_state_8616,
    regression_prior_8616,
    run_case,
    shared_inputs_8616,
    side_encoder_8616,
)
from tools.dev.semantic_replay.entry_contract import (
    ADC16_ENTRY_CONTRACT_8616,
    WitnessRejection8616,
    WitnessRejectionKind8616,
)
from tools.dev.semantic_replay.fixtures import (
    ADC16_ADDRESS,
    ADC16_BYTES,
    EncodedViews8616,
    padded_region_8616,
    regions_align_8616,
)
from tools.dev.semantic_replay.reduce import decide_reduction_pair_8616, reduce_case_8616, reduced_records_8616
from tools.dev.semantic_replay.reference import (
    CReferenceStatus8616,
    compare_with_c_control_8616,
    compiler_available_8616,
)
from tools.dev.semantic_replay.replay import (
    compare_witness_8616,
    replay_exit_code_8616,
    replay_result_8616,
)
from tools.dosunit.runtime.real16_replay import backend_available

HAND_WITNESS_8616: dict[str, int] = {"ax": 0xFFFF, "bx": 0x0001, "cx": 0x0000, "dx": 0x0000, "flags": 0x0000}
NO_CARRY_WITNESS_8616: dict[str, int] = {"ax": 0x0001, "bx": 0x0002, "cx": 0x0000, "dx": 0x0000, "flags": 0x0000}
DEAD_DEFINITIONS_8616: tuple[int, ...] = (146, 145)
CAUSE_8616: tuple[str, str | None] = ("counterexample", "dx")
PROVENANCE = Provenance8616("test", (), (("z3", "test"),))


def _pair(padded: bool = False) -> tuple[tuple[IRInstr, ...], tuple[IRInstr, ...]]:
    """Return the lifted region and its typed lost-carry mutant, optionally padded with dead definitions."""
    source, mutant, _views, _lost, _contract = case_pair_8616("adc16")
    if padded:
        return tuple(padded_region_8616(source)), tuple(padded_region_8616(mutant))
    return source, mutant


def _trusted() -> tuple[EncodedViews8616, EncodedViews8616, list[tuple[str, z3.BoolRef]]]:
    """Return both views of the case and the trusted entry constraints of its contract."""
    _source, _mutant, views, lost, contract = case_pair_8616("adc16")
    assert isinstance(views, EncodedViews8616) and isinstance(lost, EncodedViews8616)
    return views, lost, [(name, term) for name, term in contract.domain_constraints(dict(views.inputs()))]


def _decided(source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], pinned: dict[str, int] | None = None) -> ObligationResult8616:
    """Decide one pair with the real solver session over the whole domain or one witness."""
    _views, _lost, trusted = _trusted()
    views = EncodedViews8616(source, candidate)
    return compare_views_8616(views, views, Z3SolverSession8616(5000), pinned=pinned, premises=trusted)


def _predicted(witness: dict[str, int]) -> tuple[dict[str, int], dict[str, int]]:
    """Return the symbolic prediction of the source and the mutant under one witness."""
    _source, _mutant, views, lost, contract = case_pair_8616("adc16")
    assert isinstance(views, EncodedViews8616) and isinstance(lost, EncodedViews8616)
    trusted = contract.domain_constraints(dict(views.inputs()))
    return (
        predicted_state_8616(views, side_encoder_8616(views, witness, trusted), witness, trusted)[0],
        predicted_state_8616(lost, side_encoder_8616(lost, witness, trusted, mutant=True), witness, trusted)[0],
    )


def _published(tmp_path: pathlib.Path, *, mode: str = "focused") -> tuple[pathlib.Path, CaseReport8616]:
    """Run the case and publish its attempt exactly as the operator interface does."""
    report = run_case("adc16", stage="widening", mode=mode)
    records = attempt_records_8616(report)
    path = publish_attempt_8616(
        tmp_path / "run", "adc16", kind=AttemptKind8616.CHECK, obligations=records.obligations, witness=records.witness, result=records.result,
        provenance=PROVENANCE, inventory=("adc16",), input_digests=[("fixture:adc16", report.fixture_digest)], query_smt2=records.query_smt2,
    )
    return path, report


def test_real_lift_proves_identity_and_detects_the_lost_carry_mutant() -> None:
    report = run_case("adc16", stage="widening")
    statuses = {item.name: item.result.status.value for item in report.obligations}
    assert statuses == {"identity": "proved", "lost_carry": "counterexample", "concatenated_sum": "proved"}
    lost = next(item for item in report.obligations if item.name == "lost_carry")
    assert (lost.result.first_observation, lost.expected) == ("dx", "counterexample")
    differing = [(item, other) for item, other in zip(lost.source, lost.candidate, strict=True) if item != other]
    assert len(differing) == 1 and differing[0][0].addr == ADC16_ADDRESS + 2
    # The mutant keeps the queries of its decision and one for each observation before dx, which is why dx is the cause:
    # the exit and the three registers before it. dx itself is asked only when the model happened to change a later observation.
    assert [len(item.retained) for item in report.obligations][::2] == [3, 1]
    located = lost.retained[2:]
    assert [query.constraints[-1][0] for query in located] == ["first-difference"] * len(located)
    # One query over all of them when none can differ; otherwise one each, and dx is the last that can.
    assert [query.status for query in located] in ([QueryStatus8616.UNSAT], [QueryStatus8616.SAT, *([QueryStatus8616.UNSAT] * 4), QueryStatus8616.SAT])
    assert {item.result.method for item in report.obligations} == {ComparisonMethod8616.DIRECT_QUERY, ComparisonMethod8616.INSTANTIATED_LEMMA}
    assert set(report.witness) == {"ax", "bx", "cx", "dx", "flags"} and report.witness["flags"] & ~ADC16_ENTRY_CONTRACT_8616.flags_mask == 0
    assert report.prediction["source"]["dx"] != report.prediction["candidate"]["dx"]
    records = attempt_records_8616(report)
    assert records.query_smt2 is not None and "(check-sat)" in records.query_smt2 and "; obligation lost_carry" in records.query_smt2
    assert records.witness is not None and records.witness.expected_observation == "dx" and records.witness.entry_contract == ADC16_ENTRY_CONTRACT_8616.name
    assert (records.result.acceptance_exit, records.result.controls_satisfied) == (EXIT_SATISFIED, True)
    assert exit_code_8616(report) == EXIT_SATISFIED


def test_regions_with_the_same_machine_instructions_name_an_event_by_its_site_so_an_inserted_event_shifts_no_other() -> None:
    source, mutant, views, lost, contract = case_pair_8616("lea-address")
    assert regions_align_8616(source, mutant) and paired_views_8616(views, lost).aligned
    pair = paired_views_8616(views, lost)
    names = pair.observation_names()
    parts = ("data", "offset", "space")
    assert [name for name in names if name.startswith("load:")] == [f"load:{index}:{part}" for index in range(4) for part in parts]
    own = {view.name: view for view in pair.observations(views.source_encoder, names)}
    other = {view.name: view for view in pair.observations(lost.candidate_encoder, names)}
    # The candidate reads memory at the first instruction: the source holds neither byte of that load under any name.
    inserted = [f"load:{index}:{part}" for index in (0, 1) for part in parts]
    assert all(own[name].value is None for name in inserted) and all(other[name].value is not None for name in inserted)
    # The return address is one site on both sides: the same name, the same position after the inserted load, no difference.
    shared = [f"load:{index}:{part}" for index in (2, 3) for part in parts]
    assert all(own[name].value is not None and own[name].order == other[name].order for name in shared)
    assert min(own[name].order for name in shared) > max(other[name].order for name in inserted)
    premises = contract.domain_constraints(dict(shared_inputs_8616(views, lost)))
    result = compare_views_8616(views, lost, Z3SolverSession8616(5000), premises=premises)
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE and result.first_observation == "load:0:data"
    # The identity views name the return address load 0 and 1: the contract of a pair is not theirs.
    assert "load:2:data" not in views.observation_names() and "load:0:data" in views.observation_names()
    # A region that lost a machine instruction holds other instructions: its events keep the sequence of each side.
    _source, _mutant, dropped, dropped_lost, _contract = case_pair_8616("undefined-stack-read")
    assert not dropped_lost.aligned and not paired_views_8616(dropped, dropped_lost).aligned


def test_hand_witness_matches_the_worked_example() -> None:
    source, mutant = _predicted(HAND_WITNESS_8616)
    assert (source["ax"], source["dx"], source["flags"]) == (0x0000, 0x0001, 0x0000)
    assert (mutant["ax"], mutant["dx"]) == (0x0000, 0x0000) and mutant["flags"] & 0x0044 == 0x0044


def test_stored_witness_still_proves_the_original_difference() -> None:
    source, candidate = _pair()
    reproduced = _decided(source, candidate, HAND_WITNESS_8616)
    assert reproduced.status is ObligationStatus8616.COUNTEREXAMPLE and reproduced.first_observation == "dx"
    assert dict(reproduced.witness).items() >= HAND_WITNESS_8616.items()
    assert _decided(source, candidate, NO_CARRY_WITNESS_8616).status is ObligationStatus8616.PROVED


def test_a_witness_outside_the_entry_contract_is_refused_before_any_replay() -> None:
    with pytest.raises(WitnessRejection8616) as caught:
        compare_witness_8616(ADC16_BYTES, {"ax": 1, "flags": 0x0002}, {})
    assert caught.value.kind is WitnessRejectionKind8616.UNREALIZABLE_FLAGS
    with pytest.raises(WitnessRejection8616) as caught:
        compare_witness_8616(ADC16_BYTES, {"ax": 1, "ip": 0}, {})
    assert caught.value.kind is WitnessRejectionKind8616.UNKNOWN_INPUT


@pytest.mark.skipif(not backend_available(), reason="the Unicorn real-mode backend is unavailable")
def test_witness_replays_through_the_existing_concrete_owner() -> None:
    source, mutant = _predicted(HAND_WITNESS_8616)
    outcome = compare_witness_8616(ADC16_BYTES, HAND_WITNESS_8616, {"source": source, "candidate": mutant})
    assert (outcome.replay_status, outcome.instructions) == ("returned", 3)
    assert (outcome.source_status, outcome.candidate_status) == (ReplayStatus8616.REPRODUCED, ReplayStatus8616.MISMATCH_WITH_MODEL)
    assert outcome.observed["dx"] == 0x0001


@pytest.mark.skipif(not backend_available(), reason="the Unicorn real-mode backend is unavailable")
def test_an_oracle_disagreement_is_reported_as_a_model_mismatch() -> None:
    wrong = {"source": {"dx": 0x0002, "flags": 0}, "candidate": {"dx": 0x0002, "flags": 0}}
    outcome = compare_witness_8616(ADC16_BYTES, HAND_WITNESS_8616, wrong)
    assert (outcome.source_status, outcome.candidate_status) == (ReplayStatus8616.MISMATCH_WITH_MODEL, ReplayStatus8616.MISMATCH_WITH_MODEL)
    assert replay_exit_code_8616(outcome) == EXIT_DIFFERENCE


def test_an_unavailable_oracle_is_incomplete_and_keeps_the_solver_evidence(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import tools.dev.semantic_replay.replay as replay_module

    path, _report = _published(tmp_path)
    before = {item.name: hashlib.sha256(item.read_bytes()).hexdigest() for item in path.iterdir()}
    monkeypatch.setattr(replay_module, "backend_available", lambda: False)
    outcome = compare_witness_8616(ADC16_BYTES, HAND_WITNESS_8616, {})
    assert outcome.status is ReplayStatus8616.UNAVAILABLE and outcome.instructions == 0
    parent = load_attempt_8616(tmp_path / "run", "adc16", "a0001")
    assert parent.obligations is not None and parent.obligations[1].status is ObligationStatus8616.COUNTEREXAMPLE
    result = replay_result_8616(parent, outcome, milliseconds=0.0)
    assert (result.replay_status, result.acceptance_exit, result.controls_satisfied) == (ReplayStatus8616.UNAVAILABLE, EXIT_INCOMPLETE, False)
    assert result.proof == parent.result.proof
    published = publish_attempt_8616(
        tmp_path / "run", "adc16", kind=AttemptKind8616.REPLAY, obligations=None, witness=parent.witness, result=result, provenance=PROVENANCE,
        inventory=("adc16",), input_digests=parent.manifest.input_digests, parent_attempt="a0001",
    )
    assert published.name == "a0002" and before == {name: hashlib.sha256((path / name).read_bytes()).hexdigest() for name in before}
    assert load_attempt_8616(tmp_path / "run", "adc16", "a0002").manifest.parent_attempt == "a0001"
    assert load_attempt_8616(tmp_path / "run", "adc16", "a0002").result.replay_status is ReplayStatus8616.UNAVAILABLE


@pytest.mark.skipif(not compiler_available_8616(), reason="no host C compiler")
def test_independent_c_reference_agrees_with_the_source_and_refutes_the_mutant() -> None:
    source, mutant = _predicted(HAND_WITNESS_8616)
    status, reference, detail = compare_with_c_control_8616(HAND_WITNESS_8616, source)
    assert (status, reference) == (CReferenceStatus8616.AGREED, {"ax": 0x0000, "dx": 0x0001, "carry": 0}), detail
    assert compare_with_c_control_8616(HAND_WITNESS_8616, mutant)[0] is CReferenceStatus8616.MISMATCH


def test_reduction_removes_only_cause_preserving_instructions() -> None:
    source, candidate = _pair(padded=True)
    report, kept_source, kept_candidate = reduce_case_8616(source, candidate, budget=3, witness=HAND_WITNESS_8616)
    assert (report.removed, report.rejected, report.attempts, report.stopped_by_budget) == (DEAD_DEFINITIONS_8616, (144,), 3, True)
    assert (report.status, report.first_observation, report.changed_observations) == (*CAUSE_8616, ())
    assert len(kept_source) == len(source) - len(DEAD_DEFINITIONS_8616) == len(kept_candidate)
    for pinned in (None, HAND_WITNESS_8616):
        retained = _decided(kept_source, kept_candidate, pinned)
        assert (retained.status.value, retained.first_observation) == CAUSE_8616


def test_reduction_keeps_the_causal_origin_and_lists_changed_effects() -> None:
    source, candidate = _pair(padded=True)
    report, kept_source, kept_candidate = reduce_case_8616(source, candidate, budget=12, witness=HAND_WITNESS_8616)
    assert set(DEAD_DEFINITIONS_8616) <= set(report.removed) and (report.attempts, report.stopped_by_budget) == (12, True)
    assert report.rejected == (144,), report.rejected
    differing = [(item, other) for item, other in zip(kept_source, kept_candidate, strict=True) if item != other]
    assert len(differing) == 1, [item.op for item, _other in differing]
    (origin, origin_candidate), = differing
    assert isinstance(origin.args[0], IRValue) and isinstance(origin_candidate.args[0], IRValue)
    assert (origin.addr, origin.op, origin.args[0].const, origin_candidate.args[0].const) == (ADC16_ADDRESS + 2, "Iop_And16", 1, 0)
    assert report.changed_observations == ("flags",)
    reduced_source = _decided(source, kept_source)
    assert (reduced_source.status.value, reduced_source.first_observation) == ("counterexample", "flags")


def test_reduction_refuses_inputs_that_are_not_a_reproducer() -> None:
    source, candidate = _pair(padded=True)
    with pytest.raises(ValueError, match="no counterexample"):
        reduce_case_8616(source, source, budget=1)
    with pytest.raises(ValueError, match="stored witness"):
        reduce_case_8616(source, candidate, budget=1, witness=NO_CARRY_WITNESS_8616)
    with pytest.raises(ValueError, match="aligned"):
        reduce_case_8616(source, candidate[:-1], budget=1)
    with pytest.raises(ValueError, match="budget"):
        reduce_case_8616(source, candidate, budget=0)


def test_reduction_rejects_a_removal_once_the_stored_witness_stops_reproducing() -> None:
    source, candidate = _pair(padded=True)
    verified: list[int] = []

    def decider(source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], session: Z3SolverSession8616, names: tuple[str, ...] | None, pinned: dict[str, int] | None) -> tuple[ObligationResult8616, tuple[str, ...]]:
        """Decide for real, then report that every trial recheck lost the stored difference."""
        result, contract = decide_reduction_pair_8616(source, candidate, session, names, pinned)
        if pinned is None:
            return result, contract
        if verified:
            return dataclasses.replace(result, status=ObligationStatus8616.PROVED), contract
        verified.append(1)
        return result, contract

    report, kept_source, kept_candidate = reduce_case_8616(source, candidate, budget=3, witness=HAND_WITNESS_8616, decide=decider)
    assert (report.removed, report.rejected) == ((), (146, 145, 144))
    assert kept_source == source and kept_candidate == candidate


def test_reduction_never_offers_an_instruction_the_sides_do_not_share() -> None:
    source, candidate = _pair(padded=True)
    consumer = candidate[-1]
    unpaired = (*candidate[:-1], dataclasses.replace(consumer, args=(consumer.args[0], IRValue(MemSpace.CONST, const=2, size=2))))
    decisions: list[int] = []

    def decider(source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], session: Z3SolverSession8616, names: tuple[str, ...] | None, pinned: dict[str, int] | None) -> tuple[ObligationResult8616, tuple[str, ...]]:
        """Count every decision the reduction asks for."""
        decisions.append(1)
        return decide_reduction_pair_8616(source, candidate, session, names, pinned)

    report, kept_source, kept_candidate = reduce_case_8616(source, unpaired, budget=1, decide=decider)
    assert (report.removed, report.rejected, report.attempts) == ((), (146,), 1)
    assert decisions == [1] and kept_source == source and kept_candidate == unpaired


def test_reduced_records_name_the_original_fixture_and_the_slice_and_rerun_the_original_input(tmp_path: pathlib.Path) -> None:
    _path, _report = _published(tmp_path)
    parent = load_attempt_8616(tmp_path / "run", "adc16", "a0001")
    assert parent.witness is not None
    source, candidate = _pair(padded=True)
    _views, _lost, trusted = _trusted()
    report, kept_source, kept_candidate = reduce_case_8616(source, candidate, budget=3, witness={name: item.value for name, item in parent.witness.inputs}, premises=trusted)
    records = reduced_records_8616(parent, report, kept_source, kept_candidate, Z3SolverSession8616(5000, retain=True), ADC16_ENTRY_CONTRACT_8616, "widening", 3, original=(source, candidate))
    assert records.obligations is not None and records.witness is not None
    obligations = records.obligations.obligations
    # The neighbor, the mutant and the original input are decided again in one session: one record, one cause, each with its own time.
    assert [(item.name, item.status.value, item.expected) for item in obligations] == [
        ("reduced_identity", "proved", "proved"), ("reduced_difference", "counterexample", "counterexample"), ("original_difference", "counterexample", "counterexample"),
    ]
    assert [item.first_observation for item in obligations[1:]] == ["dx", "dx"] and report.first_observation == "dx"
    assert obligations[2].source.region_digest != obligations[1].source.region_digest  # the original input, not the slice
    timings = dict(records.result.timing)
    assert set(timings) == {"reduce_ms", "decisions", "neighbor_ms", "mutant_ms", "original_ms"} and timings["reduce_ms"] >= 0 and timings["original_ms"] >= 0
    details = dict(records.result.details)
    assert details["original_cause"] == details["reduced_cause"] == "counterexample/dx" and details["removed"] == "146,145" and details["parent_attempt"] == "a0001"
    assert records.result.controls_satisfied and records.result.acceptance_exit == EXIT_SATISFIED
    assert (records.witness.original_fixture, records.witness.reduced_fixture, records.witness.expected_observation) == ("adc16", "adc16-reduced-a0001", "dx")
    published = publish_attempt_8616(
        tmp_path / "new", "adc16", kind=AttemptKind8616.REDUCE, obligations=records.obligations, witness=records.witness, result=records.result,
        provenance=PROVENANCE, inventory=("adc16",), query_smt2=records.query_smt2, parent_attempt="a0001",
    )
    loaded = load_attempt_path_8616(published)
    assert loaded.manifest.kind is AttemptKind8616.REDUCE and loaded.manifest.parent_attempt == "a0001" and loaded.query_smt2 is not None
    assert loaded.witness is not None and loaded.witness.reduced_fixture == "adc16-reduced-a0001"


def _result_with(status: ObligationStatus8616) -> ObligationResult8616:
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    return ObligationResult8616(status, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run)


def test_exit_code_precedence_for_mixed_outcomes() -> None:
    report = run_case("adc16", stage="widening")
    base = report.obligations[0]

    def obligation(expected: str | None, status: ObligationStatus8616) -> ObligationReport8616:
        return dataclasses.replace(base, expected=expected, result=_result_with(status))

    mixed = dataclasses.replace(report, obligations=(obligation("proved", ObligationStatus8616.PROVED), obligation(None, ObligationStatus8616.COUNTEREXAMPLE), obligation("inconclusive", ObligationStatus8616.INCONCLUSIVE)))
    assert exit_code_8616(mixed) == EXIT_DIFFERENCE
    assert exit_code_8616(dataclasses.replace(report, obligations=(obligation("proved", ObligationStatus8616.PROVED), obligation("counterexample", ObligationStatus8616.INCONCLUSIVE)))) == EXIT_INVALID
    assert exit_code_8616(dataclasses.replace(report, obligations=(obligation("counterexample", ObligationStatus8616.COUNTEREXAMPLE), obligation(None, ObligationStatus8616.LIMIT)))) == EXIT_INCOMPLETE
    assert exit_code_8616(dataclasses.replace(report, obligations=(obligation("counterexample", ObligationStatus8616.COUNTEREXAMPLE), obligation(None, ObligationStatus8616.UNSUPPORTED)))) == EXIT_INCOMPLETE
    assert exit_code_8616(dataclasses.replace(report, obligations=())) == EXIT_INVALID


def _cli_environment() -> dict[str, str]:
    """Return the environment of one fresh operator process: repository on its path, no inherited state."""
    return {"PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[3]), "PYTHON_JIT": "1", "PYTHONHASHSEED": "0", "PATH": "/usr/bin:/bin"}


def _cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Run the operator interface in a fresh interpreter and return its captured outcome."""
    return _cli_all(arguments)[0]


def _cli_all(*commands: tuple[str, ...]) -> list[subprocess.CompletedProcess[str]]:
    """Run independent operator commands concurrently, each in a fresh interpreter.

    A cold interpreter costs seconds; independent commands share that cost
    instead of adding it. Every command keeps its own process, so nothing is
    shared with the test process or with the other commands.
    """
    producers = [subprocess.Popen([sys.executable, "-m", "tools.dev.semantic_replay", *command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=_cli_environment()) for command in commands]
    outcomes: list[subprocess.CompletedProcess[str]] = []
    for producer, command in zip(producers, commands, strict=True):
        try:
            stdout, stderr = producer.communicate(timeout=300)
        except subprocess.TimeoutExpired:
            producer.kill()
            producer.communicate()
            raise
        outcomes.append(subprocess.CompletedProcess(command, producer.returncode, stdout, stderr))
    return outcomes


def _attempt_of(output: str) -> pathlib.Path:
    return pathlib.Path(next(line.split(": ", 1)[1] for line in output.splitlines() if line.startswith("attempt: ")))


def test_cli_publishes_complete_attempts_and_replays_the_stored_witness(tmp_path: pathlib.Path) -> None:
    run = tmp_path / "run"
    checked = _cli("check", "--case", "adc16", "--stage", "widening", "--mode", "focused", "--output", str(run))
    assert checked.returncode == EXIT_SATISFIED, checked.stdout + checked.stderr
    attempt = _attempt_of(checked.stdout)
    assert attempt == run / "adc16" / "a0001"
    assert sorted(item.name for item in attempt.iterdir()) == ["manifest.json", "obligation.json", "query.smt2", "result.json", "witness.json"]
    progress = ProgressRecord8616.from_json(json.loads((run / "progress.json").read_text()))
    assert progress.positions[0].state is InventoryState8616.TERMINAL and progress.positions[0].selected == "a0001"
    replayed = _cli("replay", "--bundle", str(attempt))
    assert replayed.returncode == EXIT_DIFFERENCE and "source=reproduced" in replayed.stdout, replayed.stdout + replayed.stderr
    assert _attempt_of(replayed.stdout) == run / "adc16" / "a0002"
    replay_record = load_attempt_8616(run, "adc16", "a0002")
    assert replay_record.obligations is None and replay_record.manifest.parent_attempt == "a0001"
    if backend_available():
        assert replay_record.result.replay_status is ReplayStatus8616.REPRODUCED
    outcomes = _cli_all(
        ("reduce", "--bundle", str(attempt), "--output", str(tmp_path / "reduced"), "--budget", "3"),
        *((("c-reference", "--bundle", str(attempt)),) if compiler_available_8616() else ()),
    )
    reduced, reference = outcomes[0], outcomes[1] if len(outcomes) > 1 else None
    if reference is not None:
        assert reference.returncode == EXIT_SATISFIED and _attempt_of(reference.stdout) == run / "adc16" / "a0003", reference.stdout + reference.stderr
    assert reduced.returncode == EXIT_SATISFIED and _attempt_of(reduced.stdout) == tmp_path / "reduced" / "adc16" / "a0001", reduced.stdout + reduced.stderr
    reduced_record = load_attempt_8616(tmp_path / "reduced", "adc16", "a0001")
    assert dict(reduced_record.result.details)["removed"] == "146,145" and reduced_record.witness is not None
    assert reduced_record.witness.reduced_fixture == "adc16-reduced-a0001"


def test_cli_regression_mode_replays_the_saved_witness_before_proving(tmp_path: pathlib.Path) -> None:
    run = tmp_path / "run"
    assert _cli("check", "--case", "adc16", "--output", str(run)).returncode == EXIT_SATISFIED
    assert regression_prior_8616(run, "adc16") is not None
    second = _cli("check", "--case", "adc16", "--mode", "regression", "--output", str(run))
    assert second.returncode == EXIT_SATISFIED, second.stdout + second.stderr
    assert "decision: regression:a0001:counterexample:dx" in second.stdout
    record = load_attempt_8616(run, "adc16", "a0002")
    # The regression replays the stored witness first; the witness the run publishes is then chosen by its register difference.
    assert record.result.cache_decisions == ("regression:a0001:counterexample:dx", "witness:registers:counterexample:dx")
    assert dict(record.result.proof_statuses)["lost_carry"] == "counterexample"
    audit = _cli("check", "--case", "adc16", "--mode", "audit", "--output", str(run))
    assert audit.returncode == EXIT_SATISFIED and "decision: audit:no-shortcuts-enabled" in audit.stdout


def test_cli_rejects_invalid_selections_and_bundles(tmp_path: pathlib.Path) -> None:
    run = tmp_path / "run"
    assert _cli("check", "--case", "adc16", "--output", str(run)).returncode == EXIT_SATISFIED
    foreign = tmp_path / "other"
    (foreign / "adc16" / "a0001").mkdir(parents=True)
    result = json.loads((run / "adc16" / "a0001" / "result.json").read_text())
    (foreign / "adc16" / "a0001" / "result.json").write_text(json.dumps(result))
    (foreign / "adc16" / "a0001" / "manifest.json").write_text(json.dumps({"schema": SCHEMA_VERSION}))
    unknown, missing_attempt, missing_run, bad_output, incomplete = _cli_all(
        ("check", "--case", "nosuch", "--output", str(run)),
        ("replay", "--bundle", str(run / "adc16" / "a0009")),
        ("replay", "--bundle", str(run / "missing" / "adc16" / "a0001")),
        ("reduce", "--bundle", str(run / "adc16" / "a0001"), "--output", str(tmp_path / "Bad Run")),
        ("replay", "--bundle", str(foreign / "adc16" / "a0001")),
    )
    assert unknown.returncode == EXIT_INVALID and "unknown case" in unknown.stdout
    assert missing_attempt.returncode == EXIT_INVALID and missing_run.returncode == EXIT_INVALID
    assert bad_output.returncode == EXIT_INVALID and incomplete.returncode == EXIT_INVALID
    assert not (tmp_path / "Bad Run").exists() and [item.name for item in (run / "adc16").iterdir()] == ["a0001"]
