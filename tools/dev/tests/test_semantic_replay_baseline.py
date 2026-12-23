"""The recorded baseline failure and the fixture that reproduces its cause class.

Controls: the baseline record states the real case as typed data and its
cause identities are the validation owner's own, produced from typed storage
keys. The checked-in fixture lifts seven bytes with the real lifter: a
rewrite that drops the store defining a stack local is a counterexample even
where every final register agrees, because the read that follows takes a free
frame byte; restricting the comparison to the registers shows the same defect
on the value read. A check of the fixture links the original input digest to
its attempt. A pass capture places the cause against the stages it checked
and names the stages it did not: one that ran before every observed pass is
reported as such, never assigned to a pass. The real function is decompiled
under the pass capture only on request: it is an ignored sweep input and the
run takes minutes.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

import pytest

from inertia.pipeline.structured_ast_generation import StructuredAstGeneration8616
from inertia.validation.symbolic_obligation import ObligationStatus8616, Z3SolverSession8616
from inertia.validation.tail_validation import X86_16TailValidationSummary
from tools.dev.semantic_replay.__main__ import main as semantic_replay_main
from tools.dev.semantic_replay.baseline import (
    B0_BASELINE_8616,
    B0_FIXTURE_8616,
    CauseLocation8616,
    PipelineStage8616,
    baseline_identities_8616,
    baseline_input_path_8616,
    linked_inputs_8616,
    locate_cause_8616,
    unchecked_before_8616,
)
from tools.dev.semantic_replay.bundle import load_attempt_path_8616
from tools.dev.semantic_replay.check import (
    EXIT_SATISFIED,
    case_pair_8616,
    compare_views_8616,
    evaluate_family_8616,
    predicted_state_8616,
    run_case,
    side_encoder_8616,
)
from tools.dev.semantic_replay.exit_codes import EXIT_INVALID
from tools.dev.semantic_replay.families import FAMILY_CASES_8616
from tools.dev.semantic_replay.replay import backend_available, compare_witness_8616
from tools.dev.semantic_replay.snapshots import (
    EffectField8616,
    PassCapture8616,
    PassRecord8616,
    PassSnapshot8616,
    capture_from_jsonl_8616,
)

_REPOSITORY_8616 = pathlib.Path(__file__).resolve().parents[3]
_FRAME_BYTES_8616: tuple[str, ...] = ("mem:ss:7efc", "mem:ss:7efd")


def _pair_8616(case: str) -> tuple[object, object, object, object, object]:
    """Return the two typed regions, both views and the entry contract of one family fixture."""
    return case_pair_8616(case)


def _witness_8616(views, lost, trusted: tuple[tuple[str, object], ...], session: Z3SolverSession8616, names: tuple[str, ...] | None = None) -> dict[str, int]:
    """Return the decoded witness of the difference between the two sides of a fixture inside its entry domain."""
    result = compare_views_8616(views, lost, session, names, premises=trusted)
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE, result
    return dict(result.witness)


def _predictions_8616(views, lost, witness: dict[str, int], trusted: tuple[tuple[str, object], ...]) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]]]:
    """Return the registers both sides of a fixture leave under ``witness``."""
    source = predicted_state_8616(views, side_encoder_8616(views, witness, trusted), witness, trusted)[0]
    candidate = predicted_state_8616(lost, side_encoder_8616(lost, witness, trusted, mutant=True), witness, trusted)[0]
    return source, candidate


def test_the_baseline_record_states_the_recorded_cause_with_the_owner_identities() -> None:
    record = B0_BASELINE_8616
    assert (record.function, record.stage, record.cell, record.input_name) == (0x1FDF, "postprocess", "struct_value_abi@msc51-small", "STRVAL.EXE")
    assert len(record.input_sha256) == 64 and int(record.input_sha256, 16) > 0 and record.evidence.endswith("/")
    # The reported stage is where validation shows the reads. The pass capture of the real input places them before
    # the first checked stage: neither observed stage introduced them, so no pass is named.
    assert record.placement is CauseLocation8616.BEFORE_CHECKED_STAGES and record.introducing_pass is None
    assert record.placement_evidence.endswith("capture-1fdf-b/capture.jsonl")
    assert (record.introducing_pass is None) == (record.placement is CauseLocation8616.BEFORE_CHECKED_STAGES)
    assert baseline_identities_8616(record) == (
        "uninitialized-read:stack-local:SS:BP-0x14:size2",
        "uninitialized-read:stack-local:SS:BP-0xe:size2",
        "uninitialized-read:stack-local:SS:BP-0x8:size2",
    )
    assert [(storage.kind.value, storage.offset, storage.width) for storage in record.undefined] == [("stack-local", -20, 2), ("stack-local", -14, 2), ("stack-local", -8, 2)]
    assert baseline_input_path_8616(record) == ".cache/sweep-1221b/struct_value_abi_msc51_small/case-000/STRVAL.EXE"


def test_a_dropped_store_leaves_the_read_undefined_even_where_the_registers_agree() -> None:
    family = FAMILY_CASES_8616[B0_FIXTURE_8616]
    assert family.family == "baseline" and family.mutant is not None and family.detected_at == "store:0:data"
    _source, _mutant, views, lost, contract = _pair_8616(B0_FIXTURE_8616)
    trusted = contract.domain_constraints(dict(views.inputs()))
    reports, views, lost = evaluate_family_8616(Z3SolverSession8616(5000), family)
    results = {item.name: item.result for item in reports}
    assert results["identity"].status is ObligationStatus8616.PROVED and results["identity"].first_observation is None
    detected = results["mutant"]
    assert detected.status is ObligationStatus8616.COUNTEREXAMPLE and detected.first_observation == "store:0:data"
    # The witness leaves every register equal: what the rewrite lost is the store itself, and the
    # read of the local now depends on frame bytes, which the source never reads.
    witness = _witness_8616(views, lost, trusted, Z3SolverSession8616(5000))
    assert set(_FRAME_BYTES_8616) <= set(witness)
    source, candidate = _predictions_8616(views, lost, witness, trusted)
    assert source == candidate
    assert len(views.source_encoder.stores()) == 2 and lost.candidate_encoder.stores() == ()
    assert [(event.space.value, event.offset.as_long()) for event in views.source_encoder.stores()] == [("ss", 0x7EFC), ("ss", 0x7EFD)]
    for name in ("passing_input", "neighbor", "passing_replay", "neighbor_replay"):
        assert results[name].status is ObligationStatus8616.PROVED, (name, results[name].first_observation)


def test_the_undefined_read_shows_on_the_register_that_consumes_it() -> None:
    _source, _mutant, views, lost, contract = _pair_8616(B0_FIXTURE_8616)
    trusted = contract.domain_constraints(dict(views.inputs()))
    witness = _witness_8616(views, lost, trusted, Z3SolverSession8616(5000), ("dx",))
    source_state, candidate_state = _predictions_8616(views, lost, witness, trusted)
    assert source_state["dx"] == witness["ax"] and candidate_state["dx"] == int.from_bytes(bytes(witness[name] for name in _FRAME_BYTES_8616), "little")
    assert source_state["dx"] != candidate_state["dx"]


@pytest.mark.skipif(not backend_available(), reason="the Unicorn real-mode backend is unavailable")
def test_the_original_bytes_define_the_local_the_rewrite_stopped_defining() -> None:
    """The replay owner executes the real seven bytes under the counterexample: the local is defined there."""
    family = FAMILY_CASES_8616[B0_FIXTURE_8616]
    report = run_case(B0_FIXTURE_8616, stage="postprocess")
    assert all(item.result.status.value == item.expected for item in report.obligations) and report.witness
    outcome = compare_witness_8616(family.source, report.witness, report.prediction, report.contract)
    assert outcome.source_status.value == "reproduced", (outcome.replay_status, outcome.detail)


def test_a_check_of_the_fixture_links_the_original_input_to_its_attempt(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert linked_inputs_8616("adc16-carry") == ()
    assert linked_inputs_8616(B0_FIXTURE_8616) == (("baseline:b01-strval-1fdf/STRVAL.EXE", B0_BASELINE_8616.input_sha256),)
    assert semantic_replay_main(["check", "--case", B0_FIXTURE_8616, "--stage", "postprocess", "--output", str(tmp_path / "run")]) == EXIT_SATISFIED
    attempt = pathlib.Path(next(line.split(": ", 1)[1] for line in capsys.readouterr().out.splitlines() if line.startswith("attempt: ")))
    loaded = load_attempt_path_8616(attempt)
    digests = dict(loaded.manifest.input_digests)
    assert digests["baseline:b01-strval-1fdf/STRVAL.EXE"] == B0_BASELINE_8616.input_sha256
    assert f"fixture:{B0_FIXTURE_8616}" in digests and loaded.manifest.selected_inventory == (B0_FIXTURE_8616,)
    assert semantic_replay_main(["check", "--case", "not-a-fixture", "--output", str(tmp_path / "other")]) == EXIT_INVALID


_REAL_BASELINE_REQUEST_8616 = "INERTIA_SEMANTIC_REPLAY_REAL_BASELINE"


_REAL_BASELINE_REQUEST_8616 = "INERTIA_SEMANTIC_REPLAY_REAL_BASELINE"


def _summary_8616(*undefined: str) -> X86_16TailValidationSummary:
    """Return one immutable summary whose undefined reads are the given identities."""
    return X86_16TailValidationSummary((), (), ("stack",), (), (), (), (), (), def_use_issues=undefined)


def _captured_8616(*passes: tuple[str, X86_16TailValidationSummary, X86_16TailValidationSummary]) -> PassCapture8616:
    """Return one capture whose records hold the given ``(stage, before, after)`` passes, named by their order in their stage."""
    capture = PassCapture8616(effects=True)
    seen: dict[str, int] = {}
    for ordinal, (stage, before, after) in enumerate(passes):
        index = seen.get(stage, 0)
        seen[stage] = index + 1
        capture.records.append(
            PassRecord8616(
                ordinal, stage, f"{stage}:{index}", PassSnapshot8616(StructuredAstGeneration8616(f"d{ordinal}", 1), before),
                PassSnapshot8616(StructuredAstGeneration8616(f"d{ordinal + 1}", 1), after), True, None, 0.0,
            )
        )
    return capture


_FIRST_8616, _SECOND_8616, _THIRD_8616 = baseline_identities_8616(B0_BASELINE_8616)
_ALL_8616 = (_FIRST_8616, _SECOND_8616, _THIRD_8616)
_CLEAN_8616, _UNDEFINED_8616 = _summary_8616(), _summary_8616(*_ALL_8616)


def test_a_cause_present_before_the_first_pass_is_placed_before_the_checked_stages() -> None:
    located = locate_cause_8616(_captured_8616(("postprocess", _UNDEFINED_8616, _UNDEFINED_8616)), _ALL_8616)
    assert located.location is CauseLocation8616.BEFORE_CHECKED_STAGES and located.introducing is None and located.boundaries == 1
    assert located.checked == (PipelineStage8616.POSTPROCESS,)
    # Nothing before the postprocess transaction was observed: the placement names those stages and claims no pass.
    assert located.unchecked_before == (PipelineStage8616.CORE, PipelineStage8616.STRUCTURING, PipelineStage8616.PRE_VALIDATION_PRIME, PipelineStage8616.VALIDATION_BASELINE)
    wider = locate_cause_8616(_captured_8616(("structuring", _UNDEFINED_8616, _UNDEFINED_8616), ("postprocess", _UNDEFINED_8616, _UNDEFINED_8616)), _ALL_8616)
    assert wider.location is CauseLocation8616.BEFORE_CHECKED_STAGES and wider.unchecked_before == (PipelineStage8616.CORE,) and wider.boundaries == 2
    assert unchecked_before_8616(()) == tuple(PipelineStage8616)


def test_a_cause_a_pass_adds_is_placed_at_that_pass_with_the_stages_before_it_unobserved() -> None:
    located = locate_cause_8616(_captured_8616(("structuring", _CLEAN_8616, _CLEAN_8616), ("postprocess", _CLEAN_8616, _summary_8616(_FIRST_8616))), _ALL_8616)
    assert located.location is CauseLocation8616.INTRODUCED and located.introducing == "postprocess:0"
    # The structuring pass was observed and shows no read: what stays unchecked is what no capture saw before the pass.
    assert located.unchecked_before == (PipelineStage8616.CORE, PipelineStage8616.PRE_VALIDATION_PRIME, PipelineStage8616.VALIDATION_BASELINE)
    assert locate_cause_8616(_captured_8616(("postprocess", _CLEAN_8616, _CLEAN_8616)), _ALL_8616).location is CauseLocation8616.ABSENT


def test_a_capture_without_effects_at_every_boundary_places_nothing() -> None:
    plain = PassCapture8616()
    plain.records.append(PassRecord8616(0, "postprocess", "noop", PassSnapshot8616(StructuredAstGeneration8616("d", 1)), PassSnapshot8616(StructuredAstGeneration8616("d", 1)), False, None, 0.0))
    located = locate_cause_8616(plain, _ALL_8616)
    assert located.location is CauseLocation8616.UNCHECKED and located.unchecked_before == tuple(PipelineStage8616)
    assert locate_cause_8616(PassCapture8616(effects=True), _ALL_8616).location is CauseLocation8616.UNCHECKED
    with pytest.raises(ValueError, match="checked no known stage"):
        unchecked_before_8616(("widening",))


@pytest.mark.skipif(
    os.environ.get(_REAL_BASELINE_REQUEST_8616) != "1" or not (_REPOSITORY_8616 / baseline_input_path_8616(B0_BASELINE_8616)).is_file(),
    reason="opt-in only: the recorded input is an ignored sweep artifact and one capture takes minutes",
)
def test_the_real_function_places_the_recorded_cause_as_the_record_states(tmp_path: pathlib.Path) -> None:
    """Slow on purpose: the real function is decompiled once with the effects collected at every pass.

    A placement is the first checked boundary of the real defect, not its
    repair: the record stays in known issues until the function validates.
    """
    record = B0_BASELINE_8616
    command = [
        sys.executable, "-m", "tools.dev.semantic_replay", "capture", "--output", str(tmp_path / "capture"), "--effects", "--",
        baseline_input_path_8616(record), "--addr", hex(record.function), "--timeout", "1500", "--c-target", "msc-dos", "--api-style", "modern",
        "--pat-backend", "hyperscan", "--no-alternate-source-c", "--ignore-local-sidecar-hints",
        "--real16-declared-input", ".cache/decl-STRVAL/declared-strval.json",
        "--signature-catalog", "examples/compiler_coverage/signatures/lib-msc51s.pat",
    ]
    environment = {
        "PATH": "/usr/bin:/bin", "PYTHONPATH": str(_REPOSITORY_8616), "PYTHON_JIT": "1", "PYTHONHASHSEED": "0",
        "INERTIA_IGNORE_LOCAL_SIDECAR_HINTS_8616": "1", "INERTIA_SIGNATURE_MATCH_READ_ONLY_8616": "1", "INERTIA_DIRECT_ADDR_PREFER_LST": "0",
        "INERTIA_SEMANTIC_REPLAY_COUNT_SOLVER_CHECKS": str(tmp_path / "solver-checks.log"),
    }
    # Collecting the effects at every boundary costs minutes on this function; the worker's own bound is raised for it.
    run = subprocess.run(command, cwd=_REPOSITORY_8616, env=environment, capture_output=True, text=True, check=False, timeout=2400)
    assert run.returncode in {EXIT_SATISFIED, 1, 4}, run.stderr[-600:]
    capture = capture_from_jsonl_8616(tmp_path / "capture" / "capture.jsonl", effects=True)
    identities = baseline_identities_8616(record)
    located = locate_cause_8616(capture, identities)
    assert located.location is record.placement and located.introducing == record.introducing_pass, [located, run.stdout[-600:]]
    assert located.location is not CauseLocation8616.UNCHECKED and located.boundaries > 0 and all(record.error is None for record in capture.records)
    assert all(line in run.stdout for line in (f"stages: {' '.join(capture.stages)}", "unchecked_before: "))
    final = capture.records[-1].after
    assert final is not None and final.effects is not None and set(identities) <= set(final.effects.def_use_issues)
    # The recorded cause is a missing premise. The existing validation owner reports it at every boundary with no
    # solver query at all: the real function's undefined reads are the missing-premise control.
    assert not (tmp_path / "solver-checks.log").exists() or (tmp_path / "solver-checks.log").read_text(encoding="utf-8") == ""
    if located.location is CauseLocation8616.BEFORE_CHECKED_STAGES:
        # The validation that fails on this function reports reads no checked pass introduced: they exist before
        # the first observed pass. That places them before the checked stages; it does not name the stage to repair.
        first = capture.records[0].before.effects
        assert first is not None and set(identities) <= set(first.def_use_issues)
        assert all(capture.first_introducing(EffectField8616.DEF_USE_ISSUES, identity) is None for identity in identities)
        assert located.unchecked_before == (PipelineStage8616.CORE,) and capture.stages == ("structuring", "postprocess")
