"""Operator entry point: ``python -m tools.dev.semantic_replay <command>``.

Layer: Tooling/development harness.
Responsibility: parse the proposed operator interface, run one check, replay,
reduction, reference comparison or pass capture and map the typed outcome to
the process exit status. Every command publishes immutable records under
``<run>/<case>/<attempt>/`` and prints the attempt path. Exit 0 means every
requested check is satisfied in its declared scope, 1 a demonstrated
difference (a reproduced mismatch stays 1), 2 invalid input or an
infrastructure error and 3 incomplete work; an empty selection is invalid and
the precedence is 2, 1, 3, 0. A pass capture observes a decompile and never
judges it: it reports the stages it saw and the ones that ran before them
unobserved.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sys
import time
from collections.abc import Callable, Sequence

from inertia.pipeline.pass_observers import pass_observer_scope_8616
from inertia.validation.symbolic_obligation import Z3SolverSession8616

from .baseline import unchecked_before_8616
from .bundle import (
    AttemptBundle8616,
    AttemptKind8616,
    BundleError8616,
    Provenance8616,
    collect_provenance_8616,
    load_attempt_path_8616,
    publish_attempt_8616,
)
from .check import (
    EXIT_INCOMPLETE,
    EXIT_INVALID,
    EXIT_SATISFIED,
    MODES_8616,
    attempt_records_8616,
    case_pair_8616,
    exit_code_8616,
    fixture_bytes_8616,
    predicted_state_8616,
    regression_prior_8616,
    run_case,
    side_encoder_8616,
)
from .coverage import collect_coverage_8616, coverage_json_8616, coverage_text_8616
from .emitted_c import (
    CompilerProfile8616,
    HostFlatProfile8616,
    attempt_binding_8616,
    emitted_c_result_8616,
    execute_emitted_8616,
    judge_emitted_8616,
    load_dos_profiles_8616,
)
from .entry_contract import EntryContract8616, WitnessRejection8616
from .exit_codes import EXIT_RESOURCE
from .fixtures import ADC16_ADDRESS, padded_region_8616
from .reduce import reduce_case_8616, reduced_records_8616
from .reference import c_reference_result_8616, compare_with_c_control_8616
from .replay import compare_witness_8616, replay_exit_code_8616, replay_result_8616
from .snapshots import (
    EffectField8616,
    PassCapture8616,
    append_jsonl_8616,
    capture_from_jsonl_8616,
    capture_json_8616,
    introduced_identities_8616,
)
from .summary import (
    collect_8616,
    compare_snapshots_8616,
    comparison_json_8616,
    page_8616,
    snapshot_8616,
    snapshot_from_json_8616,
    summarize_8616,
    summary_exit_8616,
    summary_json_8616,
    summary_text_8616,
)
from .sweep import (
    BARRIER_VARIABLE_8616,
    BarrierInjection8616,
    SweepCell8616,
    SweepInventory8616,
    SweepMode8616,
    barrier_hook_8616,
    check_inputs_8616,
    code_digest_8616,
    harness_worker_8616,
    inventory_from_json_8616,
    sweep_exit_8616,
    sweep_inputs_8616,
    sweep_json_8616,
    sweep_text_8616,
)
from .sweep import run_sweep_8616 as run_sweep_command_8616
from .wire import BundleErrorKind8616

_REPOSITORY_8616 = pathlib.Path(__file__).resolve().parents[3]
_STOP_ADDRESS_8616 = ADC16_ADDRESS + 4


def _summary_8616(lines: list[str]) -> None:
    """Print one bounded operator summary; full evidence stays in the bundle."""
    sys.stdout.write("".join(f"{line}\n" for line in lines))


def _check_8616(arguments: argparse.Namespace) -> int:
    """Run one case and publish its attempt records."""
    run = pathlib.Path(arguments.output)
    prior = regression_prior_8616(run, arguments.case) if arguments.mode == "regression" else None
    report = run_case(
        arguments.case, stage=arguments.stage, timeout_ms=arguments.timeout_ms, mode=arguments.mode, prior=prior
    )
    records = attempt_records_8616(report)
    # A sweep hands this worker process the publication barrier it must inject through the environment.
    injection = os.environ.get(BARRIER_VARIABLE_8616, "")
    path = publish_attempt_8616(
        run,
        arguments.case,
        kind=AttemptKind8616.CHECK,
        obligations=records.obligations,
        witness=records.witness,
        result=records.result,
        provenance=collect_provenance_8616(_REPOSITORY_8616),
        inventory=arguments.inventory or (arguments.case,),
        input_digests=check_inputs_8616(
            report.fixture_id, report.fixture_digest, code_digest_8616(),
            stage=report.stage, mode=report.mode, timeout_ms=arguments.timeout_ms,
        ),
        bounds=[("timeout_ms", arguments.timeout_ms)],
        query_smt2=records.query_smt2,
        barrier=None if not injection else barrier_hook_8616(injection, arguments.case),
    )
    code = exit_code_8616(report)
    _summary_8616(
        [
            f"{item.name}: {item.result.status.value} (expected {item.expected}) first={item.result.first_observation}"
            for item in report.obligations
        ]
        + [
            *(f"decision: {decision}" for decision in report.decisions),
            f"witness: {report.witness}",
            f"attempt: {path}",
            f"exit: {code}",
        ],
    )
    return code


def _bundle_8616(bundle: str) -> AttemptBundle8616:
    """Load one published attempt and verify that its fixture is still the registered one."""
    loaded = load_attempt_path_8616(pathlib.Path(bundle))
    case = loaded.manifest.case
    digest = hashlib.sha256(fixture_bytes_8616(case)).hexdigest()
    if dict(loaded.manifest.input_digests).get(f"fixture:{case}") != digest:
        raise BundleError8616(
            BundleErrorKind8616.DIGEST_MISMATCH,
            f"{case}/{loaded.manifest.attempt}",
            "the registered fixture differs from the one this attempt was produced from",
        )
    return loaded


def _witness_values_8616(loaded: AttemptBundle8616) -> dict[str, int]:
    """Return the decoded inputs of one attempt, or explain that there is none to replay."""
    if loaded.witness is None:
        raise ValueError(f"attempt {loaded.manifest.case}/{loaded.manifest.attempt} decoded no witness")
    return {name: item.value for name, item in loaded.witness.inputs}


def _predictions_8616(loaded: AttemptBundle8616) -> tuple[dict[str, dict[str, int]], EntryContract8616]:
    """Recompute both symbolic predictions of the fixture under the stored witness."""
    if loaded.manifest.kind is AttemptKind8616.REDUCE:
        raise ValueError(
            f"{loaded.manifest.case}/{loaded.manifest.attempt} is a typed slice without bytes: replay its parent attempt"
        )
    _source, _mutant, views, lost, contract = case_pair_8616(loaded.manifest.case)
    witness = _witness_values_8616(loaded)
    trusted = contract.domain_constraints(dict(views.inputs()))
    return {
        "source": predicted_state_8616(views, side_encoder_8616(views, witness, trusted), witness, trusted)[0],
        "candidate": predicted_state_8616(
            lost, side_encoder_8616(lost, witness, trusted, mutant=True), witness, trusted
        )[0],
    }, contract


def _provenance_8616() -> Provenance8616:
    """Collect the identity of the sources and tools of this process."""
    return collect_provenance_8616(_REPOSITORY_8616)


def _replay_8616(arguments: argparse.Namespace) -> int:
    """Replay the stored witness of one attempt through the existing concrete owner."""
    loaded = _bundle_8616(arguments.bundle)
    prediction, contract = _predictions_8616(loaded)
    started = time.perf_counter()
    outcome = compare_witness_8616(
        fixture_bytes_8616(loaded.manifest.case), _witness_values_8616(loaded), prediction, contract
    )
    result = replay_result_8616(loaded, outcome, milliseconds=(time.perf_counter() - started) * 1000.0)
    path = publish_attempt_8616(
        loaded.path.parent.parent,
        loaded.manifest.case,
        kind=AttemptKind8616.REPLAY,
        obligations=None,
        witness=loaded.witness,
        result=result,
        provenance=_provenance_8616(),
        inventory=(loaded.manifest.case,),
        input_digests=loaded.manifest.input_digests,
        parent_attempt=loaded.manifest.attempt,
    )
    code = replay_exit_code_8616(outcome)
    _summary_8616(
        [
            f"replay: source={outcome.source_status.value} candidate={outcome.candidate_status.value} guest={outcome.replay_status}",
            f"observed: {outcome.observed}",
            f"attempt: {path}",
            f"exit: {code}",
        ]
    )
    return code


def _reduce_8616(arguments: argparse.Namespace) -> int:
    """Reduce the padded reproducer of one check attempt into a new run directory."""
    loaded = _bundle_8616(arguments.bundle)
    if loaded.manifest.kind is not AttemptKind8616.CHECK:
        raise ValueError(
            f"{loaded.manifest.case}/{loaded.manifest.attempt} is a {loaded.manifest.kind.value} attempt: reduce a check attempt"
        )
    source, mutant, views, _lost, contract = case_pair_8616(loaded.manifest.case)
    timeout_ms = dict(loaded.manifest.bounds).get("timeout_ms", 5000)
    original = (tuple(padded_region_8616(source)), tuple(padded_region_8616(mutant)))
    report, kept_source, kept_candidate = reduce_case_8616(
        original[0],
        original[1],
        budget=arguments.budget,
        timeout_ms=timeout_ms,
        witness=_witness_values_8616(loaded),
        premises=contract.domain_constraints(dict(views.inputs())),
    )
    records = reduced_records_8616(
        loaded,
        report,
        kept_source,
        kept_candidate,
        Z3SolverSession8616(timeout_ms, retain=True),
        contract,
        loaded.result.stage,
        arguments.budget,
        original=original,
    )
    path = publish_attempt_8616(
        pathlib.Path(arguments.output),
        loaded.manifest.case,
        kind=AttemptKind8616.REDUCE,
        obligations=records.obligations,
        witness=records.witness,
        result=records.result,
        provenance=_provenance_8616(),
        inventory=(loaded.manifest.case,),
        input_digests=(
            *loaded.manifest.input_digests,
            ("reduced-region", records.obligations.obligations[0].source.region_digest if records.obligations else ""),
        ),
        bounds=(("timeout_ms", timeout_ms), ("budget", arguments.budget)),
        query_smt2=records.query_smt2,
        parent_attempt=loaded.manifest.attempt,
    )
    code = records.result.acceptance_exit
    _summary_8616(
        [
            f"reduction: removed={report.removed} rejected={report.rejected} changed={report.changed_observations}",
            f"attempts={report.attempts} budget_stop={report.stopped_by_budget} cause={report.status}/{report.first_observation}",
            f"rerun: neighbor_ms={dict(records.result.timing)['neighbor_ms']:.1f} mutant_ms={dict(records.result.timing)['mutant_ms']:.1f} "
            f"original_ms={dict(records.result.timing)['original_ms']:.1f} original_cause={dict(records.result.details)['original_cause']}",
            f"attempt: {path}",
            f"exit: {code}",
        ],
    )
    return code


def _c_reference_8616(arguments: argparse.Namespace) -> int:
    """Compare the stored witness and its source prediction with the hand-written C reference."""
    loaded = _bundle_8616(arguments.bundle)
    prediction, _contract = _predictions_8616(loaded)
    started = time.perf_counter()
    status, reference, detail = compare_with_c_control_8616(_witness_values_8616(loaded), prediction["source"])
    result = c_reference_result_8616(
        loaded, status, reference, detail, milliseconds=(time.perf_counter() - started) * 1000.0
    )
    path = publish_attempt_8616(
        loaded.path.parent.parent,
        loaded.manifest.case,
        kind=AttemptKind8616.C_REFERENCE,
        obligations=None,
        witness=loaded.witness,
        result=result,
        provenance=_provenance_8616(),
        inventory=(loaded.manifest.case,),
        input_digests=loaded.manifest.input_digests,
        parent_attempt=loaded.manifest.attempt,
    )
    _summary_8616(
        [
            f"c-reference: {status.value} reference={reference} {detail}".rstrip(),
            f"attempt: {path}",
            f"exit: {result.acceptance_exit}",
        ]
    )
    return result.acceptance_exit


def _named_profile_8616(name: str) -> CompilerProfile8616:
    """Return the host profile or one registered DOS profile; an unknown name is an invalid selection."""
    if name == HostFlatProfile8616.name:
        return HostFlatProfile8616()
    registry = _REPOSITORY_8616 / "examples" / "compiler_coverage" / "toolchains.json"
    profiles = {profile.name: profile for profile in load_dos_profiles_8616(registry)}
    if name not in profiles:
        raise ValueError(f"unknown compiler profile {name!r}: {HostFlatProfile8616.name} or one of {sorted(profiles)}")
    return profiles[name]


def _check_c_8616(arguments: argparse.Namespace) -> int:
    """Execute the unit emitted for the fixture of one attempt and judge it against the attempt's own prediction."""
    loaded = _bundle_8616(arguments.bundle)
    prediction, _contract = _predictions_8616(loaded)
    binding, reference = attempt_binding_8616(
        _witness_values_8616(loaded), prediction["source"], definitions=arguments.definitions
    )
    emitted = pathlib.Path(arguments.emitted).read_text(encoding="utf-8")
    profile = _named_profile_8616(arguments.profile)
    started = time.perf_counter()
    run = execute_emitted_8616(
        emitted, binding, profile, loaded.path.parent.parent / "builds", timeout=max(1, arguments.timeout_ms // 1000)
    )
    verdict = judge_emitted_8616(run, binding, reference)
    result = emitted_c_result_8616(loaded, verdict, run, profile)
    path = publish_attempt_8616(
        loaded.path.parent.parent,
        loaded.manifest.case,
        kind=AttemptKind8616.CHECK_C,
        obligations=None,
        witness=loaded.witness,
        result=result,
        provenance=_provenance_8616(),
        inventory=(loaded.manifest.case,),
        input_digests=(
            *loaded.manifest.input_digests,
            ("profile", run.identity.profile),
            ("emitted-c", run.identity.emitted),
            ("driver", run.identity.driver),
        ),
        profiles=(profile.name,),
        bounds=(("timeout_ms", arguments.timeout_ms), ("check_c_ms", int((time.perf_counter() - started) * 1000))),
        parent_attempt=loaded.manifest.attempt,
    )
    _summary_8616(
        [
            f"check-c: {profile.name} {verdict.outcome.value} {verdict.detail}".rstrip(),
            f"observed: {' '.join(f'{value:#x}' for value in verdict.observed)}",
            f"attempt: {path}",
            f"exit: {result.acceptance_exit}",
        ]
    )
    return result.acceptance_exit


def _inventory_8616(cells: Sequence[tuple[str, str, bool]], cases: Sequence[str]) -> SweepInventory8616:
    """Freeze the selected cells, or one required cell per named case."""
    members = tuple(
        SweepCell8616(name, tuple(sorted(set(cases.split(",")))), required=not optional)
        for name, cases, optional in cells
    )
    return SweepInventory8616(members or tuple(SweepCell8616(case, (case,)) for case in sorted(set(cases))))


def _sweep_8616(arguments: argparse.Namespace) -> int:
    """Run one sweep of a frozen inventory over worker processes and save its typed outcome."""
    inventory = _inventory_8616(arguments.cell, arguments.case)
    output = pathlib.Path(arguments.output)
    inputs = sweep_inputs_8616(inventory.cases(), stage=arguments.stage, timeout_ms=arguments.timeout_ms)
    mode = SweepMode8616(arguments.mode)
    outcome = run_sweep_command_8616(
        output,
        inventory,
        inputs,
        harness_worker_8616(output, stage=arguments.stage, timeout_ms=arguments.timeout_ms),
        mode=mode,
        workers=arguments.workers,
        reuse=not arguments.no_reuse,
        injection={injection.case: injection for injection in arguments.inject},
    )
    code = sweep_exit_8616(outcome)
    output.mkdir(parents=True, exist_ok=True)
    (output / "sweep.json").write_text(
        json.dumps(sweep_json_8616(outcome), indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )
    _summary_8616([*sweep_text_8616(outcome), f"sweep: {output / 'sweep.json'}", f"exit: {code}"])
    return code


def _report_8616(arguments: argparse.Namespace) -> int:
    """Report one checkpoint directory from its verified records, save the typed summary and compare it with an earlier one."""
    run = pathlib.Path(arguments.output)
    inventory = None
    if arguments.inventory:
        document = json.loads(pathlib.Path(arguments.inventory).read_text(encoding="utf-8"))
        inventory = inventory_from_json_8616(document.get("membership"))
    elif arguments.cell or arguments.case:
        inventory = _inventory_8616(arguments.cell, arguments.case)
    summary = summarize_8616(collect_8616(run, inventory))
    code = summary_exit_8616(summary)
    wire = summary_json_8616(summary)
    lines = [
        *summary_text_8616(summary, page_8616(summary, arguments.offset, arguments.limit)),
        f"summary: {run / 'summary.json'}",
    ]
    if arguments.previous:
        earlier = snapshot_from_json_8616(
            json.loads(pathlib.Path(arguments.previous).read_text(encoding="utf-8")).get("snapshot")
        )
        comparison = compare_snapshots_8616(earlier, snapshot_8616(summary))
        wire["comparison"] = comparison_json_8616(comparison)
        lines.append(
            f"comparison: added={','.join(comparison.added) or 'none'} removed={','.join(comparison.removed) or 'none'} "
            f"regressions={','.join(comparison.regressions) or 'none'} recoveries={','.join(comparison.recoveries) or 'none'} "
            f"new_failures={','.join(comparison.new_failures) or 'none'} fixed_failures={','.join(comparison.fixed_failures) or 'none'} "
            f"accepted={comparison.accepted_before}->{comparison.accepted_now}"
        )
    (run / "summary.json").write_text(json.dumps(wire, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    _summary_8616([*lines, f"exit: {code}"])
    return code


def _cell_8616(text: str) -> tuple[str, str, bool]:
    """Read one ``name=case[,case...]`` cell selection; a leading ``?`` marks the cell optional."""
    name, _separator, cases = text.partition("=")
    if not name or not cases or not all(case for case in cases.split(",")):
        raise ValueError(f"a cell is written name=case[,case...]: {text!r}")
    return (name[1:], cases, True) if name.startswith("?") else (name, cases, False)


def _inject_8616(text: str) -> BarrierInjection8616:
    """Read one ``case:point[:exit|enospc]`` barrier injection; an unknown point or action is refused here, before anything runs."""
    return BarrierInjection8616.parse(text)


def _coverage_8616(arguments: argparse.Namespace) -> int:
    """Derive the coverage of every required family fixture by representation and save the report.

    The exit status is incomplete when a required row lacks a fact in a
    representation it can reach; a typed-only fact never completes a row.
    """
    report, _reports = collect_coverage_8616()
    target = pathlib.Path(arguments.output)
    target.mkdir(parents=True, exist_ok=True)
    saved = target / "coverage.json"
    saved.write_text(json.dumps(coverage_json_8616(report), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    code = EXIT_SATISFIED if report.complete else EXIT_INCOMPLETE
    _summary_8616([*coverage_text_8616(report), f"coverage: {saved}", f"exit: {code}"])
    return code


def _function_worker_main_8616(arguments: list[str]) -> int:
    """Run the command-line core's function worker; only a capture loads that core."""
    from inertia.cli.serial_clean_worker_cli import main as worker_main

    return int(worker_main(arguments))


def _capture_8616(
    arguments: argparse.Namespace, worker_main: Callable[[list[str]], int] = _function_worker_main_8616
) -> int:
    """Run the real function worker under the opt-in pass observer and save the per-pass capture.

    The command-line core starts the decompiling worker as a fresh interpreter,
    so the capture travels to it through the environment: a startup hook on
    ``PYTHONPATH`` attaches the observer there. The environment of this process
    is restored afterwards. The worker's own exit status is kept: a capture
    observes a decompile and never judges it.
    """
    if not arguments.worker_args:
        raise ValueError("capture needs the function worker arguments after --")
    output = pathlib.Path(arguments.output)
    output.mkdir(parents=True, exist_ok=True)
    records = output / "capture.jsonl"
    records.write_text("", encoding="utf-8")
    site = pathlib.Path(__file__).resolve().parent / "capture_site"
    names = (
        "PYTHONPATH",
        "INERTIA_SEMANTIC_REPLAY_CAPTURE",
        "INERTIA_SEMANTIC_REPLAY_CAPTURE_EFFECTS",
        "INERTIA_ENABLE_FORK_CLEAN_POOL",
        "INERTIA_DEBUG_TIMING",
    )
    saved = {name: os.environ.get(name) for name in names}
    # The subprocess lane hands the environment to the worker it starts, and a
    # capture needs a live decompile: a cached validated result runs no pass.
    os.environ.update(
        {
            "PYTHONPATH": os.pathsep.join(dict.fromkeys([str(site), saved["PYTHONPATH"] or ""])).rstrip(os.pathsep),
            "INERTIA_SEMANTIC_REPLAY_CAPTURE": str(records),
            "INERTIA_SEMANTIC_REPLAY_CAPTURE_EFFECTS": "1" if arguments.effects else "0",
            "INERTIA_ENABLE_FORK_CLEAN_POOL": "0",
            "INERTIA_DEBUG_TIMING": "1",
        }
    )
    try:
        capture = PassCapture8616(effects=arguments.effects, sink=append_jsonl_8616(records))
        with pass_observer_scope_8616(capture):
            code = int(worker_main(arguments.worker_args))
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
    captured = capture_from_jsonl_8616(records, effects=arguments.effects)
    target = output / "capture.json"
    target.write_text(json.dumps(capture_json_8616(captured, source=records), indent=1, sort_keys=True) + "\n")
    changes = captured.changes(EffectField8616.DEF_USE_ISSUES)
    located = captured.first_introducing(EffectField8616.DEF_USE_ISSUES)
    # What ran before the first observed stage was not observed: the summary
    # says so instead of letting a located cause stand for a root cause.
    unchecked = unchecked_before_8616(captured.stages)
    _summary_8616(
        [
            f"capture: passes={len(captured.records)} changed={len(captured.changed)} runs={captured.runs} effects={captured.effects}",
            f"stages: {' '.join(captured.stages) or 'none'} unchecked_before: {' '.join(stage.value for stage in unchecked) or 'none'}",
            f"def_use: introduced={introduced_identities_8616(changes)} first_introducing={None if located is None else located.record.name} "
            f"first_change={None if not changes else changes[0].record.name}",
            f"capture: {target}",
            f"exit: {code}",
        ]
    )
    if captured.runs == 0 and code == EXIT_SATISFIED:
        # Nothing was observed: the worker decompiled no function through this seam.
        _summary_8616(["incomplete: no rewrite run reached the pass transaction"])
        return EXIT_INCOMPLETE
    return code


def main(argv: list[str] | None = None) -> int:
    """Parse the command line and return the process exit status."""
    parser = argparse.ArgumentParser(prog="semantic-replay")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="run the obligations of one case and publish its attempt")
    check.add_argument("--case", required=True)
    check.add_argument("--stage", default="widening")
    check.add_argument("--mode", default="focused", choices=MODES_8616)
    check.add_argument("--output", required=True, help="run directory receiving <case>/<attempt>/")
    check.add_argument("--timeout-ms", type=int, default=5000)
    check.add_argument(
        "--inventory", action="append", help="frozen inventory case id; repeatable; defaults to the checked case"
    )
    replay = commands.add_parser("replay", help="replay a stored witness through the existing real-mode owner")
    replay.add_argument("--bundle", required=True, help="<run>/<case>/<attempt>")
    reduce = commands.add_parser("reduce", help="reduce a padded reproducer into a new run directory")
    reduce.add_argument("--bundle", required=True, help="<run>/<case>/<attempt>")
    reduce.add_argument("--output", required=True, help="new run directory receiving <case>/<attempt>/")
    reduce.add_argument("--budget", type=int, default=6)
    reference = commands.add_parser("c-reference", help="compare a stored witness with the hand-written C reference")
    reference.add_argument("--bundle", required=True, help="<run>/<case>/<attempt>")
    check_c = commands.add_parser(
        "check-c", help="execute the unit emitted for the fixture of one attempt against its prediction"
    )
    check_c.add_argument(
        "--bundle", required=True, help="attempt whose witness and prediction the emitted unit must reproduce"
    )
    check_c.add_argument(
        "--emitted", required=True, help="translation unit the function worker emitted for the fixture"
    )
    check_c.add_argument(
        "--profile", default=HostFlatProfile8616.name, help="portable-flat or a registered DOS profile"
    )
    check_c.add_argument("--definitions", default="", help="globals the unit declares and the driver owns")
    check_c.add_argument("--timeout-ms", type=int, default=60000)
    sweep = commands.add_parser("sweep", help="run a frozen inventory of cases over worker processes and resume it")
    sweep.add_argument(
        "--output", required=True, help="checkpoint directory receiving <case>/<attempt>/ and sweep.json"
    )
    sweep.add_argument("--case", action="append", default=[], help="case id; each forms a required cell of its own")
    sweep.add_argument(
        "--cell",
        action="append",
        default=[],
        type=_cell_8616,
        help="name=case[,case...]; a leading ? marks the cell optional",
    )
    sweep.add_argument("--mode", default=SweepMode8616.RESUME.value, choices=[mode.value for mode in SweepMode8616])
    sweep.add_argument("--workers", type=int, default=1)
    sweep.add_argument("--no-reuse", action="store_true", help="run every case again but keep the checkpoint directory")
    sweep.add_argument("--stage", default="widening")
    sweep.add_argument("--timeout-ms", type=int, default=5000)
    sweep.add_argument(
        "--inject",
        action="append",
        default=[],
        type=_inject_8616,
        help="failure injection for a test: case:point[:exit|enospc]",
    )
    coverage = commands.add_parser("coverage", help="report the required family fixtures by representation")
    coverage.add_argument("--output", required=True, help="directory receiving coverage.json")
    report = commands.add_parser("report", help="report a checkpoint directory from its verified records")
    report.add_argument("--output", required=True, help="run directory holding <case>/<attempt>/")
    report.add_argument(
        "--inventory",
        help="a sweep.json whose membership is the frozen inventory; without one the totals stay unavailable",
    )
    report.add_argument("--case", action="append", default=[], help="case id; each forms a required cell of its own")
    report.add_argument(
        "--cell",
        action="append",
        default=[],
        type=_cell_8616,
        help="name=case[,case...]; a leading ? marks the cell optional",
    )
    report.add_argument("--previous", help="an earlier summary.json to compare this report with")
    report.add_argument("--offset", type=int, default=0)
    report.add_argument("--limit", type=int, default=20)
    capture = commands.add_parser("capture", help="run the real function worker under the opt-in pass observer")
    capture.add_argument("--output", required=True, help="directory receiving capture.json")
    capture.add_argument(
        "--effects", action="store_true", help="also collect the observable effects at every pass boundary"
    )
    # Everything after a lone ``--`` belongs to the function worker and is
    # never parsed here; the worker reports what it rejects.
    worker_argv = list(sys.argv[1:] if argv is None else argv)
    split = worker_argv.index("--") if "--" in worker_argv else len(worker_argv)
    arguments = parser.parse_args(worker_argv[:split])
    if arguments.command == "capture":
        arguments.worker_args = worker_argv[split + 1 :]
    handlers = {
        "check": _check_8616,
        "replay": _replay_8616,
        "reduce": _reduce_8616,
        "c-reference": _c_reference_8616,
        "check-c": _check_c_8616,
        "coverage": _coverage_8616,
        "sweep": _sweep_8616,
        "report": _report_8616,
        "capture": _capture_8616,
    }
    try:
        return handlers[arguments.command](arguments)
    except BundleError8616 as error:
        _summary_8616([f"invalid bundle: {error}"])
        return EXIT_INVALID
    except (WitnessRejection8616, ValueError) as error:
        _summary_8616([f"invalid input: {error}"])
        return EXIT_INVALID
    except OSError as error:
        _summary_8616([f"infrastructure error: {error}"])
        return EXIT_RESOURCE


if __name__ == "__main__":
    sys.exit(main())
