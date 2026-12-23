"""Durable sweeps over a frozen inventory: resume, retry, fresh, interruption and reuse.

Controls: a resumed sweep skips verified work, runs the missing work and
agrees with a clean run on canonical results; its first durable result is
readable before completion. Every row of the interruption table of the plan
has a failure injection: an interruption before the artifacts, artifacts
without a record, a record durable before its summary, one function of a
cell complete, a corrupt payload and a missing reference, a changed fixture,
a changed shared input, a changed premise, a changed inventory, a second
coordinator, a previously failed case and a disk that fills during
publication. The rows that need a process, a dying one or a full disk run
real worker processes; the scheduling and reuse rows publish through the
same attempt owner in the test process. A cached function alone never
accepts a cell, an old witness still runs as a regression after its proof
is invalidated, case identities do not depend on the worker count, and the
timings of a cold, a warm and a recovered sweep are recorded.
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import hashlib
import json
import os
import pathlib
import sys
import threading
import time
from collections.abc import Mapping, Sequence

import pytest

from tools.dev.semantic_replay.bundle import (
    AttemptKind8616,
    InventoryState8616,
    ObligationsRecord8616,
    Provenance8616,
    PublicationBarrier8616,
    ResultRecord8616,
    WitnessRecord8616,
    attempt_names_8616,
    load_attempt_8616,
    publish_attempt_8616,
    rebuild_progress_8616,
)
from tools.dev.semantic_replay.check import (
    EXIT_INCOMPLETE,
    EXIT_INVALID,
    EXIT_SATISFIED,
    CaseReport8616,
    attempt_records_8616,
    regression_prior_8616,
    run_case,
)
from tools.dev.semantic_replay.sweep import (
    BarrierInjection8616,
    CaseInputs8616,
    CommandWorker8616,
    InjectionAction8616,
    ReuseRefusal8616,
    SweepCell8616,
    SweepFailureKind8616,
    SweepInputs8616,
    SweepInventory8616,
    SweepMode8616,
    SweepOutcome8616,
    SweepWorkerExit8616,
    barrier_hook_8616,
    canonical_results_8616,
    premise_digest_8616,
    run_sweep_8616,
    sweep_exit_8616,
    sweep_json_8616,
    sweep_text_8616,
)

PROVENANCE_8616 = Provenance8616("be63aa309", ("tools/dev/semantic_replay/sweep.py",), (("python", "3.15"), ("z3", "4")))
CASES_8616: tuple[str, ...] = ("adc16-carry", "dec-keeps-cf", "inc-keeps-cf", "sbb16-borrow")
INVENTORY_8616 = SweepInventory8616((
    SweepCell8616("pair", ("adc16-carry", "sbb16-borrow")),
    SweepCell8616("flags", ("inc-keeps-cf",)),
    SweepCell8616("extra", ("dec-keeps-cf",), required=False),
))
_LOG_LOCK_8616 = threading.Lock()
#: The process of the rows that need one: publish the attempt of one case from a template and inject one publication barrier.
PROCESS_8616: str = '''"""Test process: publish the attempt of one case from a template and inject one publication barrier."""
import json
import os
import pathlib
import sys

from tools.dev.semantic_replay.bundle import (
    AttemptKind8616, ObligationsRecord8616, Provenance8616, ResultRecord8616, WitnessRecord8616, publish_attempt_8616,
)
from tools.dev.semantic_replay.exit_codes import EXIT_RESOURCE
from tools.dev.semantic_replay.sweep import BARRIER_VARIABLE_8616, barrier_hook_8616


def main() -> int:
    """Publish one case; leave where the injected barrier says, or fail for lack of space there."""
    run, case, directory = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
    template = json.loads((directory / "template.json").read_text(encoding="utf-8"))
    inputs = json.loads((directory / "inputs.json").read_text(encoding="utf-8"))[case]
    with open(f"{run}/calls.log", "a", encoding="utf-8") as log:
        log.write(case + "\\n")
    injection = os.environ.get(BARRIER_VARIABLE_8616, "")
    try:
        publish_attempt_8616(
            pathlib.Path(run), case, kind=AttemptKind8616.CHECK, obligations=ObligationsRecord8616.from_json(template["obligations"]),
            witness=None if template["witness"] is None else WitnessRecord8616.from_json(template["witness"]), result=ResultRecord8616.from_json(template["result"]),
            provenance=Provenance8616("be63aa309", ("tools/dev/semantic_replay/sweep.py",), (("python", "3.15"), ("z3", "4"))),
            inventory=tuple(inputs["inventory"]), input_digests=[tuple(item) for item in inputs["digests"]],
            barrier=None if not injection else barrier_hook_8616(injection, case),
        )
    except OSError as error:
        print(f"publication failed: {error}", file=sys.stderr)
        return EXIT_RESOURCE
    return 0


raise SystemExit(main())
'''


@pytest.fixture(autouse=True)
def repository_on_path_8616() -> None:
    """Let every worker process import the repository; pytest restores the environment afterwards."""
    os.environ["PYTHONPATH"] = str(pathlib.Path(__file__).resolve().parents[3])


@pytest.fixture(scope="module")
def template() -> CaseReport8616:
    """Evaluate one real case once; the workers publish its records under other case names."""
    return run_case("adc16-carry", stage="widening")


def _inputs_8616(template: CaseReport8616, *, fixtures: Mapping[str, str] | None = None, code: str = "c", premises: Mapping[str, str] | None = None) -> SweepInputs8616:
    """Return the inputs of the synthetic inventory: one fixture digest per case, one shared code digest, real premises."""
    versions = fixtures or {}
    changed = premises or {}
    obligations = attempt_records_8616(template).obligations
    assert obligations is not None
    real = premise_digest_8616([item.premises for item in obligations.obligations])
    return SweepInputs8616({
        case: CaseInputs8616(
            (("dependency:code", code * 64), (f"fixture:{case}", hashlib.sha256(f"{case}:{versions.get(case, '1')}".encode()).hexdigest())),
            changed.get(case, real),
        )
        for case in CASES_8616
    })


def _support_8616(tmp_path: pathlib.Path, template: CaseReport8616, inputs: SweepInputs8616) -> pathlib.Path:
    """Write the template every worker publishes from and the inputs of each case; return their directory."""
    directory = tmp_path / "support"
    directory.mkdir(exist_ok=True)
    (directory / "publish_worker.py").write_text(PROCESS_8616, encoding="utf-8")
    records = attempt_records_8616(template)
    # The records carry placeholder identities until they are published; the wire decoder admits only real ones.
    identity = {"run": "run", "case": template.case, "attempt": "a0001"}
    assert records.obligations is not None
    stamped = {
        "obligations": dataclasses.replace(records.obligations, **identity).to_json(),
        "witness": None if records.witness is None else dataclasses.replace(records.witness, **identity).to_json(),
        "result": dataclasses.replace(records.result, **identity).to_json(),
    }
    (directory / "template.json").write_text(json.dumps(stamped), encoding="utf-8")
    (directory / "inputs.json").write_text(json.dumps({
        case: {"digests": inputs.cases[case].digests, "inventory": INVENTORY_8616.cases()} for case in inputs.cases
    }), encoding="utf-8")
    return directory


def _log_8616(run: pathlib.Path, case: str) -> None:
    """Note that the worker of one case was started."""
    with _LOG_LOCK_8616, open(run / "calls.log", "a", encoding="utf-8") as log:
        log.write(case + "\n")


class PublisherWorker8616:
    """Worker of the scheduling and reuse rows: publish through the attempt owner in the calling thread.

    A failing case publishes a result that was not accepted, as a real case
    whose controls fail does. A crashing case publishes nothing and reports
    how its process ended; a torn case damages its payload after publishing.
    """

    def __init__(self, directory: pathlib.Path, run: pathlib.Path, *, failing: Sequence[str] = (), crashing: Sequence[str] = (), torn: Sequence[str] = ()) -> None:
        """Bind the template directory, the checkpoint directory and how selected cases misbehave."""
        self.run = run
        self.failing = frozenset(failing)
        self.crashing = frozenset(crashing)
        self.torn = frozenset(torn)
        template = json.loads((directory / "template.json").read_text(encoding="utf-8"))
        self.inputs = json.loads((directory / "inputs.json").read_text(encoding="utf-8"))
        self.obligations = ObligationsRecord8616.from_json(template["obligations"])
        self.witness = None if template["witness"] is None else WitnessRecord8616.from_json(template["witness"])
        self.result = ResultRecord8616.from_json(template["result"])

    def __call__(self, case: str, injection: str | None) -> SweepWorkerExit8616:
        """Publish one case and return how a worker process of it would have ended."""
        started = time.perf_counter()
        if injection is not None:
            raise ValueError("a worker of the test process cannot die at a barrier: the row needs a worker process")
        _log_8616(self.run, case)
        if case in self.crashing:
            return SweepWorkerExit8616(3, "", f"{case}: the worker died before it published anything", (time.perf_counter() - started) * 1000.0)
        result = self.result if case not in self.failing else dataclasses.replace(self.result, acceptance_exit=EXIT_INVALID, process_exit=EXIT_INVALID, controls_satisfied=False)
        published = publish_attempt_8616(
            self.run, case, kind=AttemptKind8616.CHECK, obligations=self.obligations, witness=self.witness, result=result, provenance=PROVENANCE_8616,
            inventory=tuple(self.inputs[case]["inventory"]), input_digests=[tuple(item) for item in self.inputs[case]["digests"]],
        )
        if case in self.torn:
            (published / "result.json").write_text("{not json", encoding="utf-8")
        return SweepWorkerExit8616(0, "", "", (time.perf_counter() - started) * 1000.0)


def _publisher_8616(tmp_path: pathlib.Path, run: pathlib.Path, template: CaseReport8616, inputs: SweepInputs8616, **behavior: Sequence[str]) -> PublisherWorker8616:
    """Return a worker that publishes in the test process."""
    return PublisherWorker8616(_support_8616(tmp_path, template, inputs), run, **behavior)


def _process_8616(tmp_path: pathlib.Path, run: pathlib.Path, template: CaseReport8616, inputs: SweepInputs8616) -> CommandWorker8616:
    """Return a worker that publishes in a fresh interpreter and honors the barrier it is handed."""
    directory = _support_8616(tmp_path, template, inputs)
    return CommandWorker8616(lambda case: (sys.executable, str(directory / "publish_worker.py"), str(run), case, str(directory)), timeout=120)


def _calls_8616(run: pathlib.Path) -> list[str]:
    """Return the cases the workers were started for, in the order they started."""
    log = run / "calls.log"
    return log.read_text(encoding="utf-8").splitlines() if log.is_file() else []


def _states_8616(run: pathlib.Path) -> dict[str, InventoryState8616]:
    """Return the inventory state of every case as the rebuilt progress record states it."""
    return {position.case: position.state for position in rebuild_progress_8616(run, INVENTORY_8616.cases()).positions}


def _left_8616(outcome: SweepOutcome8616, why: str) -> set[str]:
    """Return the cases one sweep started nothing for, apart from those it failed or interrupted; each names the stop that left it so."""
    failed = {failure.case for failure in outcome.failures} | ({outcome.interruption.case} if outcome.interruption else set())
    left = [item for item in outcome.items if item.state is InventoryState8616.PENDING and item.case not in failed]
    assert all(item.detail == why for item in left), [item.detail for item in left]
    return {item.case for item in left}


def test_a_resumed_sweep_skips_verified_work_runs_missing_work_and_agrees_with_a_clean_run(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    inputs = _inputs_8616(template)
    clean = run_sweep_8616(tmp_path / "clean", INVENTORY_8616, inputs, _publisher_8616(tmp_path, tmp_path / "clean", template, inputs), workers=2)
    assert sweep_exit_8616(clean) == EXIT_SATISFIED and (clean.timings.executed, clean.timings.reused) == (4, 0)
    assert clean.failures == () and clean.interruption is None and len(_calls_8616(tmp_path / "clean")) == 4
    # The second case dies in its worker process before its artifacts: the first is already durable and readable.
    checkpoint = tmp_path / "resume"
    stopped = run_sweep_8616(
        checkpoint, INVENTORY_8616, inputs, _process_8616(tmp_path, checkpoint, template, inputs),
        injection={"dec-keeps-cf": BarrierInjection8616("dec-keeps-cf", PublicationBarrier8616.BEFORE_ARTIFACTS)},
    )
    assert _calls_8616(checkpoint) == ["adc16-carry", "dec-keeps-cf"] and sweep_exit_8616(stopped) == EXIT_INCOMPLETE
    assert stopped.interruption is not None and (stopped.interruption.case, stopped.interruption.barrier) == ("dec-keeps-cf", PublicationBarrier8616.BEFORE_ARTIFACTS)
    assert stopped.timings.executed == 1 and stopped.timings.first_durable_ms is not None
    assert load_attempt_8616(checkpoint, "adc16-carry", "a0001").manifest.case == "adc16-carry"
    assert attempt_names_8616(checkpoint, "dec-keeps-cf") == ()
    assert _left_8616(stopped, "not run: the sweep stopped after dec-keeps-cf was interrupted at before_artifacts") == {"inc-keeps-cf", "sbb16-borrow"}
    interrupted = next(item for item in stopped.items if item.case == "dec-keeps-cf")
    assert interrupted.state is InventoryState8616.PENDING and interrupted.detail == "interrupted at before_artifacts" and stopped.failures == ()
    # One function of the pair is complete: the function is visible and the cell stays pending.
    states = _states_8616(checkpoint)
    assert states["adc16-carry"] is InventoryState8616.TERMINAL and states["sbb16-borrow"] is InventoryState8616.PENDING
    pair = next(cell for cell in stopped.cells if cell.cell == "pair")
    assert pair.state is InventoryState8616.PENDING and not pair.accepted
    recovered = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs), workers=3)
    assert sweep_exit_8616(recovered) == EXIT_SATISFIED and (recovered.timings.executed, recovered.timings.reused) == (3, 1)
    assert sorted(_calls_8616(checkpoint)[2:]) == ["dec-keeps-cf", "inc-keeps-cf", "sbb16-borrow"]
    assert canonical_results_8616(checkpoint, CASES_8616) == canonical_results_8616(tmp_path / "clean", CASES_8616)
    assert {case: attempt_names_8616(checkpoint, case) for case in CASES_8616} == dict.fromkeys(CASES_8616, ("a0001",))
    assert set(_states_8616(checkpoint).values()) == {InventoryState8616.TERMINAL}
    # A warm sweep over a complete run starts no worker; its cost is the verification of the durable work.
    warm = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    assert (warm.timings.executed, warm.timings.reused) == (0, 4) and warm.timings.verify_ms > 0 and len(_calls_8616(checkpoint)) == 5


@pytest.mark.parametrize("point", [PublicationBarrier8616.RECORD_DURABLE, PublicationBarrier8616.AFTER_PROGRESS])
def test_a_record_that_became_durable_is_retained_and_its_summary_regenerated(tmp_path: pathlib.Path, template: CaseReport8616, point: PublicationBarrier8616) -> None:
    checkpoint = tmp_path / "resume"
    inputs = _inputs_8616(template)
    stopped = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _process_8616(tmp_path, checkpoint, template, inputs), injection={"dec-keeps-cf": BarrierInjection8616("dec-keeps-cf", point)})
    assert stopped.interruption is not None and _calls_8616(checkpoint) == ["adc16-carry", "dec-keeps-cf"]
    assert attempt_names_8616(checkpoint, "dec-keeps-cf") == ("a0001",)
    assert _states_8616(checkpoint)["dec-keeps-cf"] is InventoryState8616.TERMINAL  # the record is durable before its summary
    resumed = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    kept = next(item for item in resumed.items if item.case == "dec-keeps-cf")
    assert kept.reused and kept.attempt == "a0001" and kept.detail == "reused" and "dec-keeps-cf" not in _calls_8616(checkpoint)[2:]
    assert sweep_exit_8616(resumed) == EXIT_SATISFIED and set(_states_8616(checkpoint).values()) == {InventoryState8616.TERMINAL}


def test_artifacts_without_a_record_are_an_ignored_orphan_and_the_case_runs_again(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    checkpoint = tmp_path / "orphan"
    inputs = _inputs_8616(template)
    stopped = run_sweep_8616(
        checkpoint, INVENTORY_8616, inputs, _process_8616(tmp_path, checkpoint, template, inputs),
        injection={"inc-keeps-cf": BarrierInjection8616("inc-keeps-cf", PublicationBarrier8616.ARTIFACTS_WRITTEN)},
    )
    # The worker process died after writing the artifacts: they stay in the hidden staging directory, no record is in place.
    assert stopped.interruption is not None and stopped.interruption.barrier is PublicationBarrier8616.ARTIFACTS_WRITTEN and attempt_names_8616(checkpoint, "inc-keeps-cf") == ()
    orphans = [item for item in (checkpoint / "inc-keeps-cf").iterdir() if item.is_dir()]
    assert len(orphans) == 1 and (orphans[0] / "result.json").is_file() and sweep_exit_8616(stopped) == EXIT_INCOMPLETE
    resumed = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    assert sorted(_calls_8616(checkpoint)[3:]) == ["inc-keeps-cf", "sbb16-borrow"] and sweep_exit_8616(resumed) == EXIT_SATISFIED
    assert attempt_names_8616(checkpoint, "inc-keeps-cf") == ("a0001",) and load_attempt_8616(checkpoint, "inc-keeps-cf", "a0001").manifest.case == "inc-keeps-cf"


def test_a_disk_that_fills_during_publication_stops_the_sweep_as_a_visible_resource_failure(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    checkpoint = tmp_path / "run"
    inputs = _inputs_8616(template)
    starved = BarrierInjection8616("adc16-carry", PublicationBarrier8616.BEFORE_ARTIFACTS, InjectionAction8616.ENOSPC)
    stopped = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _process_8616(tmp_path, checkpoint, template, inputs), injection={"adc16-carry": starved})
    # Nothing else starts once the disk is full: every later publication would fail the same way.
    assert _calls_8616(checkpoint) == ["adc16-carry"] and stopped.interruption is None and sweep_exit_8616(stopped) == EXIT_INCOMPLETE
    assert [(failure.case, failure.kind) for failure in stopped.failures] == [("adc16-carry", SweepFailureKind8616.RESOURCE)]
    assert "No space left on device" in stopped.failures[0].detail and attempt_names_8616(checkpoint, "adc16-carry") == ()
    failed = next(item for item in stopped.items if item.case == "adc16-carry")
    assert failed.state is InventoryState8616.PENDING and failed.detail == stopped.failures[0].detail
    assert _left_8616(stopped, f"not run: the sweep stopped after adc16-carry failed on a resource: {stopped.failures[0].detail}") == {
        "dec-keeps-cf",
        "inc-keeps-cf",
        "sbb16-borrow",
    }
    # Nothing was decided for any cell, and a later sweep with space again brings the whole inventory to a result.
    assert all(cell.state is InventoryState8616.PENDING and not cell.accepted for cell in stopped.cells)
    recovered = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    assert sweep_exit_8616(recovered) == EXIT_SATISFIED and recovered.failures == () and set(_states_8616(checkpoint).values()) == {InventoryState8616.TERMINAL}


@pytest.mark.parametrize("damage", ["corrupt", "missing"])
def test_a_corrupt_payload_or_a_missing_reference_is_named_and_its_case_runs_again(tmp_path: pathlib.Path, template: CaseReport8616, damage: str) -> None:
    checkpoint = tmp_path / "run"
    inputs = _inputs_8616(template)
    assert sweep_exit_8616(run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))) == EXIT_SATISFIED
    victim = checkpoint / "sbb16-borrow" / "a0001" / ("result.json" if damage == "corrupt" else "obligation.json")
    victim.write_text("{not json", encoding="utf-8") if damage == "corrupt" else victim.unlink()
    resumed = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    refusal = next(item for item in resumed.refusals if item[0] == "sbb16-borrow")
    assert refusal[1] is ReuseRefusal8616.CORRUPT and "sbb16-borrow/a0001" in refusal[2] and victim.name in refusal[2]
    assert _calls_8616(checkpoint)[-1] == "sbb16-borrow" and sweep_exit_8616(resumed) == EXIT_SATISFIED and resumed.timings.reused == 3
    assert attempt_names_8616(checkpoint, "sbb16-borrow") == ("a0001", "a0002")


def test_a_worker_that_left_a_damaged_payload_is_named_and_its_case_runs_again(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    checkpoint = tmp_path / "run"
    inputs = _inputs_8616(template)
    torn = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs, torn=("sbb16-borrow",)))
    # The sweep reads what a worker published back from the disk, never from the worker's own report.
    assert [(failure.case, failure.kind) for failure in torn.failures] == [("sbb16-borrow", SweepFailureKind8616.WORKER)]
    assert "the worker left a0001" in torn.failures[0].detail and "result.json" in torn.failures[0].detail and sweep_exit_8616(torn) == EXIT_INCOMPLETE
    assert attempt_names_8616(checkpoint, "sbb16-borrow") == ("a0001",) and len(_calls_8616(checkpoint)) == 4
    resumed = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    refusal = next(item for item in resumed.refusals if item[0] == "sbb16-borrow")
    assert refusal[1] is ReuseRefusal8616.CORRUPT and _calls_8616(checkpoint)[4:] == ["sbb16-borrow"] and sweep_exit_8616(resumed) == EXIT_SATISFIED
    assert attempt_names_8616(checkpoint, "sbb16-borrow") == ("a0001", "a0002")


def test_a_worker_that_fails_on_its_own_case_leaves_it_pending_and_does_not_stop_the_sweep(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    checkpoint = tmp_path / "run"
    inputs = _inputs_8616(template)
    crashed = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs, crashing=("sbb16-borrow",)))
    assert _calls_8616(checkpoint) == list(CASES_8616)  # the failure of one case is no reason to start no further worker
    assert [(failure.case, failure.kind) for failure in crashed.failures] == [("sbb16-borrow", SweepFailureKind8616.WORKER)]
    assert "worker exit 3" in crashed.failures[0].detail and "died before it published" in crashed.failures[0].detail
    left = next(item for item in crashed.items if item.case == "sbb16-borrow")
    assert left.state is InventoryState8616.PENDING and not left.accepted and left.detail == crashed.failures[0].detail
    assert {case: attempt_names_8616(checkpoint, case) for case in CASES_8616} == {**dict.fromkeys(CASES_8616[:3], ("a0001",)), "sbb16-borrow": ()}
    flags = next(cell for cell in crashed.cells if cell.cell == "flags")
    pair = next(cell for cell in crashed.cells if cell.cell == "pair")
    assert flags.state is InventoryState8616.TERMINAL and flags.accepted and pair.state is InventoryState8616.PENDING and sweep_exit_8616(crashed) == EXIT_INCOMPLETE
    # The next sweep reuses the three durable cases and runs only the one whose worker died.
    resumed = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    assert _calls_8616(checkpoint)[4:] == ["sbb16-borrow"] and (resumed.timings.executed, resumed.timings.reused) == (1, 3) and sweep_exit_8616(resumed) == EXIT_SATISFIED


def test_a_case_that_overruns_its_time_is_a_named_worker_failure(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    sleepy = CommandWorker8616(lambda case: (sys.executable, "-c", "import time; time.sleep(4)"), timeout=1)
    outcome = run_sweep_8616(tmp_path / "run", SweepInventory8616((SweepCell8616("one", ("adc16-carry",)),)), _inputs_8616(template), sleepy)
    assert [(failure.case, failure.kind) for failure in outcome.failures] == [("adc16-carry", SweepFailureKind8616.WORKER)]
    assert "worker exit None" in outcome.failures[0].detail and "case overran 1 seconds" in outcome.failures[0].detail and sweep_exit_8616(outcome) == EXIT_INCOMPLETE
    left = next(item for item in outcome.items if item.case == "adc16-carry")
    assert left.state is InventoryState8616.PENDING and left.detail == outcome.failures[0].detail and attempt_names_8616(tmp_path / "run", "adc16-carry") == ()


def test_changed_inputs_invalidate_each_case_on_its_own_and_a_shared_change_invalidates_everything(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    checkpoint = tmp_path / "run"
    run_sweep_8616(checkpoint, INVENTORY_8616, _inputs_8616(template), _publisher_8616(tmp_path, checkpoint, template, _inputs_8616(template)))
    # One fixture changed: its case alone is stale, by the digest that changed.
    one = _inputs_8616(template, fixtures={"inc-keeps-cf": "2"})
    moved = run_sweep_8616(checkpoint, INVENTORY_8616, one, _publisher_8616(tmp_path, checkpoint, template, one))
    assert _calls_8616(checkpoint)[4:] == ["inc-keeps-cf"] and [item[:2] for item in moved.refusals] == [("inc-keeps-cf", ReuseRefusal8616.STALE_DIGEST)]
    assert moved.refusals[0][2] == "inc-keeps-cf/a0001: changed inputs fixture:inc-keeps-cf"
    # The loaded code every case shares changed: nothing can be shown to be independent of it.
    shared = _inputs_8616(template, code="d")
    swept = run_sweep_8616(checkpoint, INVENTORY_8616, shared, _publisher_8616(tmp_path, checkpoint, template, shared))
    assert sorted(_calls_8616(checkpoint)[5:]) == sorted(CASES_8616) and all("dependency:code" in item[2] for item in swept.refusals)
    # A changed premise invalidates the obligations it supports; the old witness still runs as a regression.
    premise = _inputs_8616(template, code="d", premises={"adc16-carry": "0" * 64})  # only the premise differs from what stands
    swept = run_sweep_8616(checkpoint, INVENTORY_8616, premise, _publisher_8616(tmp_path, checkpoint, template, premise))
    refusal = next(item for item in swept.refusals if item[0] == "adc16-carry")
    assert refusal[1] is ReuseRefusal8616.CHANGED_PREMISE and _calls_8616(checkpoint)[9:] == ["adc16-carry"]
    latest = attempt_names_8616(checkpoint, "adc16-carry")[-1]
    regression = run_case("adc16-carry", stage="widening", mode="regression", prior=regression_prior_8616(checkpoint, "adc16-carry"))
    assert regression.decisions[0] == f"regression:{latest}:counterexample:dx" and regression.decisions[1] == "witness:registers:counterexample:dx"


def test_a_failed_case_is_preserved_on_resume_and_runs_again_only_on_a_selected_retry(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    checkpoint = tmp_path / "run"
    inputs = _inputs_8616(template)
    first = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs, failing=("inc-keeps-cf",)))
    flags = next(cell for cell in first.cells if cell.cell == "flags")
    assert sweep_exit_8616(first) == EXIT_INVALID and flags.state is InventoryState8616.TERMINAL and not flags.accepted and first.failures == ()
    preserved = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    assert len(_calls_8616(checkpoint)) == 4 and preserved.timings.reused == 4 and sweep_exit_8616(preserved) == EXIT_INVALID
    retried = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs), mode=SweepMode8616.RETRY_FAILED)
    assert _calls_8616(checkpoint)[4:] == ["inc-keeps-cf"] and sweep_exit_8616(retried) == EXIT_SATISFIED
    # A fresh run keeps the checkpoint directory and reuses nothing; reuse alone can also be switched off.
    fresh = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs), mode=SweepMode8616.FRESH)
    assert sorted(_calls_8616(checkpoint)[5:]) == sorted(CASES_8616) and fresh.timings.reused == 0 and {item[1] for item in fresh.refusals} == {ReuseRefusal8616.DISABLED}
    rolled = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs), reuse=False)
    assert len(_calls_8616(checkpoint)) == 13 and rolled.mode is SweepMode8616.RESUME and len(attempt_names_8616(checkpoint, "adc16-carry")) == 3


def test_a_second_coordinator_leaves_one_loadable_record_per_attempt(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    checkpoint = tmp_path / "run"
    inputs = _inputs_8616(template)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(run_sweep_8616, checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs), workers=2) for _coordinator in range(2)]
        outcomes = [future.result() for future in futures]
    assert all(sweep_exit_8616(outcome) == EXIT_SATISFIED and outcome.failures == () for outcome in outcomes)
    names = [name for case in CASES_8616 for name in attempt_names_8616(checkpoint, case)]
    # An identifier is never shared: a taken one is refused by the owner, whichever coordinator asked for it.
    assert names.count("a0001") == 4 and set(CASES_8616) == set(_states_8616(checkpoint))
    assert set(_states_8616(checkpoint).values()) == {InventoryState8616.TERMINAL}
    for case in CASES_8616:
        assert attempt_names_8616(checkpoint, case)
        for name in attempt_names_8616(checkpoint, case):
            assert load_attempt_8616(checkpoint, case, name).manifest.case == case
    assert all(outcome.cells == outcomes[0].cells for outcome in outcomes)  # both coordinators report the same cells


@pytest.mark.parametrize("workers", [1, 2, 4])
def test_case_identities_and_verdicts_do_not_depend_on_the_worker_count(tmp_path: pathlib.Path, template: CaseReport8616, workers: int) -> None:
    checkpoint = tmp_path / f"w{workers}"
    inputs = _inputs_8616(template)
    swept = run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs), workers=workers)
    assert sweep_exit_8616(swept) == EXIT_SATISFIED and swept.timings.workers == workers and swept.timings.first_durable_ms is not None
    assert {case: attempt_names_8616(checkpoint, case) for case in CASES_8616} == dict.fromkeys(CASES_8616, ("a0001",))
    assert all(item.attempt == "a0001" and item.accepted and item.exit_code == EXIT_SATISFIED for item in swept.items)
    wire = sweep_json_8616(swept)
    assert isinstance(wire["cells"], list)
    assert wire["inventory"] == INVENTORY_8616.digest() and [cell["cell"] for cell in wire["cells"]] == ["pair", "flags", "extra"]
    assert sweep_text_8616(swept)[0] == f"sweep: mode=resume executed=4 reused=0 workers={workers}" and swept.timings.artifact_bytes > 0


def test_a_changed_inventory_recomputes_the_affected_scope_only(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    checkpoint = tmp_path / "run"
    inputs = _inputs_8616(template)
    run_sweep_8616(checkpoint, INVENTORY_8616, inputs, _publisher_8616(tmp_path, checkpoint, template, inputs))
    with pytest.raises(ValueError, match="distinct cells and a case in one cell only"):
        SweepInventory8616((SweepCell8616("pair", ("adc16-carry",)), SweepCell8616("again", ("adc16-carry",))))
    # A case the inventory adds runs; the cases it kept are reused by their own digests.
    wider = SweepInputs8616({**inputs.cases, "al-ah-lanes": dataclasses.replace(inputs.cases["adc16-carry"], digests=(("fixture:al-ah-lanes", "0" * 64),))})
    added = SweepInventory8616((*INVENTORY_8616.cells, SweepCell8616("lanes", ("al-ah-lanes",))))
    assert added.digest() != INVENTORY_8616.digest() and set(_inputs_8616(template).cases) == set(CASES_8616)
    swept = run_sweep_8616(checkpoint, added, wider, _publisher_8616(tmp_path, checkpoint, template, wider))
    assert swept.refusals == (("al-ah-lanes", ReuseRefusal8616.NO_ATTEMPT, "nothing durable was published for this case"),)
    assert swept.timings.reused == 4 and _calls_8616(checkpoint)[4:] == ["al-ah-lanes"] and sweep_exit_8616(swept) == EXIT_SATISFIED
    # A case the inventory no longer names stays on disk and leaves the report.
    reduced = SweepInventory8616(INVENTORY_8616.cells[:2])
    swept = run_sweep_8616(checkpoint, reduced, wider, _publisher_8616(tmp_path, checkpoint, template, wider))
    assert [item.case for item in swept.items] == ["adc16-carry", "inc-keeps-cf", "sbb16-borrow"] and swept.timings.reused == 3 and len(_calls_8616(checkpoint)) == 5
    assert attempt_names_8616(checkpoint, "dec-keeps-cf") == ("a0001",)


@pytest.mark.parametrize("text", ["adc16-carry", "adc16-carry:", ":before_artifacts", "adc16-carry:before_artifacts:", "adc16-carry:no_such_point", "adc16-carry:before_artifacts:erase"])
def test_a_malformed_barrier_injection_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="barrier injection"):
        BarrierInjection8616.parse(text)


def test_a_barrier_injection_names_its_case_point_and_action_and_never_another_case() -> None:
    plain = BarrierInjection8616.parse("adc16-carry:before_artifacts")
    full = BarrierInjection8616.parse("adc16-carry:record_durable:enospc")
    assert (plain.barrier, plain.action, plain.specification()) == (PublicationBarrier8616.BEFORE_ARTIFACTS, InjectionAction8616.EXIT, "adc16-carry:before_artifacts")
    assert (full.barrier, full.action, full.specification()) == (PublicationBarrier8616.RECORD_DURABLE, InjectionAction8616.ENOSPC, "adc16-carry:record_durable:enospc")
    assert BarrierInjection8616.parse(full.specification()) == full
    # A specification handed to the worker of another case is refused: acting on it or ignoring it would both hide a misplaced injection.
    with pytest.raises(ValueError, match="handed to the worker of sbb16-borrow"):
        barrier_hook_8616(plain.specification(), "sbb16-borrow")
    no_space = barrier_hook_8616(full.specification(), "adc16-carry")
    assert no_space is not None
    no_space(PublicationBarrier8616.BEFORE_ARTIFACTS)  # an earlier point passes
    with pytest.raises(OSError, match="No space left on device"):
        no_space(PublicationBarrier8616.RECORD_DURABLE)


def test_the_command_line_sweeps_real_cases_in_fresh_interpreters_and_resumes_them(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    from tools.dev.semantic_replay import __main__ as operator

    output = tmp_path / "sweep"
    command = ["sweep", "--output", str(output), "--cell", "pair=adc16-carry,sbb16-borrow", "--cell", "?flags=inc-keeps-cf"]
    assert operator.main([*command, "--workers", "2"]) == EXIT_SATISFIED
    capsys.readouterr()
    report = json.loads((output / "sweep.json").read_text(encoding="utf-8"))
    assert report["schema"] == "semantic-replay.sweep/1" and [cell["cell"] for cell in report["cells"]] == ["pair", "flags"]
    assert report["interrupted"] is None and report["failures"] == [] and report["timings"]["executed"] == 3 and report["timings"]["reused"] == 0
    assert report["timings"]["workers"] == 2 and report["timings"]["artifact_bytes"] > 0 and report["timings"]["first_durable_ms"] is not None
    assert {item["case"]: item["attempt"] for item in report["cases"]} == dict.fromkeys(["adc16-carry", "inc-keeps-cf", "sbb16-borrow"], "a0001")
    # A second sweep verifies the three durable attempts against the current code, fixtures and premises and starts no worker.
    assert operator.main(command) == EXIT_SATISFIED
    capsys.readouterr()
    report = json.loads((output / "sweep.json").read_text(encoding="utf-8"))
    assert (report["timings"]["executed"], report["timings"]["reused"]) == (0, 3) and report["timings"]["verify_ms"] > 0
    # A barrier injected into a fresh sweep ends it before that case is published; the record that stood is still the latest.
    assert operator.main([*command, "--mode", "fresh", "--inject", "adc16-carry:before_artifacts"]) == EXIT_INCOMPLETE
    assert "interrupted: adc16-carry at before_artifacts" in capsys.readouterr().out
    report = json.loads((output / "sweep.json").read_text(encoding="utf-8"))
    assert report["interrupted"] == {"case": "adc16-carry", "barrier": "before_artifacts"} and report["mode"] == "fresh"
    assert attempt_names_8616(output, "adc16-carry") == ("a0001",)
    # Resuming reuses what stands and brings the rest to a result.
    assert operator.main(command) == EXIT_SATISFIED
    capsys.readouterr()


def test_removed_dependency_invalidates_only_its_case(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    run = tmp_path / "resume"
    current = _inputs_8616(template)
    case = CASES_8616[0]
    inputs = current.cases[case]
    reduced = dataclasses.replace(inputs, digests=(*inputs.digests, ("reduced-region", "a" * 64)))
    prior = SweepInputs8616({**current.cases, case: reduced})
    run_sweep_8616(run, INVENTORY_8616, prior, _publisher_8616(tmp_path, run, template, prior))
    resumed = run_sweep_8616(run, INVENTORY_8616, current, _publisher_8616(tmp_path, run, template, current))
    assert [item[:2] for item in resumed.refusals] == [(case, ReuseRefusal8616.STALE_DIGEST)]
    assert resumed.timings.executed == 1


def test_changed_check_options_force_fresh_work(tmp_path: pathlib.Path) -> None:
    from tools.dev.semantic_replay import __main__ as operator
    from tools.dev.semantic_replay.sweep import reusable_attempt_8616, sweep_inputs_8616

    output = tmp_path / "resume"
    case = "adc16-carry"
    assert operator.main(["check", "--output", str(output), "--case", case, "--timeout-ms", "6000"]) == EXIT_SATISFIED
    defaults = sweep_inputs_8616([case]).cases[case]
    assert not reusable_attempt_8616(output, case, defaults).reused
    same = sweep_inputs_8616([case], timeout_ms=6000).cases[case]
    assert reusable_attempt_8616(output, case, same).reused
    changed = sweep_inputs_8616([case], timeout_ms=6000, stage="alias").cases[case]
    assert not reusable_attempt_8616(output, case, changed).reused
