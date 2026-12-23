"""Run a frozen inventory over worker processes and resume it without accepting stale work.

Layer: Tooling/development harness.
Responsibility: freeze the cells and cases of one sweep with a digest; run
what is pending, each case in a fresh worker process that publishes through
the existing attempt owner; and decide on a later run, attempt by attempt,
whether durable work still stands. Work is reused only when its recorded
input digests and its premises equal the current ones and its artifacts load;
a changed dependency invalidates each input on its own, and anything that
cannot be verified runs again. A case runs in its own process because the
solver state of one case must not be shared with another. A barrier a sweep
hands to a worker through the environment is fired at every publication point
of that worker, so an interruption can be placed exactly. Scheduling, the
reuse of case results and proof reuse are separate switches: a fresh run
keeps the checkpoint directory, and reuse can be switched off on its own. The
outcome records what ran, what was reused, what was interrupted and what it
cost.
"""

from __future__ import annotations

import collections
import concurrent.futures
import dataclasses
import errno
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from .bundle import (
    AttemptBundle8616,
    AttemptKind8616,
    BundleError8616,
    InventoryState8616,
    PremiseRecord8616,
    PublicationBarrier8616,
    attempt_names_8616,
    load_attempt_8616,
    write_progress_8616,
)
from .exit_codes import EXIT_DIFFERENCE, EXIT_INCOMPLETE, EXIT_INVALID, EXIT_RESOURCE, EXIT_SATISFIED

__all__ = [
    "BARRIER_VARIABLE_8616",
    "INTERRUPTED_EXIT_8616",
    "BarrierInjection8616",
    "CaseInputs8616",
    "CellOutcome8616",
    "CommandWorker8616",
    "InjectionAction8616",
    "ReuseDecision8616",
    "ReuseRefusal8616",
    "SelectedAttempt8616",
    "SweepCell8616",
    "SweepFailure8616",
    "SweepFailureKind8616",
    "SweepInputs8616",
    "SweepInterruption8616",
    "SweepInventory8616",
    "SweepItem8616",
    "SweepMode8616",
    "SweepOutcome8616",
    "SweepTimings8616",
    "SweepWorker8616",
    "SweepWorkerExit8616",
    "SweepWorkerFailure8616",
    "barrier_hook_8616",
    "canonical_results_8616",
    "check_inputs_8616",
    "code_digest_8616",
    "current_premise_digest_8616",
    "harness_worker_8616",
    "inventory_from_json_8616",
    "inventory_to_json_8616",
    "premise_digest_8616",
    "reusable_attempt_8616",
    "run_sweep_8616",
    "sweep_exit_8616",
    "sweep_inputs_8616",
    "sweep_json_8616",
    "sweep_text_8616",
]

#: Exit status of a worker process that died at the publication barrier a sweep injected.
INTERRUPTED_EXIT_8616: int = 7
#: Environment variable through which a sweep hands a worker process the barrier it must inject, as ``<case>:<point>[:exit|enospc]``.
BARRIER_VARIABLE_8616: str = "INERTIA_SEMANTIC_REPLAY_PUBLISH_BARRIER"
#: Attempt kinds that only observe an earlier attempt: they never decide a case.
_FINAL_KINDS_8616: frozenset[AttemptKind8616] = frozenset({AttemptKind8616.CHECK, AttemptKind8616.REDUCE})


class SweepMode8616(StrEnum):
    """How a sweep treats the durable work it finds in its checkpoint directory."""

    RESUME = "resume"
    RETRY_FAILED = "retry-failed"
    FRESH = "fresh"


class ReuseRefusal8616(StrEnum):
    """Typed reason why durable work is not reused."""

    NONE = "none"
    NO_ATTEMPT = "no_attempt"
    CORRUPT = "corrupt_artifact"
    STALE_DIGEST = "stale_digest"
    CHANGED_PREMISE = "changed_premise"
    FAILED = "failed"
    DISABLED = "disabled"


class SweepFailureKind8616(StrEnum):
    """Typed reason why a case could not be brought to a terminal state."""

    RESOURCE = "resource"
    WORKER = "worker"


@dataclass(frozen=True)
class SweepCell8616:
    """One cell of a frozen inventory: the cases it needs and whether the sweep requires it."""

    cell: str
    cases: tuple[str, ...]
    required: bool = True


@dataclass(frozen=True)
class SweepInventory8616:
    """The frozen inventory of one sweep: its cells and the digest that identifies it."""

    cells: tuple[SweepCell8616, ...]

    def __post_init__(self) -> None:
        """Refuse an inventory whose cells or cases do not form one unambiguous selection."""
        cells = [cell.cell for cell in self.cells]
        cases = [case for cell in self.cells for case in cell.cases]
        if not cells or len(set(cells)) != len(cells) or len(set(cases)) != len(cases):
            raise ValueError("an inventory needs distinct cells and a case in one cell only")

    def cases(self) -> tuple[str, ...]:
        """Return every case of the inventory in a stable order."""
        return tuple(sorted({case for cell in self.cells for case in cell.cases}))

    def digest(self) -> str:
        """Return the digest of the membership: a changed case, cell or requirement is another inventory."""
        return hashlib.sha256(json.dumps(dataclasses.astuple(self)).encode()).hexdigest()


@dataclass(frozen=True)
class CaseInputs8616:
    """What one case depends on: its named input digests and the digest of the premises of its obligations."""

    digests: tuple[tuple[str, str], ...]
    premise: str


@dataclass(frozen=True)
class SweepInputs8616:
    """The inputs of every case of one inventory."""

    cases: Mapping[str, CaseInputs8616]


@dataclass(frozen=True)
class ReuseDecision8616:
    """Whether the durable work of one case stands, and otherwise why it does not."""

    reused: bool
    attempt: str | None
    refusal: ReuseRefusal8616
    detail: str
    accepted: bool = False
    exit_code: int | None = None


@dataclass(frozen=True)
class SweepItem8616:
    """What one sweep did with one case."""

    case: str
    state: InventoryState8616
    attempt: str | None
    reused: bool
    accepted: bool
    exit_code: int | None
    milliseconds: float
    detail: str = ""


@dataclass(frozen=True)
class SweepWorkerExit8616:
    """How one worker process ended."""

    returncode: int | None
    stdout: str
    stderr: str
    milliseconds: float


class SweepWorker8616(Protocol):
    """One worker: run one case, told which publication barrier to inject.

    The harness runs each case in a fresh interpreter of its own. The
    injection is the text form of a barrier, handed to the process through
    its environment; ``None`` injects nothing.
    """

    def __call__(self, case: str, injection: str | None) -> SweepWorkerExit8616:
        """Run one case and return how its process ended."""
        ...


def _stream_8616(stream: str | bytes | None) -> str:
    """Return one captured stream as text; the streams an overrun leaves behind are decoded."""
    return "" if stream is None else stream.decode(errors="replace") if isinstance(stream, bytes) else stream


class CommandWorker8616:
    """Run one case as a fresh process of a fixed command, with the barrier specification in its environment."""

    def __init__(self, command: Callable[[str], Sequence[str]], *, timeout: int = 900) -> None:
        """Bind the command of one case and the seconds a case may take."""
        self.command = command
        self.timeout = timeout

    def __call__(self, case: str, injection: str | None) -> SweepWorkerExit8616:
        """Run the command of one case once and keep its streams; a case that overruns its time is reported as such."""
        environment = dict(os.environ)
        environment.pop(BARRIER_VARIABLE_8616, None)
        if injection is not None:
            environment[BARRIER_VARIABLE_8616] = injection
        started = time.perf_counter()
        try:
            done = subprocess.run(
                self.command(case), env=environment, capture_output=True, text=True, check=False, timeout=self.timeout
            )
        except subprocess.TimeoutExpired as error:
            overrun = f"\ncase overran {self.timeout} seconds"
            return SweepWorkerExit8616(
                None,
                _stream_8616(error.stdout),
                _stream_8616(error.stderr) + overrun,
                (time.perf_counter() - started) * 1000.0,
            )
        return SweepWorkerExit8616(done.returncode, done.stdout, done.stderr, (time.perf_counter() - started) * 1000.0)


def harness_worker_8616(
    output: pathlib.Path, *, stage: str = "widening", timeout_ms: int = 5000, mode: str = "focused", timeout: int = 900
) -> CommandWorker8616:
    """Return the worker that runs each case through the harness command line in a fresh interpreter."""
    return CommandWorker8616(
        lambda case: (
            sys.executable,
            "-m",
            "tools.dev.semantic_replay",
            "check",
            "--case",
            case,
            "--stage",
            stage,
            "--timeout-ms",
            str(timeout_ms),
            "--mode",
            mode,
            "--output",
            str(output),
        ),
        timeout=timeout,
    )


class InjectionAction8616(StrEnum):
    """What the worker process of an injected case does when it reaches the publication barrier."""

    EXIT = "exit"
    ENOSPC = "enospc"


@dataclass(frozen=True)
class BarrierInjection8616:
    """One publication barrier a test places in the worker process of one case.

    The text form is ``<case>:<point>[:exit|enospc]``: at that point the
    process dies with the interruption exit status, or its publication fails
    for lack of space instead. It is the only form that crosses the process
    boundary, through the worker environment.
    """

    case: str
    barrier: PublicationBarrier8616
    action: InjectionAction8616 = InjectionAction8616.EXIT

    @classmethod
    def parse(cls, text: str) -> BarrierInjection8616:
        """Read one ``<case>:<point>[:exit|enospc]`` specification; an unknown part is refused, never ignored."""
        case, separator, rest = text.partition(":")
        point, action_separator, action = rest.partition(":")
        if not separator or not case or not point or (action_separator and not action):
            raise ValueError(f"a barrier injection is written case:point[:exit|enospc]: {text!r}")
        try:
            return cls(
                case, PublicationBarrier8616(point), InjectionAction8616(action or InjectionAction8616.EXIT.value)
            )
        except ValueError as error:
            raise ValueError(f"unknown point or action in the barrier injection {text!r}: {error}") from error

    def specification(self) -> str:
        """Return the text a worker process reads from its environment."""
        suffix = "" if self.action is InjectionAction8616.EXIT else f":{self.action.value}"
        return f"{self.case}:{self.barrier.value}{suffix}"


def barrier_hook_8616(specification: str, case: str) -> Callable[[PublicationBarrier8616], None] | None:
    """Return the hook one worker process installs from the specification a sweep handed it.

    No specification means no hook. A specification that names another case
    is refused: acting on it, or ignoring it, would both hide a misplaced injection.
    """
    injection = BarrierInjection8616.parse(specification)
    if injection.case != case:
        raise ValueError(f"the barrier injection {specification!r} was handed to the worker of {case}")
    if injection.action is InjectionAction8616.ENOSPC:

        def no_space(reached: PublicationBarrier8616) -> None:
            """Fail the publication for lack of space once the named point is reached."""
            if reached is injection.barrier:
                raise OSError(errno.ENOSPC, "No space left on device")

        return no_space

    def die(reached: PublicationBarrier8616) -> None:
        """End the process with the interruption exit status once the named point is reached."""
        if reached is injection.barrier:
            os._exit(INTERRUPTED_EXIT_8616)

    return die


class SweepInterruption8616(RuntimeError):
    """One injected interruption at a publication barrier."""

    def __init__(self, case: str, barrier: PublicationBarrier8616) -> None:
        """Keep the case and the publication point of one interruption."""
        super().__init__(f"{case}: interrupted at {barrier.value}")
        self.case = case
        self.barrier = barrier


class SweepWorkerFailure8616(RuntimeError):
    """One worker that could not finish its case, with what its process reported."""

    def __init__(self, case: str, detail: str, *, resource: bool = False) -> None:
        """Keep the case, the worker's report and whether the cause was a resource."""
        super().__init__(f"{case}: {detail}")
        self.case = case
        self.detail = detail
        self.resource = resource


@dataclass(frozen=True)
class SweepFailure8616:
    """One case a sweep could not finish, with its typed cause."""

    case: str
    kind: SweepFailureKind8616
    detail: str


@dataclass(frozen=True)
class SweepTimings8616:
    """What one sweep cost and what it did."""

    milliseconds: float
    verify_ms: float
    first_durable_ms: float | None
    executed: int
    reused: int
    workers: int
    artifact_bytes: int


@dataclass(frozen=True)
class CellOutcome8616:
    """The state of one cell after a sweep."""

    cell: str
    required: bool
    state: InventoryState8616
    accepted: bool


@dataclass(frozen=True)
class SweepOutcome8616:
    """The typed outcome of one sweep over a frozen inventory."""

    inventory: SweepInventory8616
    mode: SweepMode8616
    items: tuple[SweepItem8616, ...]
    cells: tuple[CellOutcome8616, ...]
    interruption: SweepInterruption8616 | None
    failures: tuple[SweepFailure8616, ...]
    #: Why each case the sweep did not reuse ran again, as decided before anything ran.
    refusals: tuple[tuple[str, ReuseRefusal8616, str], ...]
    timings: SweepTimings8616


def _digest_8616(text: str) -> str:
    """Return the digest of one text."""
    return hashlib.sha256(text.encode()).hexdigest()


def premise_digest_8616(groups: Sequence[Sequence[PremiseRecord8616]]) -> str:
    """Return the digest of the premises of a set of obligations; a changed premise is another digest."""
    unique = sorted(
        {(premise.name, premise.kind, premise.provenance, premise.width) for group in groups for premise in group},
        key=repr,
    )
    return _digest_8616(json.dumps(unique, default=repr))


def code_digest_8616() -> str:
    """Return the digest of the loaded harness and symbolic owner sources every case shares.

    A change in one of them cannot be shown to leave any case unaffected.
    """
    import z3

    package = pathlib.Path(__file__).resolve().parent
    sources = sorted(package.glob("*.py")) + sorted((package / "capture_site").glob("*.py"))
    sources += sorted((package.parents[2] / "inertia" / "validation").glob("symbolic_*.py"))
    digest = hashlib.sha256(z3.get_full_version().encode())
    for source in sources:
        digest.update(source.name.encode())
        digest.update(source.read_bytes())
    return digest.hexdigest()


def current_premise_digest_8616(case: str) -> str:
    """Return the digest of the premises the obligations of one case have now, encoding the case but deciding nothing."""
    from .check import case_pair_8616, premises_8616

    _source, _mutant, views, _lost, contract = case_pair_8616(case)
    return premise_digest_8616([premises_8616(views, contract)])


def check_inputs_8616(
    case: str, fixture_digest: str, code: str, *, stage: str, mode: str, timeout_ms: int,
) -> tuple[tuple[str, str], ...]:
    """Bind a check to the same dependencies at publication and resume."""
    from .baseline import linked_inputs_8616

    options = json.dumps([stage, mode, timeout_ms], separators=(",", ":"))
    return (
        ("dependency:harness", code),
        ("dependency:options", _digest_8616(options)),
        (f"fixture:{case}", fixture_digest),
        *linked_inputs_8616(case),
    )


def sweep_inputs_8616(
    cases: Sequence[str], *, fixture_digests: Mapping[str, str] | None = None, code: str | None = None,
    stage: str = "widening", timeout_ms: int = 5000, mode: str = "focused",
) -> SweepInputs8616:
    """Return the current inputs of each named case: the shared code, its fixture digest and what it links to."""
    from .check import fixture_bytes_8616

    shared = code_digest_8616() if code is None else code
    return SweepInputs8616(
        {
            case: CaseInputs8616(
                check_inputs_8616(
                    case, (fixture_digests or {}).get(case, hashlib.sha256(fixture_bytes_8616(case)).hexdigest()),
                    shared, stage=stage, mode=mode, timeout_ms=timeout_ms,
                ),
                current_premise_digest_8616(case),
            )
            for case in cases
        }
    )


@dataclass(frozen=True)
class SelectedAttempt8616:
    """The latest final attempt of one case, or the first one on the way that does not load."""

    bundle: AttemptBundle8616 | None = None
    corrupt: tuple[str, str] | None = None


def _selected_8616(run: pathlib.Path, case: str) -> SelectedAttempt8616:
    """Return the latest final attempt of one case that loads, or name the first corrupt one.

    Staging directories an interrupted publication left are orphans: they hold
    artifacts but no record in place, so they are ignored and the case runs again.
    """
    for attempt in reversed(attempt_names_8616(run, case)):
        try:
            bundle = load_attempt_8616(run, case, attempt)
        except BundleError8616 as error:
            return SelectedAttempt8616(corrupt=(attempt, str(error)))
        if bundle.manifest.kind in _FINAL_KINDS_8616:
            return SelectedAttempt8616(bundle=bundle)
    return SelectedAttempt8616()


def reusable_attempt_8616(
    run: pathlib.Path,
    case: str,
    inputs: CaseInputs8616,
    *,
    mode: SweepMode8616 = SweepMode8616.RESUME,
    reuse: bool = True,
) -> ReuseDecision8616:
    """Decide whether the durable work of one case stands.

    An attempt stands when its recorded digests equal the current inputs of the
    case, its premises are the current ones and, in a retry of failed cases,
    it was accepted. Otherwise the typed refusal names what changed.
    """
    if mode is SweepMode8616.FRESH or not reuse:
        return ReuseDecision8616(False, None, ReuseRefusal8616.DISABLED, "the sweep reuses no durable work")
    selected = _selected_8616(run, case)
    if selected.corrupt is not None:
        attempt, diagnostic = selected.corrupt
        return ReuseDecision8616(False, attempt, ReuseRefusal8616.CORRUPT, f"{case}/{attempt}: {diagnostic}")
    bundle = selected.bundle
    if bundle is None:
        return ReuseDecision8616(
            False, None, ReuseRefusal8616.NO_ATTEMPT, "nothing durable was published for this case"
        )
    recorded = dict(bundle.manifest.input_digests)
    expected = dict(inputs.digests)
    stale = sorted(name for name in recorded.keys() | expected.keys() if recorded.get(name) != expected.get(name))
    attempt = bundle.manifest.attempt
    accepted = bool(bundle.result.controls_satisfied)
    code = int(bundle.result.acceptance_exit)
    if stale:
        return ReuseDecision8616(
            False,
            attempt,
            ReuseRefusal8616.STALE_DIGEST,
            f"{case}/{attempt}: changed inputs {', '.join(stale)}",
            accepted,
            code,
        )
    if (
        bundle.obligations is not None
        and premise_digest_8616([item.premises for item in bundle.obligations]) != inputs.premise
    ):
        return ReuseDecision8616(
            False,
            attempt,
            ReuseRefusal8616.CHANGED_PREMISE,
            f"{case}/{attempt}: the premises of its obligations changed",
            accepted,
            code,
        )
    if mode is SweepMode8616.RETRY_FAILED and not accepted:
        return ReuseDecision8616(
            False,
            attempt,
            ReuseRefusal8616.FAILED,
            f"{case}/{attempt}: a failed case is run again on a selected retry",
            accepted,
            code,
        )
    return ReuseDecision8616(True, attempt, ReuseRefusal8616.NONE, "", accepted, code)


def _artifact_bytes_8616(run: pathlib.Path) -> int:
    """Return the size of every published artifact under one checkpoint directory."""
    return sum(
        item.stat().st_size
        for item in run.rglob("*")
        if item.is_file() and not any(part.startswith(".") for part in item.relative_to(run).parts)
    )


def _cell_state_8616(cell: SweepCell8616, items: Mapping[str, SweepItem8616]) -> CellOutcome8616:
    """Fold the cases of one cell into its state: accepted only when every case of it was accepted."""
    wanted = [items[case] for case in cell.cases]
    if any(item.state is not InventoryState8616.TERMINAL for item in wanted):
        return CellOutcome8616(cell.cell, cell.required, InventoryState8616.PENDING, False)
    return CellOutcome8616(cell.cell, cell.required, InventoryState8616.TERMINAL, all(item.accepted for item in wanted))


def _execute_8616(
    output: pathlib.Path,
    case: str,
    inputs: CaseInputs8616,
    worker: SweepWorker8616,
    *,
    mode: SweepMode8616,
    reuse: bool,
    injection: BarrierInjection8616 | None,
) -> SweepItem8616:
    """Run one case in its worker and read what it published.

    The case is decided again just before it runs, so a case another
    coordinator finished in between is not run twice. What the worker
    published is read back from the checkpoint directory, never taken from
    its own report.
    """
    again = reusable_attempt_8616(output, case, inputs, mode=mode, reuse=reuse)
    if again.reused:
        return SweepItem8616(
            case,
            InventoryState8616.TERMINAL,
            again.attempt,
            True,
            again.accepted,
            again.exit_code,
            0.0,
            "reused before running",
        )
    ended = worker(case, None if injection is None else injection.specification())
    if ended.returncode == INTERRUPTED_EXIT_8616 and injection is not None:
        raise SweepInterruption8616(case, injection.barrier)
    selected = _selected_8616(output, case)
    if selected.corrupt is not None:
        raise SweepWorkerFailure8616(case, f"the worker left {selected.corrupt[0]}: {selected.corrupt[1]}")
    if selected.bundle is None or selected.bundle.manifest.attempt == again.attempt:
        report = (ended.stderr or ended.stdout).strip()[-600:]
        raise SweepWorkerFailure8616(
            case, f"worker exit {ended.returncode}: {report}", resource=ended.returncode == EXIT_RESOURCE
        )
    bundle = selected.bundle
    return SweepItem8616(
        case,
        InventoryState8616.TERMINAL,
        bundle.manifest.attempt,
        False,
        bool(bundle.result.controls_satisfied),
        int(bundle.result.acceptance_exit),
        ended.milliseconds,
        "ran",
    )


@dataclass()
class _Progress8616:
    """What a running sweep has settled: an item, a typed failure or an interruption for each finished case."""

    items: dict[str, SweepItem8616]
    failures: list[SweepFailure8616] = dataclasses.field(default_factory=list)
    first: float | None = None
    interruption: SweepInterruption8616 | None = None

    def settle(
        self, case: str, moment: float, result: SweepItem8616 | SweepInterruption8616 | SweepWorkerFailure8616
    ) -> None:
        """Record how one case ended; the first item that ended well marks the first durable result."""
        if isinstance(result, SweepItem8616):
            self.items[case] = result
            self.first = moment if self.first is None else self.first
        elif isinstance(result, SweepInterruption8616):
            self.interruption = result
        else:
            kind = SweepFailureKind8616.RESOURCE if result.resource else SweepFailureKind8616.WORKER
            self.failures.append(SweepFailure8616(case, kind, result.detail))

    @property
    def stopped(self) -> str | None:
        """Return why the sweep starts no further case, or ``None`` while it still schedules.

        An interruption ends the run it belongs to, and a resource failure
        would fail every later publication the same way: neither is a reason
        to start more workers. A worker that failed on its own case is.
        """
        if self.interruption is not None:
            return f"not run: the sweep stopped after {self.interruption.case} was interrupted at {self.interruption.barrier.value}"
        starved = next((failure for failure in self.failures if failure.kind is SweepFailureKind8616.RESOURCE), None)
        return (
            None
            if starved is None
            else f"not run: the sweep stopped after {starved.case} failed on a resource: {starved.detail}"
        )


def _planned_8616(
    output: pathlib.Path,
    inventory: SweepInventory8616,
    inputs: SweepInputs8616,
    mode: SweepMode8616,
    reuse: bool,
) -> tuple[dict[str, SweepItem8616], list[str], dict[str, ReuseDecision8616]]:
    """Decide every case on its own: the durable work that stands is kept, the rest is pending."""
    items: dict[str, SweepItem8616] = {}
    pending: list[str] = []
    decisions: dict[str, ReuseDecision8616] = {}
    for case in inventory.cases():
        decision = reusable_attempt_8616(output, case, inputs.cases[case], mode=mode, reuse=reuse)
        decisions[case] = decision
        if decision.reused:
            items[case] = SweepItem8616(
                case,
                InventoryState8616.TERMINAL,
                decision.attempt,
                True,
                decision.accepted,
                decision.exit_code,
                0.0,
                "reused",
            )
        else:
            pending.append(case)
    return items, pending, decisions


def _unresolved_8616(progress: _Progress8616, case: str) -> str:
    """Return why one case the sweep did not settle has no result: its interruption, its failure, the stop or nothing."""
    if progress.interruption is not None and progress.interruption.case == case:
        return f"interrupted at {progress.interruption.barrier.value}"
    failure = next((item.detail for item in progress.failures if item.case == case), None)
    return failure or progress.stopped or "not run"


def _unfinished_8616(inventory: SweepInventory8616, items: dict[str, SweepItem8616], progress: _Progress8616) -> None:
    """Give every case the sweep did not settle its pending item, naming its interruption, its failure or the stop that left it unrun."""
    for case in inventory.cases():
        if case not in items:
            items[case] = SweepItem8616(
                case, InventoryState8616.PENDING, None, False, False, None, 0.0, _unresolved_8616(progress, case)
            )


def _settle_8616(
    progress: _Progress8616, case: str, future: concurrent.futures.Future[SweepItem8616], moment: float
) -> None:
    """Record how the case of one finished future ended; the two typed outcomes a worker can raise are its result."""
    try:
        settled: SweepItem8616 | SweepInterruption8616 | SweepWorkerFailure8616 = future.result()
    except (SweepInterruption8616, SweepWorkerFailure8616) as error:
        settled = error
    progress.settle(case, moment, settled)


def _run_8616(
    pool: concurrent.futures.ThreadPoolExecutor,
    output: pathlib.Path,
    pending: Sequence[str],
    inputs: SweepInputs8616,
    worker: SweepWorker8616,
    *,
    workers: int,
    mode: SweepMode8616,
    reuse: bool,
    injection: Mapping[str, BarrierInjection8616] | None,
    progress: _Progress8616,
    started: float,
    inventory: SweepInventory8616,
) -> None:
    """Keep at most one case per worker in flight until the pending cases ran or the sweep stopped.

    A case is submitted only after an earlier one settled and the sweep is
    still scheduling, so nothing starts after an interruption or a resource
    failure was seen; what was in flight by then finishes and counts.
    """
    waiting = collections.deque(pending)
    running: dict[concurrent.futures.Future[SweepItem8616], str] = {}
    while waiting or running:
        while waiting and len(running) < workers and progress.stopped is None:
            case = waiting.popleft()
            chosen = None if injection is None else injection.get(case)
            running[
                pool.submit(
                    _execute_8616, output, case, inputs.cases[case], worker, mode=mode, reuse=reuse, injection=chosen
                )
            ] = case
        if not running:
            return
        done, _unfinished = concurrent.futures.wait(running, return_when=concurrent.futures.FIRST_COMPLETED)
        for future in done:
            _settle_8616(progress, running.pop(future), future, (time.perf_counter() - started) * 1000.0)
        write_progress_8616(output, inventory.cases(), sorted(case for case in pending if case not in progress.items))


def run_sweep_8616(
    output: pathlib.Path,
    inventory: SweepInventory8616,
    inputs: SweepInputs8616,
    worker: SweepWorker8616,
    *,
    mode: SweepMode8616 = SweepMode8616.RESUME,
    workers: int = 1,
    reuse: bool = True,
    injection: Mapping[str, BarrierInjection8616] | None = None,
) -> SweepOutcome8616:
    """Run one sweep of a frozen inventory and return what it executed, reused, left pending and cost.

    Each case is decided on its own before anything runs and runs through the
    worker, one case per worker at a time. When a worker dies at an injected
    barrier, or fails on a resource, the sweep starts no further case, keeps
    what is durable and reports why it stopped. A worker that fails on its
    own case leaves that case pending with the failure named. The progress
    record is rewritten as each case settles, so a result is visible before
    the slowest cell finishes.
    """
    if workers < 1:
        raise ValueError("a sweep needs at least one worker")
    started = time.perf_counter()
    output.mkdir(parents=True, exist_ok=True)
    items, pending, decisions = _planned_8616(output, inventory, inputs, mode, reuse)
    verify_done = time.perf_counter()
    progress = _Progress8616(items)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        _run_8616(
            pool,
            output,
            pending,
            inputs,
            worker,
            workers=workers,
            mode=mode,
            reuse=reuse,
            injection=injection,
            progress=progress,
            started=started,
            inventory=inventory,
        )
    _unfinished_8616(inventory, items, progress)
    finished = time.perf_counter()
    timings = SweepTimings8616(
        (finished - started) * 1000.0,
        (verify_done - started) * 1000.0,
        progress.first,
        sum(not item.reused and item.state is InventoryState8616.TERMINAL for item in items.values()),
        sum(item.reused for item in items.values()),
        workers,
        _artifact_bytes_8616(output),
    )
    refusals = tuple((case, decisions[case].refusal, decisions[case].detail) for case in pending)
    return SweepOutcome8616(
        inventory,
        mode,
        tuple(items[case] for case in inventory.cases()),
        tuple(_cell_state_8616(cell, items) for cell in inventory.cells),
        progress.interruption,
        tuple(progress.failures),
        refusals,
        timings,
    )


def sweep_exit_8616(outcome: SweepOutcome8616) -> int:
    """Map one sweep to the operator exit code: pending work is incomplete, then the worst terminal result decides."""
    if (
        any(cell.required and cell.state is not InventoryState8616.TERMINAL for cell in outcome.cells)
        or outcome.failures
        or outcome.interruption
    ):
        return EXIT_INCOMPLETE
    codes = [item.exit_code for item in outcome.items if item.exit_code is not None]
    if any(cell.required and not cell.accepted for cell in outcome.cells):
        return EXIT_INVALID if EXIT_INVALID in codes else EXIT_DIFFERENCE
    return EXIT_SATISFIED


def canonical_results_8616(run: pathlib.Path, cases: Sequence[str]) -> dict[str, tuple[object, ...]]:
    """Return the canonical result of each case's selected attempt: what a resumed run must agree on with a clean one."""
    results: dict[str, tuple[object, ...]] = {}
    for case in cases:
        selected = _selected_8616(run, case)
        if selected.corrupt is not None:
            results[case] = ("corrupt", selected.corrupt[0])
            continue
        bundle = selected.bundle
        if bundle is None:
            results[case] = ("absent",)
            continue
        proof = (
            None
            if bundle.result.proof is None
            else (bundle.result.proof.status, bundle.result.proof.obligation, bundle.result.proof.first_observation)
        )
        results[case] = (
            bundle.manifest.kind,
            tuple(bundle.result.proof_statuses),
            bundle.result.acceptance_exit,
            proof,
        )
    return results


def inventory_to_json_8616(inventory: SweepInventory8616) -> list[dict[str, object]]:
    """Return the wire form of the membership of one inventory: its cells, their cases and whether each is required."""
    return [{"cell": cell.cell, "cases": list(cell.cases), "required": cell.required} for cell in inventory.cells]


def inventory_from_json_8616(value: object) -> SweepInventory8616:
    """Read the membership of one inventory from its wire form; a malformed cell is refused, never skipped."""
    if not isinstance(value, list) or not value:
        raise ValueError("an inventory is a non-empty list of cells")
    cells: list[SweepCell8616] = []
    for member in value:
        if (
            not isinstance(member, dict)
            or not isinstance(member.get("cell"), str)
            or not isinstance(member.get("cases"), list)
            or not all(isinstance(case, str) for case in member["cases"])
            or not isinstance(member.get("required"), bool)
        ):
            raise ValueError(f"malformed inventory cell: {member!r}")
        cells.append(SweepCell8616(member["cell"], tuple(member["cases"]), member["required"]))
    return SweepInventory8616(tuple(cells))


def sweep_json_8616(outcome: SweepOutcome8616) -> dict[str, object]:
    """Return the wire form of one sweep outcome."""
    return {
        "schema": "semantic-replay.sweep/1",
        "inventory": outcome.inventory.digest(),
        "membership": inventory_to_json_8616(outcome.inventory),
        "mode": outcome.mode.value,
        "cells": [
            {"cell": cell.cell, "required": cell.required, "state": cell.state.value, "accepted": cell.accepted}
            for cell in outcome.cells
        ],
        "cases": [
            {
                "case": item.case,
                "state": item.state.value,
                "attempt": item.attempt,
                "reused": item.reused,
                "accepted": item.accepted,
                "exit": item.exit_code,
                "detail": item.detail,
            }
            for item in outcome.items
        ],
        "interrupted": None
        if outcome.interruption is None
        else {"case": outcome.interruption.case, "barrier": outcome.interruption.barrier.value},
        "failures": [
            {"case": failure.case, "kind": failure.kind.value, "detail": failure.detail} for failure in outcome.failures
        ],
        "refusals": [
            {"case": case, "refusal": refusal.value, "detail": detail} for case, refusal, detail in outcome.refusals
        ],
        "timings": dataclasses.asdict(outcome.timings),
    }


def sweep_text_8616(outcome: SweepOutcome8616) -> list[str]:
    """Return the operator lines of one sweep: one line per cell, then what was not finished."""
    lines = [
        f"sweep: mode={outcome.mode.value} executed={outcome.timings.executed} reused={outcome.timings.reused} workers={outcome.timings.workers}"
    ]
    lines += [
        f"{cell.cell}: {cell.state.value} accepted={cell.accepted} required={cell.required}" for cell in outcome.cells
    ]
    lines += [
        f"{item.case}: {item.state.value} attempt={item.attempt} {item.detail}".rstrip()
        for item in outcome.items
        if item.detail
    ]
    lines += (
        [f"interrupted: {outcome.interruption.case} at {outcome.interruption.barrier.value}"]
        if outcome.interruption
        else []
    )
    lines += [f"failure: {failure.case} {failure.kind.value} {failure.detail}" for failure in outcome.failures]
    return lines
