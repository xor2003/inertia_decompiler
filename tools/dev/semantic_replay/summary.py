"""Typed report of one run: reconciliation, distinct denominators, failure groups and pages.

Layer: Tooling/development harness.
Responsibility: select the verified final attempt of every case of a run
directory, keep the verdicts of the attempts that observe it, and aggregate
them into one typed summary: the partition of every known scope into
pending, running and terminal; obligations by verdict class with
conditional and bounded proofs apart from unconditional ones; replay
attempts, query terminations, resource and semantic failures counted
apart; failures grouped by stage, typed cause, missing dependency and
observation without merging a verdict; the first actionable failure with
the command that replays it. JSON, the human summary and every page are
rendered from that one record, and two reports are compared case by case
so that a new failure is listed even when the totals tie. Acceptance is
read from the classifier verdict of a verified attempt and never from how
many unknowns remain; corrupt or absent evidence is a typed problem that
the report keeps visible.
"""

from __future__ import annotations

import dataclasses
import pathlib
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationStatus8616,
    QueryCause8616,
    QueryStatus8616,
)

from .bundle import (
    AttemptBundle8616,
    AttemptKind8616,
    BundleError8616,
    BundleErrorKind8616,
    InventoryState8616,
    ObligationRecord8616,
    ReplayStatus8616,
    ResultRecord8616,
    attempt_kind_8616,
    attempt_names_8616,
    load_attempt_8616,
)
from .exit_codes import EXIT_DIFFERENCE, EXIT_INCOMPLETE, EXIT_INVALID, EXIT_RESOURCE, EXIT_SATISFIED
from .sweep import SweepInventory8616

__all__ = [
    "DETAIL_FALLBACK_8616",
    "DETAIL_VALIDATION_8616",
    "UNCONDITIONAL_PREMISE_KINDS_8616",
    "CaseSnapshot8616",
    "CaseVerdict8616",
    "CauseDomain8616",
    "CellReport8616",
    "CohortSnapshot8616",
    "CollectedRun8616",
    "EvidenceProblem8616",
    "EvidenceProblemKind8616",
    "FactCounters8616",
    "FailureCause8616",
    "FailureGroup8616",
    "ObservationKind8616",
    "Page8616",
    "ProofBinding8616",
    "ReportComparison8616",
    "Reproducer8616",
    "RunSummary8616",
    "ScopeTotals8616",
    "SelectedEvidence8616",
    "Totals8616",
    "ValidationOutcome8616",
    "VerdictClass8616",
    "case_verdict_8616",
    "collect_8616",
    "compare_reports_8616",
    "compare_snapshots_8616",
    "comparison_json_8616",
    "fact_counters_8616",
    "page_8616",
    "proof_binding_8616",
    "replay_command_8616",
    "snapshot_8616",
    "snapshot_from_json_8616",
    "snapshot_json_8616",
    "summarize_8616",
    "summary_exit_8616",
    "summary_json_8616",
    "summary_text_8616",
    "validation_outcome_8616",
    "verdict_class_8616",
]

#: Premise kinds every obligation of the entry domain relies on; any other kind makes a proof conditional on it.
UNCONDITIONAL_PREMISE_KINDS_8616: frozenset[str] = frozenset({"free-input", "entry-contract"})
#: Result detail through which a producer states the outcome of the roundtrip classifier.
DETAIL_VALIDATION_8616: str = "validation"
#: Result detail through which a producer states whether a fallback produced the candidate.
DETAIL_FALLBACK_8616: str = "fallback"
#: The counters of the closed evidence loop under the names their producers record them.
_FACT_COUNTERS_8616: tuple[tuple[str, str], ...] = (
    ("raw", "raw_fact_count"),
    ("normalized", "normalized_fact_count"),
    ("classified", "classified_fact_count"),
    ("materialized", "materialized_count"),
    ("failed", "failure_count"),
)


class VerdictClass8616(StrEnum):
    """Class of one obligation verdict; a conditional or a bounded proof is not an unconditional proof."""

    PROVED = "proved"
    CONDITIONAL = "conditional"
    BOUNDED = "bounded"
    COUNTEREXAMPLE = "counterexample"
    INFEASIBLE = "infeasible"
    INCONCLUSIVE = "inconclusive"
    UNSUPPORTED = "unsupported"
    LIMIT = "limit"
    ERROR = "error"


class CauseDomain8616(StrEnum):
    """What kind of thing a failure cause is: a demonstrated difference, a resource that ran out, or no decision."""

    SEMANTIC = "semantic"
    RESOURCE = "resource"
    INCOMPLETE = "incomplete"


class FailureCause8616(StrEnum):
    """Typed cause of one failure of one case; each belongs to exactly one domain."""

    MISSING_REQUIRED = "missing_required_function"
    COUNTEREXAMPLE = "counterexample"
    FAILED_CONTROL = "failed_control"
    INVALID_PROOF_BINDING = "invalid_proof_binding"
    ZERO_MATERIALIZATION = "classified_facts_without_materialization"
    UNSUPPORTED = "unsupported"
    INCONCLUSIVE = "inconclusive"
    UNCOLLECTED = "uncollected_validation"
    LIMIT = "limit"
    ERROR = "error"
    RESOURCE = "resource"

    @property
    def domain(self) -> CauseDomain8616:
        """Return the domain totals this cause is counted under."""
        return _CAUSE_DOMAINS_8616[self]


_CAUSE_DOMAINS_8616: Mapping[FailureCause8616, CauseDomain8616] = {
    FailureCause8616.MISSING_REQUIRED: CauseDomain8616.INCOMPLETE,
    FailureCause8616.COUNTEREXAMPLE: CauseDomain8616.SEMANTIC,
    FailureCause8616.FAILED_CONTROL: CauseDomain8616.SEMANTIC,
    FailureCause8616.INVALID_PROOF_BINDING: CauseDomain8616.SEMANTIC,
    FailureCause8616.ZERO_MATERIALIZATION: CauseDomain8616.SEMANTIC,
    FailureCause8616.UNSUPPORTED: CauseDomain8616.INCOMPLETE,
    FailureCause8616.INCONCLUSIVE: CauseDomain8616.INCOMPLETE,
    FailureCause8616.UNCOLLECTED: CauseDomain8616.INCOMPLETE,
    FailureCause8616.LIMIT: CauseDomain8616.RESOURCE,
    FailureCause8616.ERROR: CauseDomain8616.RESOURCE,
    FailureCause8616.RESOURCE: CauseDomain8616.RESOURCE,
}


class ValidationOutcome8616(StrEnum):
    """Outcome of the roundtrip classifier as a producer recorded it."""

    PASSED = "passed"
    CHANGED = "changed"
    UNCOLLECTED = "uncollected"


class ProofBinding8616(StrEnum):
    """Whether the evidence recorded under one proof supports that proof."""

    VALID = "valid"
    REFUTED = "refuted"
    PREMISE_OPEN = "premise_open"
    DOMAIN_UNREACHED = "domain_unreached"
    NO_LEMMA = "no_lemma"
    DIFFERENT_REGIONS = "different_regions"
    REFUSED = "refused"
    NO_DIGEST = "no_digest"


class EvidenceProblemKind8616(StrEnum):
    """Typed defect of evidence a report met: a payload that does not verify or a file that is not there."""

    ABSENT_ARTIFACT = "absent_artifact"
    CORRUPT_ARTIFACT = "corrupt_artifact"


class ObservationKind8616(StrEnum):
    """Attempt kinds that only observe an earlier attempt and never decide a case."""

    REPLAY = "replay"
    C_REFERENCE = "c_reference"
    CHECK_C = "check_c"


#: Attempt kinds that only observe an earlier attempt; their problems never leave a case without a result.
_OBSERVING_KINDS_8616: frozenset[AttemptKind8616] = frozenset(
    {AttemptKind8616(kind.value) for kind in ObservationKind8616}
)


@dataclass(frozen=True)
class FactCounters8616:
    """The counters of the closed evidence loop of one result; a producer that records none leaves them unavailable."""

    raw: int
    normalized: int
    classified: int
    materialized: int
    failed: int

    @property
    def unmaterialized(self) -> bool:
        """Return whether classified facts exist of which none was materialized, which the pipeline must report as a failure."""
        return self.classified > 0 and self.materialized == 0


@dataclass(frozen=True)
class EvidenceProblem8616:
    """One attempt whose evidence does not verify; it is kept for diagnosis and never read as a result."""

    case: str
    attempt: str
    kind: EvidenceProblemKind8616
    detail: str
    #: Whether the attempt is a final one newer than the verified attempt selected for its case.
    newer_than_selected: bool = False

    @property
    def blocks(self) -> bool:
        """Return whether the case has no verified result because of this problem."""
        return self.newer_than_selected


@dataclass(frozen=True)
class SelectedEvidence8616:
    """The verified final attempt selected for one case, the attempts observing it and the problems met on the way."""

    case: str
    selected: AttemptBundle8616 | None
    observations: tuple[AttemptBundle8616, ...] = ()
    history: tuple[str, ...] = ()
    problems: tuple[EvidenceProblem8616, ...] = ()

    @property
    def blocked(self) -> bool:
        """Return whether a final attempt newer than the selected one does not verify, so the case has no result."""
        return any(problem.blocks for problem in self.problems)


@dataclass(frozen=True)
class CollectedRun8616:
    """The verified evidence of one run directory, per case, before anything is aggregated."""

    run: pathlib.Path
    run_id: str
    inventory: SweepInventory8616 | None
    evidence: tuple[SelectedEvidence8616, ...]
    published: tuple[str, ...]


def verdict_class_8616(obligation: ObligationRecord8616) -> VerdictClass8616:
    """Classify the verdict of one obligation from its record alone.

    A proof is unconditional only over the entry domain: one that relies on
    a premise other than the free inputs and the entry contract, or on an
    instantiated or reused lemma, is conditional; one that checked a
    concrete input, by replay or by a hand-worked vector, is bounded.
    """
    if obligation.status is not ObligationStatus8616.PROVED:
        return VerdictClass8616(obligation.status.value)
    if obligation.method is ComparisonMethod8616.CONCRETE_REPLAY:
        return VerdictClass8616.BOUNDED
    if obligation.method is ComparisonMethod8616.INVARIANT and obligation.lemma_id is None:
        return VerdictClass8616.BOUNDED
    if obligation.method in (ComparisonMethod8616.INSTANTIATED_LEMMA, ComparisonMethod8616.PRIOR_PROOF_REUSE):
        return VerdictClass8616.CONDITIONAL
    if any(premise.kind not in UNCONDITIONAL_PREMISE_KINDS_8616 for premise in obligation.premises):
        return VerdictClass8616.CONDITIONAL
    return VerdictClass8616.PROVED


def _query_binding_8616(obligation: ObligationRecord8616) -> ProofBinding8616:
    """Return whether the solver steps recorded under one proof by a direct query support it."""
    query = obligation.query
    if query.difference.status is not QueryStatus8616.UNSAT:
        return ProofBinding8616.REFUTED
    if query.feasibility.status is not QueryStatus8616.SAT:
        return ProofBinding8616.DOMAIN_UNREACHED
    if query.premise is not None and query.premise.status is not QueryStatus8616.UNSAT:
        return ProofBinding8616.PREMISE_OPEN
    return ProofBinding8616.VALID if query.digest is not None else ProofBinding8616.NO_DIGEST


def _proved_binding_8616(obligation: ObligationRecord8616) -> ProofBinding8616:
    """Return whether the evidence recorded under one proof supports the method that claims it."""
    if obligation.refusal_kind is not None:
        return ProofBinding8616.REFUSED
    if verdict_class_8616(obligation) is VerdictClass8616.BOUNDED:
        return ProofBinding8616.VALID if obligation.query.digest is not None else ProofBinding8616.NO_DIGEST
    if obligation.method is ComparisonMethod8616.TYPED_IDENTITY:
        return (
            ProofBinding8616.VALID
            if obligation.source.region_digest == obligation.candidate.region_digest
            else ProofBinding8616.DIFFERENT_REGIONS
        )
    if obligation.method is ComparisonMethod8616.INVARIANT:
        return ProofBinding8616.VALID if obligation.lemma_id is not None else ProofBinding8616.NO_LEMMA
    if obligation.method in (ComparisonMethod8616.INSTANTIATED_LEMMA, ComparisonMethod8616.PRIOR_PROOF_REUSE):
        # A lemma proof rests on its lemma and on the unsat statement check; its entry domain is the lemma's own.
        if obligation.lemma_id is None:
            return ProofBinding8616.NO_LEMMA
        if obligation.query.difference.status is not QueryStatus8616.UNSAT:
            return ProofBinding8616.REFUTED
        return ProofBinding8616.VALID if obligation.query.digest is not None else ProofBinding8616.NO_DIGEST
    return _query_binding_8616(obligation)


def proof_binding_8616(obligation: ObligationRecord8616) -> ProofBinding8616:
    """Return whether the evidence recorded under one proof supports it; the record alone decides."""
    if obligation.status is not ObligationStatus8616.PROVED:
        return ProofBinding8616.VALID
    return _proved_binding_8616(obligation)


def fact_counters_8616(result: ResultRecord8616) -> FactCounters8616 | None:
    """Return the evidence loop counters of one result, or ``None`` when its producer records none."""
    recorded = dict(result.counts)
    if any(recorded.get(name) is None for _field, name in _FACT_COUNTERS_8616):
        return None
    return FactCounters8616(*(int(recorded[name]) for _field, name in _FACT_COUNTERS_8616))


def validation_outcome_8616(result: ResultRecord8616) -> ValidationOutcome8616 | None:
    """Return the classifier outcome a result records, or ``None`` when it records none or an unknown value."""
    recorded = dict(result.details).get(DETAIL_VALIDATION_8616)
    if recorded is None:
        return None
    try:
        return ValidationOutcome8616(recorded)
    except ValueError as error:
        raise ValueError(
            f"{result.case}/{result.attempt} records an unknown {DETAIL_VALIDATION_8616} outcome {recorded!r}"
        ) from error


def _problem_8616(run: pathlib.Path, case: str, attempt: str, error: BundleError8616) -> EvidenceProblem8616:
    """Return the typed problem of one attempt that does not load: absent evidence or a corrupt payload."""
    kind = (
        EvidenceProblemKind8616.ABSENT_ARTIFACT
        if error.kind is BundleErrorKind8616.MISSING_FILE
        else EvidenceProblemKind8616.CORRUPT_ARTIFACT
    )
    return EvidenceProblem8616(case, attempt, kind, f"{run.name}/{case}/{attempt}: {error}")


def _decides_8616(run: pathlib.Path, case: str, attempt: str) -> bool:
    """Return whether one attempt decides its case; an attempt whose manifest does not read is taken as one that would."""
    try:
        return attempt_kind_8616(run, case, attempt) not in _OBSERVING_KINDS_8616
    except BundleError8616:
        return True


def _select_8616(run: pathlib.Path, case: str) -> SelectedEvidence8616:
    """Select the newest verified final attempt of one case from newest to oldest, keeping every problem met on the way."""
    problems: list[EvidenceProblem8616] = []
    observations: list[AttemptBundle8616] = []
    selected: AttemptBundle8616 | None = None
    history: list[str] = []
    for attempt in reversed(attempt_names_8616(run, case)):
        history.append(attempt)
        try:
            bundle = load_attempt_8616(run, case, attempt)
        except BundleError8616 as error:
            # A final attempt newer than the verified one leaves its case without a result; anything older is kept for diagnosis.
            newer = _decides_8616(run, case, attempt) and selected is None
            problems.append(dataclasses.replace(_problem_8616(run, case, attempt, error), newer_than_selected=newer))
            continue
        if bundle.manifest.kind is AttemptKind8616.CHECK or bundle.manifest.kind is AttemptKind8616.REDUCE:
            if selected is None:
                selected = bundle
        else:
            observations.append(bundle)
    return SelectedEvidence8616(
        case, selected, tuple(observations), tuple(reversed(history)), tuple(reversed(problems))
    )


def collect_8616(run: pathlib.Path, inventory: SweepInventory8616 | None = None) -> CollectedRun8616:
    """Collect the verified evidence of one run directory for every case of a frozen inventory.

    Without an inventory the cases published on disk are collected and the
    report keeps the requested totals unavailable. An attempt whose evidence
    does not verify is never read as a result: it becomes a typed problem.
    """
    published: tuple[str, ...] = ()
    if run.is_dir():
        published = tuple(
            sorted(item.name for item in run.iterdir() if item.is_dir() and attempt_names_8616(run, item.name))
        )
    cases = inventory.cases() if inventory is not None else published
    return CollectedRun8616(run, run.name, inventory, tuple(_select_8616(run, case) for case in cases), published)


@dataclass(frozen=True)
class FailureOccurrence8616:
    """One typed failure of one case with the obligation, missing dependency and observation that carried it."""

    cause: FailureCause8616
    obligation: str | None = None
    dependency: str | None = None
    observation: str | None = None


@dataclass(frozen=True)
class CaseVerdict8616:
    """What the verified evidence of one case decided; it is never merged with the verdict of another case."""

    case: str
    position: int
    cell: str | None
    required: bool | None
    state: InventoryState8616
    attempt: str | None
    history: tuple[str, ...]
    classifier_exit: int | None
    controls_satisfied: bool
    accepted: bool
    stage: str | None
    verdicts: tuple[tuple[str, VerdictClass8616], ...]
    bindings: tuple[tuple[str, ProofBinding8616], ...]
    occurrences: tuple[FailureOccurrence8616, ...]
    replay: ReplayStatus8616 | None
    fallback_used: bool | None
    validation: ValidationOutcome8616 | None
    counters: FactCounters8616 | None
    steps: tuple[tuple[QueryStatus8616, QueryCause8616], ...]
    milliseconds: float
    source_instructions: int | None
    has_witness: bool
    problems: tuple[EvidenceProblem8616, ...]

    @property
    def causes(self) -> tuple[FailureCause8616, ...]:
        """Return the distinct typed causes of the case in the order they were recorded."""
        return tuple(dict.fromkeys(item.cause for item in self.occurrences))


def _obligation_cause_8616(obligation: ObligationRecord8616) -> FailureCause8616 | None:
    """Return the typed cause one obligation's verdict amounts to, or ``None`` when it is no failure.

    A control is judged by its expectation: a mutant that must show a
    counterexample and shows one is a satisfied control, as the classifier
    decided it. A counterexample no control expects is a demonstrated difference.
    """
    if obligation.expected is not None:
        return None if obligation.status.value == obligation.expected else FailureCause8616.FAILED_CONTROL
    if obligation.status is ObligationStatus8616.COUNTEREXAMPLE:
        return FailureCause8616.COUNTEREXAMPLE
    if obligation.status is ObligationStatus8616.PROVED:
        return (
            None if proof_binding_8616(obligation) is ProofBinding8616.VALID else FailureCause8616.INVALID_PROOF_BINDING
        )
    return {
        ObligationStatus8616.UNSUPPORTED: FailureCause8616.UNSUPPORTED,
        ObligationStatus8616.INCONCLUSIVE: FailureCause8616.INCONCLUSIVE,
        ObligationStatus8616.LIMIT: FailureCause8616.LIMIT,
        ObligationStatus8616.ERROR: FailureCause8616.ERROR,
    }.get(obligation.status)


def _occurrences_8616(bundle: AttemptBundle8616) -> tuple[FailureOccurrence8616, ...]:
    """Return every typed failure of one verified attempt: per obligation, then per result-wide contract."""
    result = bundle.result
    found: list[FailureOccurrence8616] = []
    if result.acceptance_exit == EXIT_RESOURCE:
        found.append(FailureOccurrence8616(FailureCause8616.RESOURCE))
    for obligation in bundle.obligations if bundle.obligations is not None else ():
        cause = _obligation_cause_8616(obligation)
        if cause is not None:
            found.append(
                FailureOccurrence8616(cause, obligation.name, obligation.refusal_kind, obligation.first_observation)
            )
    counters = fact_counters_8616(result)
    if counters is not None and counters.unmaterialized:
        found.append(FailureOccurrence8616(FailureCause8616.ZERO_MATERIALIZATION))
    if validation_outcome_8616(result) is ValidationOutcome8616.UNCOLLECTED:
        found.append(FailureOccurrence8616(FailureCause8616.UNCOLLECTED))
    return tuple(found)


def _fallback_8616(result: ResultRecord8616) -> bool | None:
    """Return whether a fallback produced the candidate as the result records it; an unrecorded fallback state is unknown."""
    recorded = dict(result.details).get(DETAIL_FALLBACK_8616)
    if recorded is None:
        return None
    if recorded not in ("used", "not_used"):
        raise ValueError(f"{result.case}/{result.attempt} records an unknown {DETAIL_FALLBACK_8616} state {recorded!r}")
    return recorded == "used"


def _counted_8616[Value8616](
    values: Sequence[Value8616], order: Sequence[Value8616]
) -> tuple[tuple[Value8616, int], ...]:
    """Return how often each value of one order occurs, zero included, in that order."""
    return tuple((member, sum(value is member for value in values)) for member in order)


def case_verdict_8616(
    evidence: SelectedEvidence8616,
    *,
    position: int,
    cell: str | None = None,
    required: bool | None = None,
    running: bool = False,
) -> CaseVerdict8616:
    """Fold the verified evidence of one case into its verdict; a case without a verified final attempt is pending or running.

    The classifier verdict is carried unchanged. A case is accepted only when
    its controls were satisfied and the report finds no failure in it, so a
    proof without supporting evidence or classified facts that were never
    materialized stays a visible failure.
    """
    if evidence.selected is None or evidence.blocked:
        running_now = running and not evidence.blocked
        # A required function that has no result is a failure; an optional one is not, and an unknown requirement claims nothing.
        missing = (
            (FailureOccurrence8616(FailureCause8616.MISSING_REQUIRED),) if required is True and not running_now else ()
        )
        return CaseVerdict8616(
            evidence.case,
            position,
            cell,
            required,
            InventoryState8616.RUNNING if running_now else InventoryState8616.PENDING,
            None,
            evidence.history,
            None,
            False,
            False,
            None,
            (),
            (),
            missing,
            None,
            None,
            None,
            None,
            (),
            0.0,
            None,
            False,
            evidence.problems,
        )
    bundle = evidence.selected
    result = bundle.result
    obligations = bundle.obligations if bundle.obligations is not None else ()
    occurrences = _occurrences_8616(bundle)
    replay = next(
        (
            item.result.replay_status
            for item in reversed(evidence.observations)
            if item.manifest.kind is AttemptKind8616.REPLAY and item.manifest.parent_attempt == bundle.manifest.attempt
        ),
        None,
    )
    steps = tuple(
        (step.status, step.cause)
        for obligation in obligations
        for step in (obligation.query.feasibility, obligation.query.difference, obligation.query.premise)
        if step is not None
    )
    return CaseVerdict8616(
        evidence.case,
        position,
        cell,
        required,
        InventoryState8616.TERMINAL,
        bundle.manifest.attempt,
        evidence.history,
        int(result.acceptance_exit),
        bool(result.controls_satisfied),
        bool(result.controls_satisfied) and result.acceptance_exit == EXIT_SATISFIED and not occurrences,
        result.stage,
        tuple((item.name, verdict_class_8616(item)) for item in obligations),
        tuple(
            (item.name, proof_binding_8616(item)) for item in obligations if item.status is ObligationStatus8616.PROVED
        ),
        occurrences,
        replay,
        _fallback_8616(result),
        validation_outcome_8616(result),
        fact_counters_8616(result),
        steps,
        sum(value for _key, value in result.timing),
        min((item.source.instructions for item in obligations), default=None),
        bundle.witness is not None,
        evidence.problems,
    )


@dataclass(frozen=True)
class Totals8616:
    """Partition of one scope into pending, running and terminal; an unknown inventory leaves every size unavailable."""

    requested: int | None = None
    pending: int | None = None
    running: int | None = None
    terminal: int | None = None

    def reconciled(self) -> bool | None:
        """Return whether the partition covers the request exactly, or ``None`` when the request is unknown."""
        if self.requested is None or self.pending is None or self.running is None or self.terminal is None:
            return None
        return self.requested == self.pending + self.running + self.terminal


@dataclass(frozen=True)
class ScopeTotals8616:
    """One known scope: its partition, what the terminal cases decided and the domains of their failures."""

    cases: Totals8616
    accepted: int = 0
    semantic: int = 0
    resource: int = 0
    undecided: int = 0


@dataclass(frozen=True)
class CellReport8616:
    """One cell of the frozen inventory after the report: accepted only when every case of it was accepted."""

    cell: str
    required: bool
    cases: tuple[str, ...]
    state: InventoryState8616
    accepted: bool
    scope: ScopeTotals8616


def _scope_8616(cases: Sequence[CaseVerdict8616]) -> ScopeTotals8616:
    """Count one scope: the partition of its cases, the accepted ones and the cases failing in each domain.

    A case that ended without a decision and without a demonstrated cause is
    undecided; a case still pending or running is counted there and not here.
    """
    domains = {case.case: {cause.domain for cause in case.causes} for case in cases}
    decided = {CauseDomain8616.SEMANTIC, CauseDomain8616.RESOURCE}
    return ScopeTotals8616(
        Totals8616(
            len(cases),
            sum(item.state is InventoryState8616.PENDING for item in cases),
            sum(item.state is InventoryState8616.RUNNING for item in cases),
            sum(item.state is InventoryState8616.TERMINAL for item in cases),
        ),
        sum(item.accepted for item in cases),
        sum(CauseDomain8616.SEMANTIC in domains[item.case] for item in cases),
        sum(CauseDomain8616.RESOURCE in domains[item.case] for item in cases),
        sum(
            item.state is InventoryState8616.TERMINAL and not item.accepted and not domains[item.case] & decided
            for item in cases
        ),
    )


@dataclass(frozen=True)
class Reproducer8616:
    """The smallest verified attempt of one failure group and the command that replays it in a fresh process."""

    case: str
    attempt: str
    bundle: str
    fixture: str | None
    instructions: int | None
    command: tuple[str, ...]


@dataclass(frozen=True)
class FailureGroup8616:
    """Cases failing for one stage, typed cause, missing dependency and observation; every member verdict is kept."""

    stage: str
    cause: FailureCause8616
    dependency: str | None
    observation: str | None
    members: tuple[CaseVerdict8616, ...]
    occurrences: int
    required_cases: int
    reproduced: int
    milliseconds: float
    #: Whether at least one member ran; the focused cost of a group nothing of which ran is unknown, not zero.
    cost_known: bool
    reproducer: Reproducer8616

    @property
    def rank(self) -> tuple[int, int, int, float, str, str, str, str]:
        """Return the sort key: required cases reached, reproducibility, known cost before unknown, focused cost, stable identity."""
        return (
            -self.required_cases,
            -self.reproduced,
            0 if self.cost_known else 1,
            self.milliseconds,
            self.stage,
            self.cause.value,
            self.dependency or "",
            self.observation or "",
        )


def replay_command_8616(
    run: pathlib.Path, case: str, attempt: str, *, witness: bool, stage: str | None
) -> tuple[str, ...]:
    """Return the command that reproduces one failure in a fresh process: replay its decoded witness, or run its case again."""
    command = [sys.executable, "-m", "tools.dev.semantic_replay"]
    if witness:
        return (*command, "replay", "--bundle", str(run / case / attempt))
    return (*command, "check", "--case", case, "--stage", stage or "widening", "--output", str(run))


def _reproducer_8616(
    run: pathlib.Path, member: CaseVerdict8616, evidence: Mapping[str, AttemptBundle8616]
) -> Reproducer8616:
    """Return the reproducer of one member: its verified attempt, the fixture it names and the command that replays it.

    A case without a verified attempt has nothing to replay yet; its command runs the case.
    """
    bundle = evidence.get(member.case)
    fixture = (
        None
        if bundle is None or bundle.witness is None
        else bundle.witness.reduced_fixture or bundle.witness.original_fixture
    )
    attempt = member.attempt or ""
    return Reproducer8616(
        member.case,
        attempt,
        f"{member.case}/{attempt}" if attempt else member.case,
        fixture,
        member.source_instructions,
        replay_command_8616(run, member.case, attempt, witness=member.has_witness, stage=member.stage),
    )


def _groups_8616(
    run: pathlib.Path, cases: Sequence[CaseVerdict8616], evidence: Mapping[str, AttemptBundle8616]
) -> tuple[FailureGroup8616, ...]:
    """Group the failures of every case by stage, typed cause, missing dependency and observation, then rank the groups."""
    buckets: dict[
        tuple[str, FailureCause8616, str | None, str | None], list[tuple[CaseVerdict8616, FailureOccurrence8616]]
    ] = {}
    for case in cases:
        for occurrence in case.occurrences:
            stage = case.stage or ("running" if case.state is InventoryState8616.RUNNING else "unrun")
            buckets.setdefault((stage, occurrence.cause, occurrence.dependency, occurrence.observation), []).append(
                (case, occurrence)
            )
    groups: list[FailureGroup8616] = []
    for (stage, cause, dependency, observation), members in buckets.items():
        verdicts = list({member.case: member for member, _occurrence in members}.values())
        smallest = min(
            verdicts,
            key=lambda member: (member.source_instructions is None, member.source_instructions or 0, member.case),
        )
        groups.append(
            FailureGroup8616(
                stage,
                cause,
                dependency,
                observation,
                tuple(sorted(verdicts, key=lambda member: (member.position, member.case))),
                len(members),
                sum(member.required is not False for member in verdicts),
                sum(member.replay is ReplayStatus8616.REPRODUCED for member in verdicts),
                sum(member.milliseconds for member in verdicts),
                any(member.state is InventoryState8616.TERMINAL for member in verdicts),
                _reproducer_8616(run, smallest, evidence),
            )
        )
    return tuple(sorted(groups, key=lambda group: group.rank))


@dataclass(frozen=True)
class RunSummary8616:
    """The typed report of one run, rendered as JSON, as text and as pages without being changed."""

    run: str
    inventory_digest: str | None
    cases: tuple[CaseVerdict8616, ...]
    cells: tuple[CellReport8616, ...]
    functions: ScopeTotals8616
    required: ScopeTotals8616 | None
    obligations: tuple[tuple[VerdictClass8616, int], ...]
    replays: tuple[tuple[ReplayStatus8616, int], ...]
    replay_observations: int
    queries: tuple[tuple[QueryStatus8616, int], ...]
    query_causes: tuple[tuple[QueryCause8616, int], ...]
    groups: tuple[FailureGroup8616, ...]
    problems: tuple[EvidenceProblem8616, ...]
    stop: str | None
    unlisted: tuple[str, ...]

    @property
    def first_actionable(self) -> FailureGroup8616 | None:
        """Return the first failure group by rank: the one that reaches the most required cases and replays most reliably."""
        return self.groups[0] if self.groups else None


def _cell_state_8616(cases: Sequence[CaseVerdict8616]) -> InventoryState8616:
    """Fold the cases of one cell into its state: terminal only when every case of it is."""
    if all(case.state is InventoryState8616.TERMINAL for case in cases):
        return InventoryState8616.TERMINAL
    return (
        InventoryState8616.RUNNING
        if any(case.state is InventoryState8616.RUNNING for case in cases)
        else InventoryState8616.PENDING
    )


def summarize_8616(
    collected: CollectedRun8616, *, running: Sequence[str] = (), stop: str | None = None
) -> RunSummary8616:
    """Aggregate the verified evidence of one run into its report.

    Every total is counted over the selected final attempt of each case
    only; the history and the observing attempts are reported beside it.
    Without a frozen inventory the requested totals stay unavailable and the
    cases published outside it are listed.
    """
    inventory = collected.inventory
    evidence = {item.case: item for item in collected.evidence}
    members = {case: cell for cell in inventory.cells for case in cell.cases} if inventory is not None else {}
    running_now = frozenset(running)
    order = inventory.cases() if inventory is not None else collected.published
    cases = tuple(
        case_verdict_8616(
            evidence[case],
            position=index,
            cell=None if case not in members else members[case].cell,
            required=None if case not in members else members[case].required,
            running=case in running_now,
        )
        for index, case in enumerate(order)
    )
    by_case = {case.case: case for case in cases}
    cells = (
        tuple(
            CellReport8616(
                cell.cell,
                cell.required,
                cell.cases,
                _cell_state_8616([by_case[case] for case in cell.cases]),
                all(by_case[case].accepted for case in cell.cases),
                _scope_8616([by_case[case] for case in cell.cases]),
            )
            for cell in inventory.cells
        )
        if inventory is not None
        else ()
    )
    terminal = [case for case in cases if case.state is InventoryState8616.TERMINAL]
    steps = [step for case in terminal for step in case.steps]
    selected = {case: item.selected for case, item in evidence.items() if item.selected is not None}
    observed = _scope_8616(cases)
    if inventory is None:
        # Nothing says how many cases were requested or still wait: those sizes stay unavailable; what ran is known.
        observed = ScopeTotals8616(
            Totals8616(None, None, None, observed.cases.terminal), *dataclasses.astuple(observed)[1:]
        )
    return RunSummary8616(
        collected.run_id,
        None if inventory is None else inventory.digest(),
        cases,
        cells,
        observed,
        None if inventory is None else _scope_8616([case for case in cases if case.required is not False]),
        _counted_8616([kind for case in terminal for _name, kind in case.verdicts], tuple(VerdictClass8616)),
        _counted_8616([case.replay for case in terminal if case.replay is not None], tuple(ReplayStatus8616)),
        sum(
            int(count)
            for item in collected.evidence
            for seen in item.observations
            if seen.manifest.kind is AttemptKind8616.REPLAY
            for _name, count in seen.result.replay_observed
        ),
        _counted_8616([status for status, _cause in steps], tuple(QueryStatus8616)),
        _counted_8616([cause for _status, cause in steps], tuple(QueryCause8616)),
        _groups_8616(collected.run, cases, selected),
        tuple(
            sorted(
                (problem for item in collected.evidence for problem in item.problems),
                key=lambda problem: (problem.case, problem.attempt),
            )
        ),
        stop,
        tuple(sorted(set(collected.published) - set(order))),
    )


@dataclass(frozen=True)
class Page8616:
    """One page of the frozen inventory in its stable order; the position of the next page is ``None`` after the last."""

    offset: int
    limit: int
    total: int
    positions: tuple[CaseVerdict8616, ...]
    next_offset: int | None


def page_8616(summary: RunSummary8616, offset: int = 0, limit: int = 20) -> Page8616:
    """Return one page of the report in the frozen inventory order; tied positions keep their case identity as the key.

    The order is the order of the summary, so pages taken in succession by
    one process or by processes after a restart neither skip nor repeat a
    position.
    """
    if offset < 0 or limit < 1:
        raise ValueError("a page needs an offset of zero or more and a limit of one or more")
    positions = summary.cases[offset : offset + limit]
    return Page8616(
        offset, limit, len(summary.cases), positions, offset + limit if offset + limit < len(summary.cases) else None
    )


@dataclass(frozen=True)
class ReportComparison8616:
    """Two successive reports compared case by case; membership changes are listed apart from verdict changes."""

    previous_inventory: str | None
    current_inventory: str | None
    added: tuple[str, ...]
    removed: tuple[str, ...]
    regressions: tuple[str, ...]
    recoveries: tuple[str, ...]
    new_failures: tuple[str, ...]
    fixed_failures: tuple[str, ...]
    accepted_before: int
    accepted_now: int

    @property
    def totals_tie(self) -> bool:
        """Return whether both reports accepted the same number of cases, which alone says nothing about what changed."""
        return self.accepted_before == self.accepted_now


@dataclass(frozen=True)
class CaseSnapshot8616:
    """What a comparison keeps of one case: its name, whether it was accepted and its distinct failures."""

    case: str
    accepted: bool
    failures: tuple[tuple[str, str | None, str | None], ...]


@dataclass(frozen=True)
class CohortSnapshot8616:
    """The cases of one report as a comparison reads them; it survives the wire so an earlier report can be compared."""

    inventory: str | None
    cases: tuple[CaseSnapshot8616, ...]


def snapshot_8616(summary: RunSummary8616) -> CohortSnapshot8616:
    """Return the comparison snapshot of one report."""
    return CohortSnapshot8616(
        summary.inventory_digest,
        tuple(
            CaseSnapshot8616(case.case, case.accepted, tuple(sorted(_failures_8616(case)))) for case in summary.cases
        ),
    )


def _failures_8616(case: CaseVerdict8616) -> frozenset[tuple[str, str | None, str | None]]:
    """Return the distinct failures of one case by cause, missing dependency and observation."""
    return frozenset((item.cause.value, item.dependency, item.observation) for item in case.occurrences)


def _optional_text_8616(value: object, location: str) -> str | None:
    """Return one optional text of a wire object; anything else is refused."""
    if value is None or isinstance(value, str):
        return value
    raise ValueError(f"{location} must be text or null, not {value!r}")


def snapshot_json_8616(snapshot: CohortSnapshot8616) -> dict[str, object]:
    """Return the wire form of one snapshot."""
    return {
        "inventory": snapshot.inventory,
        "cases": [
            {"case": case.case, "accepted": case.accepted, "failures": [list(failure) for failure in case.failures]}
            for case in snapshot.cases
        ],
    }


def snapshot_from_json_8616(value: object) -> CohortSnapshot8616:
    """Read one snapshot from its wire form; a malformed case is refused, never skipped."""
    if not isinstance(value, dict) or "inventory" not in value or not isinstance(value.get("cases"), list):
        raise ValueError("a snapshot is an object with an inventory and a list of cases")
    cases: list[CaseSnapshot8616] = []
    for member in value["cases"]:
        if (
            not isinstance(member, dict)
            or not isinstance(member.get("case"), str)
            or not isinstance(member.get("accepted"), bool)
            or not isinstance(member.get("failures"), list)
        ):
            raise ValueError(f"malformed snapshot case: {member!r}")
        failures: list[tuple[str, str | None, str | None]] = []
        for failure in member["failures"]:
            if not isinstance(failure, list) or len(failure) != 3 or not isinstance(failure[0], str):
                raise ValueError(f"malformed snapshot failure of {member['case']}: {failure!r}")
            failures.append(
                (
                    failure[0],
                    _optional_text_8616(failure[1], "dependency"),
                    _optional_text_8616(failure[2], "observation"),
                )
            )
        cases.append(CaseSnapshot8616(member["case"], member["accepted"], tuple(failures)))
    return CohortSnapshot8616(_optional_text_8616(value["inventory"], "inventory"), tuple(cases))


def compare_snapshots_8616(previous: CohortSnapshot8616, current: CohortSnapshot8616) -> ReportComparison8616:
    """Compare two snapshots on a cohort: changed membership, regressions, recoveries and failures that appeared or disappeared."""
    before = {case.case: case for case in previous.cases}
    after = {case.case: case for case in current.cases}
    shared = sorted(set(before) & set(after))
    return ReportComparison8616(
        previous.inventory,
        current.inventory,
        tuple(sorted(set(after) - set(before))),
        tuple(sorted(set(before) - set(after))),
        tuple(case for case in shared if before[case].accepted and not after[case].accepted),
        tuple(case for case in shared if not before[case].accepted and after[case].accepted),
        tuple(case for case in shared if set(after[case].failures) - set(before[case].failures)),
        tuple(case for case in shared if set(before[case].failures) - set(after[case].failures)),
        sum(case.accepted for case in previous.cases),
        sum(case.accepted for case in current.cases),
    )


def compare_reports_8616(previous: RunSummary8616, current: RunSummary8616) -> ReportComparison8616:
    """Compare two reports of successive runs on a cohort."""
    return compare_snapshots_8616(snapshot_8616(previous), snapshot_8616(current))


#: Causes that make a result invalid: the harness, a proof or the pipeline produced something that cannot stand.
_INVALID_CAUSES_8616: frozenset[FailureCause8616] = frozenset(
    {FailureCause8616.FAILED_CONTROL, FailureCause8616.INVALID_PROOF_BINDING, FailureCause8616.ZERO_MATERIALIZATION}
)


def summary_exit_8616(summary: RunSummary8616) -> int:
    """Map one report to the operator exit code with the precedence 2, 1, 3, 0.

    An unknown inventory can never satisfy a request, so it leaves the work
    incomplete unless something invalid or a demonstrated difference ranks higher.
    """
    causes = {cause for case in summary.cases for cause in case.causes}
    if any(problem.blocks for problem in summary.problems) or causes & _INVALID_CAUSES_8616:
        return EXIT_INVALID
    if FailureCause8616.COUNTEREXAMPLE in causes:
        return EXIT_DIFFERENCE
    if summary.required is None or summary.required.accepted != (summary.required.cases.requested or 0):
        return EXIT_INCOMPLETE
    return EXIT_SATISFIED


def _totals_json_8616(totals: Totals8616) -> dict[str, object]:
    """Return the wire form of one partition; an unavailable size is ``null``."""
    return {
        "requested": totals.requested,
        "pending": totals.pending,
        "running": totals.running,
        "terminal": totals.terminal,
    }


def _scope_json_8616(scope: ScopeTotals8616) -> dict[str, object]:
    """Return the wire form of one scope."""
    return {
        **_totals_json_8616(scope.cases),
        "accepted": scope.accepted,
        "semantic": scope.semantic,
        "resource": scope.resource,
        "undecided": scope.undecided,
    }


def _case_json_8616(case: CaseVerdict8616) -> dict[str, object]:
    """Return the wire form of one case verdict."""
    return {
        "case": case.case,
        "position": case.position,
        "cell": case.cell,
        "required": case.required,
        "state": case.state.value,
        "attempt": case.attempt,
        "history": list(case.history),
        "classifier_exit": case.classifier_exit,
        "controls_satisfied": case.controls_satisfied,
        "accepted": case.accepted,
        "stage": case.stage,
        "verdicts": {name: kind.value for name, kind in case.verdicts},
        "bindings": {name: binding.value for name, binding in case.bindings},
        "failures": [
            {
                "cause": item.cause.value,
                "domain": item.cause.domain.value,
                "obligation": item.obligation,
                "dependency": item.dependency,
                "observation": item.observation,
            }
            for item in case.occurrences
        ],
        "replay": None if case.replay is None else case.replay.value,
        "fallback_used": case.fallback_used,
        "validation": None if case.validation is None else case.validation.value,
        "counters": None if case.counters is None else dataclasses.asdict(case.counters),
        "steps": [[status.value, cause.value] for status, cause in case.steps],
        "milliseconds": case.milliseconds,
        "source_instructions": case.source_instructions,
        "witness": case.has_witness,
        "problems": [
            {"attempt": problem.attempt, "kind": problem.kind.value, "blocks": problem.blocks, "detail": problem.detail}
            for problem in case.problems
        ],
    }


def _reproducer_json_8616(reproducer: Reproducer8616) -> dict[str, object]:
    """Return the wire form of one reproducer."""
    return {
        "case": reproducer.case,
        "attempt": reproducer.attempt,
        "bundle": reproducer.bundle,
        "fixture": reproducer.fixture,
        "instructions": reproducer.instructions,
        "command": list(reproducer.command),
    }


def _group_json_8616(group: FailureGroup8616) -> dict[str, object]:
    """Return the wire form of one failure group; the verdict of every member stays its own."""
    return {
        "stage": group.stage,
        "cause": group.cause.value,
        "domain": group.cause.domain.value,
        "dependency": group.dependency,
        "observation": group.observation,
        "occurrences": group.occurrences,
        "required_cases": group.required_cases,
        "reproduced": group.reproduced,
        "milliseconds": group.milliseconds if group.cost_known else None,
        "cases": [
            {
                "case": member.case,
                "attempt": member.attempt,
                "verdicts": {name: kind.value for name, kind in member.verdicts},
                "accepted": member.accepted,
            }
            for member in group.members
        ],
        "reproducer": _reproducer_json_8616(group.reproducer),
    }


def summary_json_8616(summary: RunSummary8616) -> dict[str, object]:
    """Return the wire form of one report; it is rendered from the same record as the text and the pages."""
    return {
        "schema": "semantic-replay.summary/1",
        "run": summary.run,
        "inventory": summary.inventory_digest,
        "functions": _scope_json_8616(summary.functions),
        "required": None if summary.required is None else _scope_json_8616(summary.required),
        "reconciled": {
            "functions": summary.functions.cases.reconciled(),
            "required": None if summary.required is None else summary.required.cases.reconciled(),
            "cells": {cell.cell: cell.scope.cases.reconciled() for cell in summary.cells},
        },
        "cells": [
            {
                "cell": cell.cell,
                "required": cell.required,
                "cases": list(cell.cases),
                "state": cell.state.value,
                "accepted": cell.accepted,
                **_scope_json_8616(cell.scope),
            }
            for cell in summary.cells
        ],
        "obligations": {kind.value: count for kind, count in summary.obligations},
        "replays": {status.value: count for status, count in summary.replays},
        "replay_observations": summary.replay_observations,
        "queries": {status.value: count for status, count in summary.queries},
        "query_causes": {cause.value: count for cause, count in summary.query_causes},
        "failures": [_group_json_8616(group) for group in summary.groups],
        "first_actionable": None if summary.first_actionable is None else _group_json_8616(summary.first_actionable),
        "problems": [
            {
                "case": problem.case,
                "attempt": problem.attempt,
                "kind": problem.kind.value,
                "blocks": problem.blocks,
                "detail": problem.detail,
            }
            for problem in summary.problems
        ],
        "stop": summary.stop,
        "unlisted": list(summary.unlisted),
        "cases": [_case_json_8616(case) for case in summary.cases],
        "snapshot": snapshot_json_8616(snapshot_8616(summary)),
        "exit": summary_exit_8616(summary),
    }


def comparison_json_8616(comparison: ReportComparison8616) -> dict[str, object]:
    """Return the wire form of one comparison of two reports."""
    return {
        "schema": "semantic-replay.comparison/1",
        "previous_inventory": comparison.previous_inventory,
        "current_inventory": comparison.current_inventory,
        "added": list(comparison.added),
        "removed": list(comparison.removed),
        "regressions": list(comparison.regressions),
        "recoveries": list(comparison.recoveries),
        "new_failures": list(comparison.new_failures),
        "fixed_failures": list(comparison.fixed_failures),
        "accepted_before": comparison.accepted_before,
        "accepted_now": comparison.accepted_now,
        "totals_tie": comparison.totals_tie,
    }


def _partition_text_8616(totals: Totals8616) -> str:
    """Return the text of one partition; an unavailable size reads as unavailable."""

    def size(value: int | None) -> str:
        """Return one size, or say that it is unavailable."""
        return "unavailable" if value is None else str(value)

    return f"requested={size(totals.requested)} pending={size(totals.pending)} running={size(totals.running)} terminal={size(totals.terminal)}"


def _scope_text_8616(scope: ScopeTotals8616) -> str:
    """Return the text of one scope: its partition, the accepted cases and the cases failing in each domain."""
    return f"{_partition_text_8616(scope.cases)} accepted={scope.accepted} semantic={scope.semantic} resource={scope.resource} undecided={scope.undecided}"


def _counts_text_8616[Member8616: StrEnum](counts: Sequence[tuple[Member8616, int]]) -> str:
    """Return the text of one counted line: every member with its count, in its order."""
    return " ".join(f"{member.value}={count}" for member, count in counts)


def summary_text_8616(summary: RunSummary8616, page: Page8616 | None = None) -> list[str]:
    """Return the operator lines of one report and of one page of it, from the record the JSON is rendered from."""
    lines = [
        f"summary: run={summary.run} inventory={'unavailable' if summary.inventory_digest is None else summary.inventory_digest[:12]}",
        f"functions: {_scope_text_8616(summary.functions)}",
        None if summary.required is None else f"required: {_scope_text_8616(summary.required)}",
    ]
    lines += [
        f"cell {cell.cell}: state={cell.state.value} accepted={cell.accepted} required={cell.required} {_scope_text_8616(cell.scope)}"
        for cell in summary.cells
    ]
    lines += [
        f"obligations: {_counts_text_8616(summary.obligations)}",
        f"replays: {_counts_text_8616(summary.replays)} observations={summary.replay_observations}",
        f"queries: {_counts_text_8616(summary.queries)}",
        f"query causes: {_counts_text_8616(summary.query_causes)}",
    ]
    for group in summary.groups:
        detail = "".join(
            part
            for part in (
                f" dependency={group.dependency}" if group.dependency else "",
                f" observation={group.observation}" if group.observation else "",
            )
        )
        names = ",".join(member.case for member in group.members)
        lines.append(
            f"failure {group.stage} {group.cause.value}{detail}: occurrences={group.occurrences} required_cases={group.required_cases} "
            f"reproduced={group.reproduced} ms={'unavailable' if not group.cost_known else f'{group.milliseconds:.1f}'} cases={names}"
        )
    first = summary.first_actionable
    if first is not None:
        reproducer = first.reproducer
        lines.append(
            f"first actionable: {reproducer.case}/{reproducer.attempt} {first.cause.value} bundle={reproducer.bundle} "
            f"fixture={reproducer.fixture or reproducer.case} replay: {' '.join(reproducer.command)}"
        )
    lines += [
        f"problem: {problem.case}/{problem.attempt} {problem.kind.value}{' blocks' if problem.blocks else ''}: {problem.detail}"
        for problem in summary.problems
    ]
    if summary.stop is not None:
        lines.append(f"stop: {summary.stop}")
    if summary.unlisted:
        lines.append(f"unlisted: {' '.join(summary.unlisted)}")
    if page is not None:
        lines.append(f"page: offset={page.offset} limit={page.limit} total={page.total} next={page.next_offset}")
        lines += [
            f"{case.position} {case.case}: {case.state.value} attempt={case.attempt} accepted={case.accepted} "
            f"verdicts={','.join(f'{name}:{kind.value}' for name, kind in case.verdicts) or 'none'} causes={','.join(cause.value for cause in case.causes) or 'none'}"
            for case in page.positions
        ]
    return [line for line in lines if line is not None]
