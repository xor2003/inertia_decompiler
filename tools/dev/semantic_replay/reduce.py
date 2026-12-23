"""Reduce a reproducer one typed instruction at a time under a step budget.

Layer: Tooling/development harness.
Responsibility: remove one instruction from both views of a padded reproducer
while the earliest typed cause, the boundary and the first differing observation
stay the same. A removal is offered only where both sides still hold the same
instruction, which keeps the causal origin in place, and it is accepted only
when the cause survives on the whole original domain and the stored witness
keeps reproducing the difference. Contract observations on which the reduced
source departs from the original are proved and listed, never dropped
silently. A budget stop keeps the last valid reproducer. The reduced pair is
published as a new attempt that names the original fixture and its parent;
the original bundle is never replaced.
"""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Sequence
from typing import Protocol

import z3

from inertia.ir.core import IRInstr
from inertia.validation.symbolic_obligation import (
    ObligationResult8616,
    ObligationStatus8616,
    Z3SolverSession8616,
    check_obligation_8616,
)

from . import SCHEMA_VERSION
from .bundle import (
    AttemptBundle8616,
    ObligationsRecord8616,
    ReplayStatus8616,
    ResultRecord8616,
    WitnessRecord8616,
)
from .check import (
    EXIT_INVALID,
    EXIT_SATISFIED,
    AttemptRecords8616,
    ObligationReport8616,
    cause_record_8616,
    compare_views_8616,
    counts_8616,
    obligation_record_8616,
    premises_8616,
    retained_query_text_8616,
)
from .entry_contract import EntryContract8616
from .fixtures import EncodedViews8616
from .solver import RetainingSolverSession8616

__all__ = [
    "ReductionDecider8616",
    "ReductionReport8616",
    "decide_reduction_pair_8616",
    "reduce_case_8616",
]

_Cause8616 = tuple[str, "str | None"]


class ReductionDecider8616(Protocol):
    """One decision of the source-versus-candidate obligation of a trial pair."""

    def __call__(
        self, source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], session: RetainingSolverSession8616,
        names: tuple[str, ...] | None, pinned: dict[str, int] | None,
    ) -> tuple[ObligationResult8616, tuple[str, ...]]:
        """Return the obligation result and the observation contract it was decided under."""
        ...


@dataclasses.dataclass(frozen=True, )
class ReductionReport8616:
    """Outcome of one reduction: accepted and rejected removals, work done, the retained cause and changed effects."""

    removed: tuple[int, ...]
    rejected: tuple[int, ...]
    changed_observations: tuple[str, ...]
    attempts: int
    stopped_by_budget: bool
    status: str
    first_observation: str | None
    milliseconds: float
    decisions: int


def decide_reduction_pair_8616(
    source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], session: RetainingSolverSession8616,
    names: tuple[str, ...] | None, pinned: dict[str, int] | None, premises: Sequence[tuple[str, z3.BoolRef]] = (),
) -> tuple[ObligationResult8616, tuple[str, ...]]:
    """Encode both views afresh and decide the obligation under one observation contract."""
    views = EncodedViews8616(source, candidate)
    contract = views.observation_names() if names is None else names
    result = compare_views_8616(views, views, session, contract, pinned, premises)
    return result, contract


def _trusted_decider_8616(premises: Sequence[tuple[str, z3.BoolRef]]) -> ReductionDecider8616:
    """Return the real decider bound to the trusted entry assumptions of the case."""

    def decide(
        source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], session: RetainingSolverSession8616,
        names: tuple[str, ...] | None, pinned: dict[str, int] | None,
    ) -> tuple[ObligationResult8616, tuple[str, ...]]:
        return decide_reduction_pair_8616(source, candidate, session, names, pinned, premises)

    return decide


def _cause_8616(result: ObligationResult8616) -> _Cause8616:
    """Return the typed cause a reduction must preserve."""
    return result.status.value, result.first_observation


def _reproduces_8616(result: ObligationResult8616, cause: _Cause8616) -> bool:
    """Return whether one decision still shows the retained difference."""
    return result.status is ObligationStatus8616.COUNTEREXAMPLE and _cause_8616(result) == cause


def _changed_8616(
    source: tuple[IRInstr, ...], reduced: tuple[IRInstr, ...], contract: tuple[str, ...], session: RetainingSolverSession8616,
    premises: Sequence[tuple[str, z3.BoolRef]],
) -> tuple[str, ...]:
    """List contract observations on which the reduced source is not proven to agree with the original.

    A register is observed as state at the boundary, so a removal is judged by
    what it does to that state, never by whether the region still mentions the
    register. Anything short of a proof is listed.
    """
    views = EncodedViews8616(source, reduced)
    changed: list[str] = []
    for name in contract:
        result = check_obligation_8616(
            views.observations(views.source_encoder, (name,)), views.observations(views.candidate_encoder, (name,)),
            domain=list(premises), inputs=[], solver=session, refusals=(views.source.refusal, views.candidate_result.refusal),
        )
        if result.status is not ObligationStatus8616.PROVED:
            changed.append(name)
    return tuple(changed)


def reduce_case_8616(
    source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], *, budget: int, timeout_ms: int = 5000,
    witness: dict[str, int] | None = None, decide: ReductionDecider8616 | None = None, premises: Sequence[tuple[str, z3.BoolRef]] = (),
) -> tuple[ReductionReport8616, tuple[IRInstr, ...], tuple[IRInstr, ...]]:
    """Remove one instruction at a time from the end; keep only cause-preserving removals."""
    if budget <= 0:
        raise ValueError("reduction budget must be a positive number of attempts")
    if len(source) != len(candidate):
        raise ValueError("reduction needs instruction-aligned views of the same length")
    session = Z3SolverSession8616(timeout_ms)
    decide_pair = _trusted_decider_8616(premises) if decide is None else decide
    started = time.perf_counter()
    retained, contract = decide_pair(source, candidate, session, None, None)
    cause = _cause_8616(retained)
    if not _reproduces_8616(retained, cause):
        raise ValueError(f"the original pair shows no counterexample: {retained.status.value} {retained.first_observation}")
    if witness is not None and not _reproduces_8616(decide_pair(source, candidate, session, contract, witness)[0], cause):
        raise ValueError("the stored witness no longer reproduces the original difference")
    kept_source, kept_candidate = list(source), list(candidate)
    removed: list[int] = []
    rejected: list[int] = []
    attempts = 0
    stopped_by_budget = False
    for index in range(len(source) - 1, -1, -1):
        if attempts >= budget:
            stopped_by_budget = True
            break
        attempts += 1
        if kept_source[index] != kept_candidate[index]:
            rejected.append(index)
            continue
        trial_source, trial_candidate = kept_source[:index] + kept_source[index + 1:], kept_candidate[:index] + kept_candidate[index + 1:]
        trial = decide_pair(tuple(trial_source), tuple(trial_candidate), session, contract, None)[0]
        if not _reproduces_8616(trial, cause):
            rejected.append(index)
            continue
        if witness is not None and not _reproduces_8616(decide_pair(tuple(trial_source), tuple(trial_candidate), session, contract, witness)[0], cause):
            rejected.append(index)
            continue
        kept_source, kept_candidate = trial_source, trial_candidate
        removed.append(index)
    reduced = tuple(kept_source)
    changed = _changed_8616(source, reduced, contract, session, premises)
    return (
        ReductionReport8616(
            tuple(removed), tuple(rejected), changed, attempts, stopped_by_budget, cause[0], cause[1],
            (time.perf_counter() - started) * 1000.0, len(session.queries),
        ),
        reduced, tuple(kept_candidate),
    )


def reduced_records_8616(
    parent: AttemptBundle8616, report: ReductionReport8616, kept_source: tuple[IRInstr, ...], kept_candidate: tuple[IRInstr, ...],
    session: RetainingSolverSession8616, contract: EntryContract8616, stage: str, budget: int,
    original: tuple[tuple[IRInstr, ...], tuple[IRInstr, ...]] | None = None,
) -> AttemptRecords8616:
    """Decide the reduced pair afresh and assemble the records of the reduced attempt.

    The neighbor is the reduced source against itself, the mutant the
    reduced source against the reduced candidate; when the original pair is
    given it is decided again in the same session, so one record holds the
    same cause for the original input and for the slice, each with the time
    it took. The original bundle stays the evidence of the unreduced
    failure: the new records name it as the original fixture and link to its
    attempt.
    """
    if parent.witness is None:
        raise ValueError("a reduction needs the decoded witness of its parent attempt")
    views, lost = EncodedViews8616(kept_source, kept_source), EncodedViews8616(kept_source, kept_candidate)
    trusted = contract.domain_constraints(dict(views.inputs()))
    names = parent.obligations[0].observations if parent.obligations else views.observation_names()
    premises = premises_8616(views, contract)
    started = time.perf_counter()
    identity = ObligationReport8616(
        "reduced_identity", "proved", compare_views_8616(views, views, session, names, premises=trusted),
        kept_source, kept_source, names, premises, None, (),
    )
    neighbor_ms = (time.perf_counter() - started) * 1000.0
    start = len(session.queries)
    started = time.perf_counter()
    difference = ObligationReport8616(
        "reduced_difference", "counterexample",
        compare_views_8616(lost, lost, session, names, premises=trusted),
        kept_source, kept_candidate, names, premises, None, tuple(session.queries[start:]),
    )
    timings: list[tuple[str, float]] = [("neighbor_ms", neighbor_ms), ("mutant_ms", (time.perf_counter() - started) * 1000.0)]
    # The cause the reduction kept for the original input, replaced by the one its rerun decided when there is a rerun.
    original_cause = f"{report.status}/{report.first_observation}"
    obligations = (identity, difference)
    if original is not None:
        original_source, original_candidate = original
        original_views, original_lost = EncodedViews8616(original_source, original_source), EncodedViews8616(original_source, original_candidate)
        original_names = parent.obligations[0].observations if parent.obligations else original_views.observation_names()
        original_trusted = contract.domain_constraints(dict(original_views.inputs()))
        start = len(session.queries)
        started = time.perf_counter()
        rerun = ObligationReport8616(
            "original_difference", "counterexample",
            compare_views_8616(original_lost, original_lost, session, original_names, premises=original_trusted),
            original_source, original_candidate, original_names, premises_8616(original_views, contract), None, tuple(session.queries[start:]),
        )
        timings.append(("original_ms", (time.perf_counter() - started) * 1000.0))
        obligations = (*obligations, rerun)
        original_cause = f"{rerun.result.status.value}/{rerun.result.first_observation}"
    case = parent.manifest.case
    reduced_fixture = f"{case}-reduced-{parent.manifest.attempt}"
    satisfied = all(item.result.status.value == item.expected for item in obligations)
    code = EXIT_SATISFIED if satisfied else EXIT_INVALID
    witness = WitnessRecord8616(
        SCHEMA_VERSION, "", case, "", "reduced_difference", parent.witness.inputs, parent.witness.definedness,
        (*parent.witness.pinned_assumptions, f"reduced_from:{parent.manifest.attempt}"), difference.result.status,
        difference.result.first_observation, case, reduced_fixture, (), (), contract.name,
    )
    result = ResultRecord8616(
        SCHEMA_VERSION, "", case, "", stage, "reduce", cause_record_8616(obligations, stage),
        tuple((item.name, item.result.status.value) for item in obligations), ReplayStatus8616.NOT_REQUESTED, "", (),
        code, satisfied, ("typed-ir:reduced-source->reduced-candidate",), counts_8616(obligations), code,
        (("reduce_ms", report.milliseconds), ("decisions", float(report.decisions)), *timings), (), (),
        (
            ("parent_attempt", parent.manifest.attempt), ("budget", str(budget)), ("attempts", str(report.attempts)),
            ("budget_stop", str(report.stopped_by_budget)), ("removed", ",".join(map(str, report.removed))),
            ("rejected", ",".join(map(str, report.rejected))), ("changed_observations", ",".join(report.changed_observations)),
            ("original_cause", original_cause),
            ("reduced_cause", f"{difference.result.status.value}/{difference.result.first_observation}"),
        ),
    )
    return AttemptRecords8616(
        ObligationsRecord8616(SCHEMA_VERSION, "", case, "", tuple(obligation_record_8616(item) for item in obligations)),
        witness, result, retained_query_text_8616(obligations),
    )
