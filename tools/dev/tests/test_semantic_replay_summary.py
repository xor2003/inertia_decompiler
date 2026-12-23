"""Typed reports of a run: reconciliation, distinct denominators, failure groups, pages and comparison.

Controls: the four-function example of the design is the golden report, every
known scope reconciles, unknown totals read as unavailable and duplicate
attempts never raise coverage; conditional and bounded checks stay apart
from unconditional proofs. The human summary and the JSON agree, pages of
the frozen inventory have no gaps or duplicates across restarts, ties keep
a stable identity and two inventories are compared by membership,
regressions and recoveries even when the totals tie. Fewer unknowns never
raise the accepted count on their own; a missing required function, a proof
without supporting evidence and classified facts that were never
materialized stay visible failures; resource and semantic causes have
separate totals and the classifier results are unchanged. The first
actionable failure replays from the report in a fresh process, failures are
grouped by cause without merging verdicts, and corrupt or absent evidence
is a typed problem. One mixed fixture covers every proof outcome, replay
status and solver termination through an interruption, a recovery and a
retry.
"""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence

import pytest

from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationStatus8616,
    QueryCause8616,
    QueryStatus8616,
)
from tools.dev.semantic_replay import SCHEMA_VERSION
from tools.dev.semantic_replay.bundle import (
    AttemptBundle8616,
    AttemptKind8616,
    InventoryState8616,
    ManifestRecord8616,
    ObligationRecord8616,
    PremiseRecord8616,
    Provenance8616,
    QueryRecord8616,
    QueryStepWire8616,
    ReplayStatus8616,
    ResultRecord8616,
    ViewReference8616,
    WitnessRecord8616,
    attempt_names_8616,
    load_attempt_8616,
    publish_attempt_8616,
)
from tools.dev.semantic_replay.check import (
    EXIT_DIFFERENCE,
    EXIT_INCOMPLETE,
    EXIT_INVALID,
    EXIT_SATISFIED,
    CaseReport8616,
    attempt_records_8616,
    run_case,
)
from tools.dev.semantic_replay.exit_codes import EXIT_RESOURCE
from tools.dev.semantic_replay.summary import (
    CauseDomain8616,
    CollectedRun8616,
    EvidenceProblem8616,
    EvidenceProblemKind8616,
    FactCounters8616,
    FailureCause8616,
    ProofBinding8616,
    RunSummary8616,
    SelectedEvidence8616,
    Totals8616,
    ValidationOutcome8616,
    VerdictClass8616,
    collect_8616,
    compare_reports_8616,
    compare_snapshots_8616,
    fact_counters_8616,
    page_8616,
    proof_binding_8616,
    snapshot_8616,
    snapshot_from_json_8616,
    snapshot_json_8616,
    summarize_8616,
    summary_exit_8616,
    summary_json_8616,
    summary_text_8616,
    validation_outcome_8616,
    verdict_class_8616,
)
from tools.dev.semantic_replay.sweep import SweepCell8616, SweepInventory8616

RUN_8616 = pathlib.Path("/reports/run")
_CAUSES_8616: dict[QueryStatus8616, QueryCause8616] = {
    QueryStatus8616.NOT_RUN: QueryCause8616.NOT_RUN,
    QueryStatus8616.SAT: QueryCause8616.DECIDED,
    QueryStatus8616.UNSAT: QueryCause8616.DECIDED,
    QueryStatus8616.UNKNOWN: QueryCause8616.SOLVER_UNKNOWN,
    QueryStatus8616.TIMEOUT: QueryCause8616.SOLVER_TIMEOUT,
    QueryStatus8616.UNAVAILABLE: QueryCause8616.SOLVER_UNAVAILABLE,
    QueryStatus8616.ERROR: QueryCause8616.SOLVER_EXCEPTION,
}
DIGEST_8616 = "d" * 64
GOLDEN_8616 = SweepInventory8616((SweepCell8616("four", ("countered", "proved", "undecided", "waiting")),))


@pytest.fixture(autouse=True)
def repository_on_path_8616() -> None:
    """Let every fresh process import the repository; pytest restores the environment afterwards."""
    os.environ["PYTHONPATH"] = str(pathlib.Path(__file__).resolve().parents[3])


@pytest.fixture(scope="module")
def template() -> CaseReport8616:
    """Evaluate one real case once; the rows that need published evidence publish its records."""
    return run_case("adc16-carry", stage="widening")


def _step(status: QueryStatus8616, cause: QueryCause8616 | None = None, milliseconds: float = 1.0) -> QueryStepWire8616:
    """Return one solver step; its cause follows its status unless a row names another."""
    return QueryStepWire8616(status, cause or _CAUSES_8616[status], "", milliseconds)


def _query(difference: QueryStatus8616 = QueryStatus8616.NOT_RUN, feasibility: QueryStatus8616 = QueryStatus8616.NOT_RUN, premise: QueryStatus8616 | None = None, digest: str | None = DIGEST_8616) -> QueryRecord8616:
    """Return the query evidence of one obligation; a proof by query needs a refuted difference over a reachable domain."""
    return QueryRecord8616(_step(feasibility), _step(difference), None if premise is None else _step(premise), digest, 4, None, "test record", ())


def _proved_query_8616() -> QueryRecord8616:
    """Return the query evidence of one unconditional proof."""
    return _query(QueryStatus8616.UNSAT, QueryStatus8616.SAT)


def _view(instructions: int = 3) -> ViewReference8616:
    """Return one typed region reference of the given size."""
    return ViewReference8616("typed-ir", DIGEST_8616, instructions, "0x100", "0x104")


def _obligation(
    name: str, status: ObligationStatus8616, *, method: ComparisonMethod8616 = ComparisonMethod8616.DIRECT_QUERY, expected: str | None = None, premises: Sequence[PremiseRecord8616] = (),
    lemma_id: str | None = None, query: QueryRecord8616 | None = None, refusal_kind: str | None = None, observation: str | None = None, instructions: int = 3,
    candidate: ViewReference8616 | None = None,
) -> ObligationRecord8616:
    """Return one obligation record; its evidence is the given query or the evidence its status usually carries."""
    if query is None:
        if status is ObligationStatus8616.PROVED:
            query = _proved_query_8616()
        elif status is ObligationStatus8616.COUNTEREXAMPLE:
            query = _query(QueryStatus8616.SAT, QueryStatus8616.SAT)
        elif status is ObligationStatus8616.INFEASIBLE:
            query = _query(QueryStatus8616.NOT_RUN, QueryStatus8616.UNSAT)
        elif status is ObligationStatus8616.INCONCLUSIVE:
            query = _query(QueryStatus8616.UNKNOWN, QueryStatus8616.SAT)
        elif status is ObligationStatus8616.LIMIT:
            query = _query(QueryStatus8616.TIMEOUT, QueryStatus8616.SAT)
        elif status is ObligationStatus8616.ERROR:
            query = _query(QueryStatus8616.ERROR, QueryStatus8616.SAT)
        else:
            query = _query()
    return ObligationRecord8616(
        name, expected, status, method, observation, ("dx",) if observation else (), _view(instructions), candidate or _view(instructions), tuple(premises), (), (), lemma_id, query,
        refusal_kind, None if refusal_kind is None else f"{refusal_kind}: test refusal", None if refusal_kind is None else 2,
    )


def _bundle(
    case: str, attempt: str, obligations: Sequence[ObligationRecord8616], *, stage: str = "widening", exit: int = EXIT_SATISFIED, replay: ReplayStatus8616 = ReplayStatus8616.NOT_REQUESTED,
    observed: Sequence[tuple[str, int]] = (), counts: Sequence[tuple[str, int]] = (), details: Sequence[tuple[str, str]] = (), kind: AttemptKind8616 = AttemptKind8616.CHECK,
    parent: str | None = None, timing: Sequence[tuple[str, float]] = (("total", 5.0),), witness: WitnessRecord8616 | None = None,
) -> AttemptBundle8616:
    """Return one attempt bundle as a producer would have published it; the controls were satisfied exactly when the exit says so."""
    controls = exit == EXIT_SATISFIED
    return AttemptBundle8616(
        RUN_8616 / case / attempt,
        ManifestRecord8616(SCHEMA_VERSION, "run", case, attempt, kind, parent, (), "be63aa309", (), (), (), (), (), ()),
        tuple(obligations),
        witness,
        ResultRecord8616(
            SCHEMA_VERSION, "run", case, attempt, stage, "focused", None, tuple((item.name, item.status.value) for item in obligations), replay, "", tuple(observed), exit, controls, (), tuple(counts),
            exit, tuple(timing), (), (), tuple(details),
        ),
        None,
    )


def _evidence(case: str, selected: AttemptBundle8616 | None = None, observations: Sequence[AttemptBundle8616] = (), history: Sequence[str] | None = None, problems: Sequence[EvidenceProblem8616] = ()) -> SelectedEvidence8616:
    """Return the collected evidence of one case; its history names the selected and the observing attempts when no other is given."""
    names = tuple(sorted({*(item.manifest.attempt for item in observations), *((selected.manifest.attempt,) if selected is not None else ())}))
    return SelectedEvidence8616(case, selected, tuple(observations), tuple(history) if history is not None else names, tuple(problems))


def _collected(evidence: Sequence[SelectedEvidence8616], inventory: SweepInventory8616 | None, published: Sequence[str] | None = None) -> CollectedRun8616:
    """Return the collected run of the given evidence, with or without a frozen inventory."""
    return CollectedRun8616(RUN_8616, "run", inventory, tuple(evidence), tuple(published) if published is not None else tuple(item.case for item in evidence))


def _golden_evidence_8616() -> tuple[SelectedEvidence8616, ...]:
    """Return the four required functions of the design: one proved, one with a counterexample, one inconclusive and one pending."""
    return (
        _evidence("countered", _bundle("countered", "a0001", [_obligation("mutant", ObligationStatus8616.COUNTEREXAMPLE, observation="dx")], exit=EXIT_DIFFERENCE)),
        _evidence("proved", _bundle("proved", "a0001", [_obligation("identity", ObligationStatus8616.PROVED)])),
        _evidence("undecided", _bundle("undecided", "a0001", [_obligation("identity", ObligationStatus8616.INCONCLUSIVE, observation="dx")], exit=EXIT_INCOMPLETE)),
        _evidence("waiting"),
    )


def _line(lines: Sequence[str], prefix: str) -> str:
    """Return the one line that starts with a prefix."""
    found = [line for line in lines if line.startswith(prefix)]
    assert len(found) == 1, (prefix, found)
    return found[0]


def _fields(line: str) -> dict[str, float]:
    """Return every ``name=value`` pair of one operator line with its value as a number."""
    return {name: float(value) for name, value in re.findall(r"(\w+)=(-?\d+(?:\.\d+)?)", line)}


def _zeroes_8616(excepted: Mapping[object, int], order: Sequence[object]) -> dict[object, int]:
    """Return one count for every member of an order: the given one, or zero."""
    return {member: dict(excepted).get(member, 0) for member in order}


def test_the_four_function_example_is_the_golden_report() -> None:
    summary = summarize_8616(_collected(_golden_evidence_8616(), GOLDEN_8616))
    assert summary.functions.cases == Totals8616(4, 1, 0, 3) and summary.functions.accepted == 1
    assert summary.functions.semantic == 1 and summary.functions.undecided == 1 and summary.functions.resource == 0
    assert summary.required == summary.functions and summary.cells[0].state is InventoryState8616.PENDING and not summary.cells[0].accepted
    assert dict(summary.obligations) == _zeroes_8616({VerdictClass8616.PROVED: 1, VerdictClass8616.COUNTEREXAMPLE: 1, VerdictClass8616.INCONCLUSIVE: 1}, tuple(VerdictClass8616))
    assert summary.replay_observations == 0 and set(dict(summary.replays).values()) == {0}
    assert _line(summary_text_8616(summary), "functions:") == "functions: requested=4 pending=1 running=0 terminal=3 accepted=1 semantic=1 resource=0 undecided=1"
    # A reproduced counterexample adds one replay observation; it changes neither the denominator nor the accepted cell count.
    countered, proved, undecided, waiting = _golden_evidence_8616()
    replayed = dataclasses.replace(
        countered, observations=(_bundle("countered", "a0002", (), replay=ReplayStatus8616.REPRODUCED, observed=(("dx", 1),), kind=AttemptKind8616.REPLAY, parent="a0001"),)
    )
    after = summarize_8616(_collected((replayed, proved, undecided, waiting), GOLDEN_8616))
    assert after.functions == summary.functions and after.obligations == summary.obligations and after.cells == summary.cells
    assert dict(after.replays)["reproduced"] == 1 and after.replay_observations == 1
    assert after.cases[0].replay is ReplayStatus8616.REPRODUCED and after.cases[0].accepted is False


def test_every_known_scope_reconciles_and_an_unknown_inventory_stays_unavailable() -> None:
    evidence = _golden_evidence_8616()
    summary = summarize_8616(_collected(evidence, GOLDEN_8616))
    wire = summary_json_8616(summary)
    assert wire["reconciled"] == {"functions": True, "required": True, "cells": {"four": True}}
    assert summary.functions.cases.reconciled() is True and all(cell.scope.cases.reconciled() is True for cell in summary.cells)
    # Without a frozen inventory nothing says how many cases were requested or still wait; what ran is known and the report stays incomplete.
    unknown = summarize_8616(_collected(evidence, None))
    assert unknown.inventory_digest is None and unknown.required is None and unknown.cells == () and unknown.unlisted == ()
    assert unknown.functions.cases == Totals8616(None, None, None, 3) and unknown.functions.cases.reconciled() is None
    assert unknown.functions.accepted == 1 and [case.verdicts for case in unknown.cases] == [case.verdicts for case in summary.cases]
    wire = summary_json_8616(unknown)
    assert wire["inventory"] is None and wire["required"] is None and wire["reconciled"] == {"functions": None, "required": None, "cells": {}}
    assert _line(summary_text_8616(unknown), "functions:") == "functions: requested=unavailable pending=unavailable running=unavailable terminal=3 accepted=1 semantic=1 resource=0 undecided=1"
    assert summary_exit_8616(unknown) == EXIT_DIFFERENCE  # a demonstrated difference ranks above the incomplete request
    quiet = summarize_8616(_collected((_evidence("proved", _case_bundle("proved", _good(), EXIT_SATISFIED)),), None))
    assert quiet.functions.cases == Totals8616(None, None, None, 1) and quiet.functions.accepted == 1 and summary_exit_8616(quiet) == EXIT_INCOMPLETE
    # A case published outside a frozen inventory is listed and never counted.
    narrower = summarize_8616(_collected(evidence, SweepInventory8616((SweepCell8616("one", ("proved",)),))))
    assert narrower.unlisted == ("countered", "undecided", "waiting") and narrower.functions.cases == Totals8616(1, 0, 0, 1) and narrower.functions.accepted == 1


@pytest.mark.parametrize(
    "obligation",
    [
        _obligation("gap", ObligationStatus8616.PROVED, premises=(PremiseRecord8616("gap:t1@0", "missing-live-input", "reader@0x100", 16),)),
        _obligation("lemma", ObligationStatus8616.PROVED, method=ComparisonMethod8616.INSTANTIATED_LEMMA, lemma_id="copy-identity"),
        _obligation("reused", ObligationStatus8616.PROVED, method=ComparisonMethod8616.PRIOR_PROOF_REUSE, lemma_id="copy-identity"),
    ],
    ids=["missing-live-input", "instantiated-lemma", "prior-proof-reuse"],
)
def test_a_proof_that_relies_on_a_premise_or_a_lemma_is_conditional(obligation: ObligationRecord8616) -> None:
    assert verdict_class_8616(obligation) is VerdictClass8616.CONDITIONAL and proof_binding_8616(obligation) is ProofBinding8616.VALID


@pytest.mark.parametrize(
    "obligation",
    [
        _obligation("replay", ObligationStatus8616.PROVED, method=ComparisonMethod8616.CONCRETE_REPLAY),
        _obligation("vector", ObligationStatus8616.PROVED, method=ComparisonMethod8616.INVARIANT),
    ],
    ids=["concrete-replay", "hand-worked-vector"],
)
def test_a_check_of_one_concrete_input_is_bounded(obligation: ObligationRecord8616) -> None:
    assert verdict_class_8616(obligation) is VerdictClass8616.BOUNDED and proof_binding_8616(obligation) is ProofBinding8616.VALID


def test_conditional_and_bounded_checks_stay_apart_from_unconditional_proofs() -> None:
    obligations = (
        _obligation("direct", ObligationStatus8616.PROVED),
        _obligation("structural", ObligationStatus8616.PROVED, method=ComparisonMethod8616.INVARIANT, lemma_id="copy-identity", query=_query()),
        _obligation("entry", ObligationStatus8616.PROVED, premises=(PremiseRecord8616("entry:ax", "free-input", "symbolic-entry-state", 16), PremiseRecord8616("ds", "entry-contract", "real-mode", None))),
        _obligation("gap", ObligationStatus8616.PROVED, premises=(PremiseRecord8616("gap:t1@0", "missing-live-input", "reader@0x100", 16),)),
        _obligation("lemma", ObligationStatus8616.PROVED, method=ComparisonMethod8616.INSTANTIATED_LEMMA, lemma_id="copy-identity"),
        _obligation("reused", ObligationStatus8616.PROVED, method=ComparisonMethod8616.PRIOR_PROOF_REUSE, lemma_id="copy-identity"),
        _obligation("replay", ObligationStatus8616.PROVED, method=ComparisonMethod8616.CONCRETE_REPLAY),
        _obligation("vector", ObligationStatus8616.PROVED, method=ComparisonMethod8616.INVARIANT),
    )
    summary = summarize_8616(_collected((_evidence("mix", _bundle("mix", "a0001", obligations)),), SweepInventory8616((SweepCell8616("one", ("mix",)),))))
    assert [kind for _name, kind in summary.cases[0].verdicts] == [VerdictClass8616.PROVED, VerdictClass8616.PROVED, VerdictClass8616.PROVED] + [VerdictClass8616.CONDITIONAL] * 3 + [VerdictClass8616.BOUNDED] * 2
    assert dict(summary.obligations) == _zeroes_8616({VerdictClass8616.PROVED: 3, VerdictClass8616.CONDITIONAL: 3, VerdictClass8616.BOUNDED: 2}, tuple(VerdictClass8616))
    assert "proved=3 conditional=3 bounded=2 counterexample=0" in _line(summary_text_8616(summary), "obligations:")


def test_duplicate_attempts_and_observers_never_increase_coverage() -> None:
    newest = _bundle("again", "a0003", [_obligation("identity", ObligationStatus8616.PROVED)])
    evidence = _evidence(
        "again", newest,
        observations=(
            _bundle("again", "a0002", (), replay=ReplayStatus8616.REPRODUCED, observed=(("dx", 1),), kind=AttemptKind8616.REPLAY, parent="a0001"),
            _bundle("again", "a0004", [], replay=ReplayStatus8616.MISMATCH_WITH_MODEL, observed=(("dx", 1),), kind=AttemptKind8616.REPLAY, parent="a0003"),
        ),
        history=("a0001", "a0002", "a0003", "a0004"),
    )
    summary = summarize_8616(_collected((evidence,), SweepInventory8616((SweepCell8616("one", ("again",)),))))
    assert summary.functions.cases == Totals8616(1, 0, 0, 1) and summary.functions.accepted == 1 and dict(summary.obligations)["proved"] == 1
    case = summary.cases[0]
    assert case.attempt == "a0003" and case.history == ("a0001", "a0002", "a0003", "a0004") and case.replay is ReplayStatus8616.MISMATCH_WITH_MODEL
    assert dict(summary.replays)["reproduced"] == 0 and summary.replay_observations == 2  # the observer of the superseded attempt still counts as an observation


def _cell(name: str, cases: Sequence[str], required: bool = True) -> SweepCell8616:
    """Return one cell of a frozen inventory."""
    return SweepCell8616(name, tuple(cases), required=required)


def _good() -> ObligationRecord8616:
    """Return one obligation that was proved unconditionally."""
    return _obligation("identity", ObligationStatus8616.PROVED)


def _counter(observation: str = "dx", instructions: int = 3) -> ObligationRecord8616:
    """Return one obligation with a counterexample no control expects."""
    return _obligation("mutant", ObligationStatus8616.COUNTEREXAMPLE, observation=observation, instructions=instructions)


def _witness(case: str, reduced: str | None = None) -> WitnessRecord8616:
    """Return one decoded counterexample of a case, naming its original and reduced fixtures."""
    return WitnessRecord8616(SCHEMA_VERSION, "run", case, "a0001", "mutant", (), (), (), ObligationStatus8616.COUNTEREXAMPLE, "dx", f"{case}-fixture", reduced, (), (), "contract")


def _replay(case: str, status: ReplayStatus8616, observed: Sequence[tuple[str, int]] = (("dx", 1),)) -> AttemptBundle8616:
    """Return the replay observation of the selected attempt of one case."""
    return _bundle(case, "a0002", [], replay=status, observed=observed, kind=AttemptKind8616.REPLAY, parent="a0001")


def test_the_human_summary_and_the_json_report_agree() -> None:
    evidence = (
        *_golden_evidence_8616(),
        _evidence("limited", _bundle("limited", "a0001", [_obligation("identity", ObligationStatus8616.LIMIT, observation="dx")], exit=EXIT_INCOMPLETE)),
    )
    inventory = SweepInventory8616((_cell("four", ("countered", "limited", "proved", "undecided")), _cell("optional", ("waiting",), required=False)))
    summary = summarize_8616(_collected(evidence, inventory))
    wire = summary_json_8616(summary)
    page = page_8616(summary, 1, 2)
    text = summary_text_8616(summary, page)
    assert _fields(_line(text, "functions:")) == {name: wire["functions"][name] for name in ("requested", "pending", "running", "terminal", "accepted", "semantic", "resource", "undecided")}
    assert _fields(_line(text, "required:")) == {name: wire["required"][name] for name in ("requested", "pending", "running", "terminal", "accepted", "semantic", "resource", "undecided")}
    assert _fields(_line(text, "obligations:")) == wire["obligations"] and _fields(_line(text, "replays:"))["observations"] == wire["replay_observations"]
    assert _fields(_line(text, "queries:")) == wire["queries"] and _fields(_line(text, "query causes:")) == wire["query_causes"]
    assert {name: _fields(_line(text, f"cell {name}:")) for name in ("four", "optional")} == {cell["cell"]: {name: cell[name] for name in _fields(_line(text, "functions:"))} for cell in wire["cells"]}
    assert _fields(_line(text, "page:")) == {"offset": page.offset, "limit": page.limit, "total": page.total, "next": 3.0}
    assert [line.split(" ", 2)[1].rstrip(":") for line in text if line[:1].isdigit()] == [case.case for case in page.positions]
    for group in wire["failures"]:
        line = _line(text, f"failure {group['stage']} {group['cause']}")
        assert _fields(line) == {**{name: group[name] for name in ("occurrences", "required_cases", "reproduced")}, "ms": group["milliseconds"]}
        assert line.endswith("cases=" + ",".join(member["case"] for member in group["cases"]))
    assert wire["exit"] == summary_exit_8616(summary)


def test_pages_of_the_frozen_inventory_have_no_gaps_or_duplicates_across_restarts() -> None:
    names = ("c03", "a12", "b01", "d10", "e07", "f09", "g04", "h02", "i11")
    inventory = SweepInventory8616((_cell("late", ("i11", "h02", "g04")), _cell("early", ("c03", "a12", "b01", "d10", "e07", "f09"))))
    evidence = tuple(
        _evidence(name, None if index % 4 == 3 else _bundle(name, "a0001", [_good() if index % 2 else _counter()], exit=EXIT_SATISFIED if index % 2 else EXIT_DIFFERENCE))
        for index, name in enumerate(reversed(names))
    )
    summary = summarize_8616(_collected(evidence, inventory))
    assert [case.case for case in summary.cases] == sorted(names) and [case.position for case in summary.cases] == list(range(len(names)))
    for limit in (1, 2, 3, 5, 8, 20):
        offset, seen = 0, []
        while True:
            page = page_8616(summary, offset, limit)
            assert (page.offset, page.limit, page.total) == (offset, limit, len(names))
            seen += [case.case for case in page.positions]
            if page.next_offset is None:
                break
            assert page.next_offset == offset + len(page.positions)
            offset = page.next_offset
        assert seen == sorted(names)
    # A restart lists the directory in another order; the pages are the same.
    again = summarize_8616(_collected(tuple(reversed(evidence)), inventory))
    assert summary_json_8616(again) == summary_json_8616(summary)
    for offset, limit in ((-1, 20), (0, 0), (0, -3)):
        with pytest.raises(ValueError, match="offset"):
            page_8616(summary, offset, limit)


def test_ties_keep_a_stable_identity_inside_groups_and_between_them() -> None:
    undecided = _obligation("identity", ObligationStatus8616.INCONCLUSIVE, observation="dx")
    limited = _obligation("identity", ObligationStatus8616.LIMIT, observation="dx")
    evidence = (
        _evidence("zeta", _bundle("zeta", "a0001", [undecided], exit=EXIT_INCOMPLETE)),
        _evidence("alpha", _bundle("alpha", "a0001", [undecided], exit=EXIT_INCOMPLETE)),
        _evidence("mid", _bundle("mid", "a0001", [limited], exit=EXIT_INCOMPLETE)),
        _evidence("ax", _bundle("ax", "a0001", [_obligation("identity", ObligationStatus8616.LIMIT, observation="cf")], exit=EXIT_INCOMPLETE)),
    )
    summary = summarize_8616(_collected(evidence, SweepInventory8616((_cell("ties", ("zeta", "alpha", "mid", "ax")),))))
    keys = [(group.stage, group.cause.value, group.dependency, group.observation) for group in summary.groups]
    assert keys == [("widening", "inconclusive", None, "dx"), ("widening", "limit", None, "cf"), ("widening", "limit", None, "dx")]
    assert [member.case for member in summary.groups[0].members] == ["alpha", "zeta"]
    assert [(item["stage"], item["cause"], item["observation"]) for item in summary_json_8616(summary)["failures"]] == [("widening", "inconclusive", "dx"), ("widening", "limit", "cf"), ("widening", "limit", "dx")]


def _case_bundle(case: str, obligation: ObligationRecord8616, exit: int) -> AttemptBundle8616:
    """Return one accepted or rejected single-obligation attempt of one named case."""
    return _bundle(case, "a0001", [obligation], exit=exit)


def test_two_reports_are_compared_by_membership_regressions_and_recoveries_even_when_the_totals_tie() -> None:
    def summary_of(cells: Sequence[SweepCell8616], evidence: Sequence[SelectedEvidence8616]) -> RunSummary8616:
        return summarize_8616(_collected(evidence, SweepInventory8616(tuple(cells))))

    # x was whole and y broke; then y was whole and x broke: one failure either way, different cases.
    before = summary_of((_cell("pair", ("x", "y")),), (_evidence("x", _case_bundle("x", _good(), EXIT_SATISFIED)), _evidence("y", _case_bundle("y", _counter(), EXIT_DIFFERENCE))))
    after = summary_of((_cell("pair", ("x", "y")),), (_evidence("x", _case_bundle("x", _counter(), EXIT_DIFFERENCE)), _evidence("y", _case_bundle("y", _good(), EXIT_SATISFIED))))
    comparison = compare_reports_8616(before, after)
    assert comparison.totals_tie and (comparison.regressions, comparison.recoveries, comparison.new_failures, comparison.fixed_failures) == (("x",), ("y",), ("x",), ("y",))
    assert comparison.added == () and comparison.removed == ()
    # Membership changes are listed apart from verdict changes.
    wider = summary_of((_cell("pair", ("x", "y", "z")),), (_evidence("x", _case_bundle("x", _counter(), EXIT_DIFFERENCE)), _evidence("y", _case_bundle("y", _good(), EXIT_SATISFIED)), _evidence("z")))
    comparison = compare_reports_8616(after, wider)
    assert (comparison.added, comparison.removed, comparison.regressions, comparison.recoveries, comparison.new_failures) == (("z",), (), (), (), ())
    narrower = summary_of((_cell("pair", ("x",)),), (_evidence("x", _case_bundle("x", _good(), EXIT_SATISFIED)),))
    comparison = compare_reports_8616(wider, narrower)
    assert (comparison.removed, comparison.recoveries, comparison.accepted_now) == (("y", "z"), ("x",), 1)
    # The snapshot survives the wire, so a report saved earlier compares with a later one.
    shipped = json.loads(json.dumps(snapshot_json_8616(snapshot_8616(after))))
    assert snapshot_from_json_8616(shipped) == snapshot_8616(after)
    assert compare_snapshots_8616(snapshot_from_json_8616(shipped), snapshot_8616(wider)) == compare_reports_8616(after, wider)
    with pytest.raises(ValueError, match="malformed snapshot case"):
        snapshot_from_json_8616({"inventory": None, "cases": [{"case": "x"}]})


def test_fewer_unknowns_never_raise_the_accepted_count_on_their_own() -> None:
    inventory = SweepInventory8616((_cell("pair", ("proved", "waited")), _cell("spare", ("spare",), required=False)))
    proved, spare = _evidence("proved", _case_bundle("proved", _good(), EXIT_SATISFIED)), _evidence("spare")
    before = summarize_8616(_collected((proved, _evidence("waited"), spare), inventory))
    assert before.functions.cases == Totals8616(3, 2, 0, 1) and before.functions.accepted == 1 and before.functions.undecided == 0
    assert before.cases[2].causes == (FailureCause8616.MISSING_REQUIRED,) and before.cases[1].causes == ()  # an optional case that is missing fails nothing
    running = summarize_8616(_collected((proved, _evidence("waited"), spare), inventory), running=("waited",))
    assert running.functions.cases == Totals8616(3, 1, 1, 1) and running.cases[2].state is InventoryState8616.RUNNING and running.cases[2].causes == ()
    decided = _evidence("waited", _case_bundle("waited", _obligation("identity", ObligationStatus8616.INCONCLUSIVE, observation="dx"), EXIT_INCOMPLETE))
    after = summarize_8616(_collected((proved, decided, spare), inventory))
    assert after.functions.cases == Totals8616(3, 1, 0, 2) and after.functions.accepted == 1  # one unknown fewer, nothing more accepted
    assert after.cases[2].causes == (FailureCause8616.INCONCLUSIVE,) and after.functions.undecided == 1
    comparison = compare_reports_8616(before, after)
    assert comparison.recoveries == () and comparison.regressions == () and comparison.new_failures == ("waited",)


@pytest.mark.parametrize(
    "obligation, binding",
    [
        (_obligation("refuted", ObligationStatus8616.PROVED, query=_query(QueryStatus8616.SAT, QueryStatus8616.SAT)), ProofBinding8616.REFUTED),
        (_obligation("vacuous", ObligationStatus8616.PROVED, query=_query(QueryStatus8616.UNSAT, QueryStatus8616.UNKNOWN)), ProofBinding8616.DOMAIN_UNREACHED),
        (_obligation("open", ObligationStatus8616.PROVED, query=_query(QueryStatus8616.UNSAT, QueryStatus8616.SAT, premise=QueryStatus8616.SAT)), ProofBinding8616.PREMISE_OPEN),
        (_obligation("digestless", ObligationStatus8616.PROVED, query=_query(QueryStatus8616.UNSAT, QueryStatus8616.SAT, digest=None)), ProofBinding8616.NO_DIGEST),
        (_obligation("unbound", ObligationStatus8616.PROVED, method=ComparisonMethod8616.INSTANTIATED_LEMMA), ProofBinding8616.NO_LEMMA),
        (_obligation("alien", ObligationStatus8616.PROVED, method=ComparisonMethod8616.TYPED_IDENTITY, candidate=ViewReference8616("typed-ir", "e" * 64, 3, "0x100", "0x104")), ProofBinding8616.DIFFERENT_REGIONS),
        (_obligation("refused", ObligationStatus8616.PROVED, refusal_kind="unsupported-effect"), ProofBinding8616.REFUSED),
    ],
    ids=["refuted", "domain-unreached", "premise-open", "no-digest", "no-lemma", "different-regions", "refused"],
)
def test_a_proof_without_supporting_evidence_is_a_visible_failure(obligation: ObligationRecord8616, binding: ProofBinding8616) -> None:
    assert proof_binding_8616(obligation) is binding
    summary = summarize_8616(_collected((_evidence("case", _case_bundle("case", obligation, EXIT_SATISFIED)),), SweepInventory8616((_cell("one", ("case",)),))))
    case = summary.cases[0]
    # The classifier said satisfied; the report keeps that verdict and still refuses to accept the case.
    assert (case.classifier_exit, case.controls_satisfied, case.accepted) == (EXIT_SATISFIED, True, False)
    assert case.causes == (FailureCause8616.INVALID_PROOF_BINDING,) and case.bindings == (("alien" if obligation.name == "alien" else obligation.name, binding),)
    assert summary.functions.accepted == 0 and summary.functions.semantic == 1 and summary_exit_8616(summary) == EXIT_INVALID
    assert summary_json_8616(summary)["failures"][0]["cause"] == "invalid_proof_binding"


def test_classified_facts_that_were_never_materialized_remain_a_visible_failure() -> None:
    counters = (("raw_fact_count", 5), ("normalized_fact_count", 4), ("classified_fact_count", 3), ("materialized_count", 0), ("failure_count", 0))
    stuck = _case_bundle("stuck", _good(), EXIT_SATISFIED)
    stuck = dataclasses.replace(stuck, result=dataclasses.replace(stuck.result, counts=counters))
    assert fact_counters_8616(stuck.result) == FactCounters8616(5, 4, 3, 0, 0) and fact_counters_8616(stuck.result).unmaterialized
    summary = summarize_8616(_collected((_evidence("stuck", stuck),), SweepInventory8616((_cell("one", ("stuck",)),))))
    assert summary.cases[0].accepted is False and summary.cases[0].causes == (FailureCause8616.ZERO_MATERIALIZATION,) and summary_exit_8616(summary) == EXIT_INVALID
    assert summary_json_8616(summary)["cases"][0]["counters"] == {"raw": 5, "normalized": 4, "classified": 3, "materialized": 0, "failed": 0}
    flowed = dataclasses.replace(stuck, result=dataclasses.replace(stuck.result, counts=(*counters[:3], ("materialized_count", 2), ("failure_count", 0))))
    summary = summarize_8616(_collected((_evidence("stuck", flowed), _evidence("silent", _case_bundle("silent", _good(), EXIT_SATISFIED))), SweepInventory8616((_cell("one", ("stuck", "silent")),))))
    assert summary.functions.accepted == 2 and summary.cases[1].counters is not None and not summary.cases[1].counters.unmaterialized
    # A producer that records no counters leaves them unavailable: nothing is invented and nothing fails.
    assert summary.cases[0].counters is None and summary_json_8616(summary)["cases"][0]["counters"] is None


def test_uncollected_validation_and_fallback_use_are_preserved() -> None:
    uncollected_record = _with_details("uncollected", (("validation", "uncollected"), ("fallback", "used")))
    changed_record = _with_details("changed", (("validation", "changed"), ("fallback", "not_used")), obligation=_counter(), exit=EXIT_DIFFERENCE)
    summary = summarize_8616(_collected((_evidence("uncollected", uncollected_record), _evidence("changed", changed_record)), SweepInventory8616((_cell("one", ("changed", "uncollected")),))))
    changed, uncollected = summary.cases
    assert (uncollected.validation, uncollected.fallback_used, uncollected.causes) == (ValidationOutcome8616.UNCOLLECTED, True, (FailureCause8616.UNCOLLECTED,))
    assert (changed.validation, changed.fallback_used, changed.causes) == (ValidationOutcome8616.CHANGED, False, (FailureCause8616.COUNTEREXAMPLE,))
    assert uncollected.causes[0].domain is CauseDomain8616.INCOMPLETE and summary.functions.accepted == 0 and summary_exit_8616(summary) == EXIT_DIFFERENCE
    alone = summarize_8616(_collected((_evidence("uncollected", uncollected_record),), SweepInventory8616((_cell("one", ("uncollected",)),))))
    assert alone.functions.undecided == 1 and summary_exit_8616(alone) == EXIT_INCOMPLETE
    # An unknown outcome is refused loudly; it never becomes a default.
    odd = _with_details("odd", (("validation", "maybe"),))
    with pytest.raises(ValueError, match="unknown validation outcome 'maybe'"):
        summarize_8616(_collected((_evidence("odd", odd),), None))
    odd = _with_details("odd", (("fallback", "sometimes"),))
    with pytest.raises(ValueError, match="unknown fallback state 'sometimes'"):
        summarize_8616(_collected((_evidence("odd", odd),), None))
    assert validation_outcome_8616(_case_bundle("plain", _good(), EXIT_SATISFIED).result) is None


def test_resource_and_semantic_causes_have_separate_totals_and_the_classifier_results_are_unchanged() -> None:
    evidence = (
        _evidence("proved", _case_bundle("proved", _good(), EXIT_SATISFIED)),
        _evidence("limited", _case_bundle("limited", _obligation("identity", ObligationStatus8616.LIMIT, observation="dx"), EXIT_INCOMPLETE)),
        _evidence("countered", _case_bundle("countered", _counter(), EXIT_DIFFERENCE)),
        _evidence("crashed", _case_bundle("crashed", _obligation("identity", ObligationStatus8616.ERROR, observation="dx"), EXIT_INCOMPLETE)),
        _evidence("starved", _case_bundle("starved", _good(), EXIT_RESOURCE)),
        _evidence("missing"),
    )
    summary = summarize_8616(_collected(evidence, SweepInventory8616((_cell("six", ("crashed", "countered", "limited", "missing", "proved", "starved")),))))
    assert (summary.functions.accepted, summary.functions.semantic, summary.functions.resource, summary.functions.undecided) == (1, 1, 3, 0)
    assert {case.case: case.causes for case in summary.cases} == {
        "proved": (),
        "limited": (FailureCause8616.LIMIT,),
        "countered": (FailureCause8616.COUNTEREXAMPLE,),
        "crashed": (FailureCause8616.ERROR,),
        "starved": (FailureCause8616.RESOURCE,),
        "missing": (FailureCause8616.MISSING_REQUIRED,),
    }
    assert {domain: sorted(cause.value for cause in FailureCause8616 if cause.domain is domain) for domain in CauseDomain8616} == {
        CauseDomain8616.SEMANTIC: ["classified_facts_without_materialization", "counterexample", "failed_control", "invalid_proof_binding"],
        CauseDomain8616.RESOURCE: ["error", "limit", "resource"],
        CauseDomain8616.INCOMPLETE: ["inconclusive", "missing_required_function", "uncollected_validation", "unsupported"],
    }
    # Every classifier verdict is carried as it was recorded, accepted or not, and no record was touched.
    recorded = [(item.case, int(item.selected.result.acceptance_exit), bool(item.selected.result.controls_satisfied)) for item in evidence if item.selected is not None]
    assert [(case.case, case.classifier_exit, case.controls_satisfied) for case in summary.cases if case.state is InventoryState8616.TERMINAL] == sorted(recorded)
    assert all(item.selected.result.controls_satisfied == (int(item.selected.result.acceptance_exit) == EXIT_SATISFIED) for item in evidence if item.selected is not None)
    assert summary_exit_8616(summary) == EXIT_DIFFERENCE


def test_failures_are_grouped_by_cause_without_merging_verdicts_ranked_and_linked_to_the_smallest_reproducer() -> None:
    quick = _obligation("identity", ObligationStatus8616.LIMIT, observation="cf")
    slow = _obligation("identity", ObligationStatus8616.LIMIT, observation="dx")
    evidence = (
        _evidence("one", _bundle("one", "a0001", [_counter(instructions=5)], exit=EXIT_DIFFERENCE, timing=(("total", 10.0),))),
        _evidence("two", _bundle("two", "a0001", [_counter(instructions=3), _good()], exit=EXIT_DIFFERENCE, witness=_witness("two", "two-reduced"), timing=(("total", 20.0),))),
        _evidence("three", _bundle("three", "a0001", [_counter(instructions=1)], stage="alias", exit=EXIT_DIFFERENCE)),
        _evidence("slow", _bundle("slow", "a0001", [slow], exit=EXIT_INCOMPLETE, timing=(("total", 100.0),)), observations=(_replay("slow", ReplayStatus8616.REPRODUCED),)),
        _evidence("quick", _bundle("quick", "a0001", [quick], exit=EXIT_INCOMPLETE, timing=(("total", 1.0),))),
        _evidence("lost"),
    )
    inventory = SweepInventory8616((_cell("needed", ("lost", "one", "quick", "slow", "two")), _cell("spare", ("three",), required=False)))
    summary = summarize_8616(_collected(evidence, inventory))
    # Required cases reached, then reproducibility, then known cost before unknown, then focused cost; an optional case comes last.
    assert [(group.stage, group.cause.value, group.observation) for group in summary.groups] == [
        ("widening", "counterexample", "dx"),
        ("widening", "limit", "dx"),
        ("widening", "limit", "cf"),
        ("unrun", "missing_required_function", None),
        ("alias", "counterexample", "dx"),
    ]
    first = summary.first_actionable
    assert first is summary.groups[0] and first.members[0].case == "one" and first.members[1].case == "two"
    assert first.members[0].verdicts != first.members[1].verdicts and {member.accepted for member in first.members} == {False}
    assert (first.occurrences, first.required_cases, first.reproduced, first.milliseconds, first.cost_known) == (2, 2, 0, 30.0, True)
    assert (first.reproducer.case, first.reproducer.instructions, first.reproducer.bundle, first.reproducer.fixture) == ("two", 3, "two/a0001", "two-reduced")
    assert first.reproducer.command == (sys.executable, "-m", "tools.dev.semantic_replay", "replay", "--bundle", str(RUN_8616 / "two" / "a0001"))
    reproduced = next(group for group in summary.groups if group.cause is FailureCause8616.LIMIT and group.observation == "dx")
    assert reproduced.reproduced == 1 and reproduced.milliseconds == 100.0
    unrun = summary.groups[3]
    assert unrun.cost_known is False and unrun.reproducer.command[-7:] == ("check", "--case", "lost", "--stage", "widening", "--output", str(RUN_8616))
    assert summary_json_8616(summary)["failures"][3]["milliseconds"] is None
    text = summary_text_8616(summary)
    assert _line(text, "first actionable:") == (
        f"first actionable: two/a0001 counterexample bundle=two/a0001 fixture=two-reduced replay: {sys.executable} -m tools.dev.semantic_replay replay --bundle {RUN_8616 / 'two' / 'a0001'}"
    )
    assert "ms=unavailable" in _line(text, "failure unrun missing_required_function")
    wire = summary_json_8616(summary)["failures"][0]
    assert [(member["case"], member["verdicts"], member["accepted"]) for member in wire["cases"]] == [("one", {"mutant": "counterexample"}, False), ("two", {"identity": "proved", "mutant": "counterexample"}, False)]


def _publish_8616(run: pathlib.Path, template: CaseReport8616, case: str = "adc16-carry", *, unexpected: bool = False) -> pathlib.Path:
    """Publish the records of the evaluated template as one case through the attempt owner; ``unexpected`` leaves its counterexample uncontrolled."""
    records = attempt_records_8616(template)
    obligations, result = records.obligations, records.result
    if unexpected:
        obligations = dataclasses.replace(obligations, obligations=tuple(dataclasses.replace(item, expected=None) if item.name == "mutant" else item for item in obligations.obligations))
        result = dataclasses.replace(result, acceptance_exit=EXIT_DIFFERENCE, process_exit=EXIT_DIFFERENCE, controls_satisfied=False)
    return publish_attempt_8616(
        run, case, kind=AttemptKind8616.CHECK, obligations=obligations, witness=records.witness, result=result, provenance=Provenance8616("be63aa309", (), ()),
        input_digests=[(f"fixture:{template.fixture_id}", template.fixture_digest)],
    )


def _fresh_8616(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run one replay command of a report in a fresh interpreter of this repository."""
    return subprocess.run(command, capture_output=True, text=True, check=False, timeout=300)


def test_the_first_actionable_failure_replays_from_the_report_in_a_fresh_process(tmp_path: pathlib.Path, template: CaseReport8616) -> None:
    run = tmp_path / "run"
    _publish_8616(run, template, unexpected=True)
    inventory = SweepInventory8616((_cell("one", ("adc16-carry",)),))
    summary = summarize_8616(collect_8616(run, inventory))
    first = summary.first_actionable
    assert first is not None and first.cause is FailureCause8616.COUNTEREXAMPLE and first.reproducer.case == "adc16-carry" and first.reproducer.attempt == "a0001"
    assert first.reproducer.command[-3:] == ("replay", "--bundle", str(run / "adc16-carry" / "a0001")) and first.reproducer.fixture
    assert summary_exit_8616(summary) == EXIT_DIFFERENCE and first.reproduced == 0
    done = _fresh_8616(first.reproducer.command)
    assert done.returncode == EXIT_DIFFERENCE, done.stdout[-600:] + done.stderr[-600:]
    assert attempt_names_8616(run, "adc16-carry") == ("a0001", "a0002")
    after = summarize_8616(collect_8616(run, inventory))
    reproduced = after.first_actionable
    assert reproduced is not None and reproduced.reproduced == 1 and dict(after.replays)["reproduced"] == 1 and after.replay_observations >= 1
    assert after.functions == summary.functions and after.obligations == summary.obligations  # the observation changed no denominator and no verdict
    assert reproduced.reproducer.command == first.reproducer.command


@pytest.mark.parametrize("damage, kind", [("corrupt", EvidenceProblemKind8616.CORRUPT_ARTIFACT), ("absent", EvidenceProblemKind8616.ABSENT_ARTIFACT)], ids=["corrupt", "absent"])
def test_corrupt_or_absent_evidence_is_a_typed_problem_that_never_reads_as_a_result(tmp_path: pathlib.Path, template: CaseReport8616, damage: str, kind: EvidenceProblemKind8616) -> None:
    run = tmp_path / "run"
    _publish_8616(run, template)
    _publish_8616(run, template)
    manifest = load_attempt_8616(run, "adc16-carry", "a0002").manifest
    inventory = SweepInventory8616((_cell("one", ("adc16-carry",)),))
    whole = summarize_8616(collect_8616(run, inventory))
    assert whole.functions.accepted == 1 and whole.problems == () and whole.cases[0].attempt == "a0002" and summary_exit_8616(whole) == EXIT_SATISFIED
    victim = run / "adc16-carry"

    def damage_8616(attempt: str) -> None:
        """Damage the result payload of one attempt, or remove its obligation record."""
        target = victim / attempt / ("result.json" if damage == "corrupt" else "obligation.json")
        target.write_text("{not json", encoding="utf-8") if damage == "corrupt" else target.unlink()

    def problems(summary: RunSummary8616) -> list[tuple[str, str, bool]]:
        """Return the typed problems of one report as the operator sees them."""
        return [(problem.attempt, problem.kind.value, problem.blocks) for problem in summary.problems]

    # A superseded attempt that no longer verifies is kept for diagnosis and decides nothing.
    damage_8616("a0001")
    older = summarize_8616(collect_8616(run, inventory))
    assert problems(older) == [("a0001", kind.value, False)] and older.functions == whole.functions and older.cases[0].accepted
    assert summary_exit_8616(older) == EXIT_SATISFIED
    assert ("result.json" if damage == "corrupt" else "obligation.json") in older.problems[0].detail
    # The newest final attempt that does not verify leaves its case without a result: it is pending, and the report is invalid.
    damage_8616("a0002")
    newest = summarize_8616(collect_8616(run, inventory))
    # With no verified attempt left, every final attempt that does not verify keeps the case without a result.
    assert problems(newest) == [("a0001", kind.value, True), ("a0002", kind.value, True)]
    assert newest.cases[0].state is InventoryState8616.PENDING and newest.cases[0].attempt is None and newest.cases[0].history == ("a0001", "a0002")
    assert newest.cases[0].causes == (FailureCause8616.MISSING_REQUIRED,) and newest.functions.accepted == 0 and summary_exit_8616(newest) == EXIT_INVALID
    wire = summary_json_8616(newest)
    assert [(item["case"], item["attempt"], item["kind"], item["blocks"]) for item in wire["problems"]] == [("adc16-carry", "a0001", kind.value, True), ("adc16-carry", "a0002", kind.value, True)]
    assert _line(summary_text_8616(newest), "problem: adc16-carry/a0002") == f"problem: adc16-carry/a0002 {kind.value} blocks: {wire['problems'][1]['detail']}"
    assert _line(summary_text_8616(newest), "problem: adc16-carry/a0001").startswith(f"problem: adc16-carry/a0001 {kind.value} blocks: ")
    # An attempt that only observes and does not verify never leaves the case without a result.
    orphan = victim / "a0003"
    orphan.mkdir()
    (orphan / "manifest.json").write_text(json.dumps(dataclasses.replace(manifest, attempt="a0003", kind=AttemptKind8616.REPLAY, parent_attempt="a0002").to_json()), encoding="utf-8")
    observed = summarize_8616(collect_8616(run, inventory))
    assert problems(observed) == [("a0001", kind.value, True), ("a0002", kind.value, True), ("a0003", EvidenceProblemKind8616.ABSENT_ARTIFACT.value, False)]


def _with_details(case: str, details: Sequence[tuple[str, str]], obligation: ObligationRecord8616 | None = None, exit: int = EXIT_SATISFIED) -> AttemptBundle8616:
    """Return one attempt that records result details such as a fallback use or a classifier outcome."""
    bundle = _case_bundle(case, obligation or _good(), exit)
    return dataclasses.replace(bundle, result=dataclasses.replace(bundle.result, details=tuple(details)))


def _mixed_evidence_8616() -> tuple[SelectedEvidence8616, ...]:
    """Return the mixed fixture: every proof outcome, replay status and solver termination, a retry, a fallback and both validation outcomes."""
    exhausted = QueryRecord8616(_step(QueryStatus8616.TIMEOUT), _step(QueryStatus8616.SAT), _step(QueryStatus8616.TIMEOUT, QueryCause8616.RESOURCE_EXHAUSTED), DIGEST_8616, 4, None, "", ())
    counter = _counter()
    return (
        _evidence("proved", _case_bundle("proved", _good(), EXIT_SATISFIED)),
        _evidence("countered", _case_bundle("countered", counter, EXIT_DIFFERENCE), observations=(_replay("countered", ReplayStatus8616.REPRODUCED),)),
        _evidence("diverged", _case_bundle("diverged", _counter("cx"), EXIT_DIFFERENCE), observations=(_replay("diverged", ReplayStatus8616.MISMATCH_WITH_MODEL),)),
        _evidence("blind", _case_bundle("blind", counter, EXIT_DIFFERENCE), observations=(_replay("blind", ReplayStatus8616.UNAVAILABLE, (("dx", 0),)),)),
        _evidence("stopped", _case_bundle("stopped", counter, EXIT_DIFFERENCE), observations=(_replay("stopped", ReplayStatus8616.RESOURCE_STOP, ()),)),
        _evidence("broken-replay", _case_bundle("broken-replay", counter, EXIT_DIFFERENCE), observations=(_replay("broken-replay", ReplayStatus8616.ERROR, ()),)),
        _evidence("infeasible", _case_bundle("infeasible", _obligation("identity", ObligationStatus8616.INFEASIBLE), EXIT_SATISFIED)),
        _evidence("inconclusive", _case_bundle("inconclusive", _obligation("identity", ObligationStatus8616.INCONCLUSIVE, observation="dx"), EXIT_INCOMPLETE)),
        _evidence("unreachable", _case_bundle("unreachable", _obligation("identity", ObligationStatus8616.INCONCLUSIVE, observation="dx", query=_query(QueryStatus8616.UNKNOWN, QueryStatus8616.UNAVAILABLE)), EXIT_INCOMPLETE)),
        _evidence("unsupported", _case_bundle("unsupported", _obligation("identity", ObligationStatus8616.UNSUPPORTED, refusal_kind="unsupported-effect", observation="dx"), EXIT_INCOMPLETE)),
        _evidence("limit", _case_bundle("limit", _obligation("identity", ObligationStatus8616.LIMIT, observation="dx", query=exhausted), EXIT_INCOMPLETE)),
        _evidence("error", _case_bundle("error", _obligation("identity", ObligationStatus8616.ERROR, observation="dx"), EXIT_INCOMPLETE)),
        # A retry: the first attempt failed a control, the second was accepted; only the second is counted.
        _evidence("retried", _bundle("retried", "a0002", [_good()]), history=("a0001", "a0002")),
        _evidence("fallback", _with_details("fallback", (("fallback", "used"), ("validation", "passed")))),
        _evidence("changed", _with_details("changed", (("validation", "changed"),), obligation=counter, exit=EXIT_DIFFERENCE)),
        _evidence("uncollected", _with_details("uncollected", (("validation", "uncollected"),))),
        _evidence("pending"),
        _evidence("spare"),
    )


MIXED_8616 = SweepInventory8616((
    _cell("required", ("blind", "broken-replay", "changed", "countered", "diverged", "error", "fallback", "inconclusive", "infeasible", "limit", "pending", "proved", "retried", "stopped", "uncollected", "unreachable", "unsupported")),
    _cell("optional", ("spare",), required=False),
))


def test_the_mixed_fixture_reports_every_outcome_with_its_own_denominator() -> None:
    evidence = _mixed_evidence_8616()
    summary = summarize_8616(_collected(evidence, MIXED_8616), stop="budget stop after 33 solver steps")
    assert summary.functions.cases == Totals8616(18, 2, 0, 16) and summary.required.cases == Totals8616(17, 1, 0, 16)
    assert (summary.functions.accepted, summary.functions.semantic, summary.functions.resource, summary.functions.undecided) == (4, 6, 2, 4)
    assert [(cell.cell, cell.state.value, cell.accepted) for cell in summary.cells] == [("required", "pending", False), ("optional", "pending", False)]
    assert dict(summary.obligations) == _zeroes_8616(
        {VerdictClass8616.PROVED: 4, VerdictClass8616.COUNTEREXAMPLE: 6, VerdictClass8616.INFEASIBLE: 1, VerdictClass8616.INCONCLUSIVE: 2, VerdictClass8616.UNSUPPORTED: 1, VerdictClass8616.LIMIT: 1, VerdictClass8616.ERROR: 1},
        tuple(VerdictClass8616),
    )
    assert dict(summary.replays) == _zeroes_8616({ReplayStatus8616.REPRODUCED: 1, ReplayStatus8616.MISMATCH_WITH_MODEL: 1, ReplayStatus8616.UNAVAILABLE: 1, ReplayStatus8616.RESOURCE_STOP: 1, ReplayStatus8616.ERROR: 1}, tuple(ReplayStatus8616))
    assert summary.replay_observations == 2
    assert dict(summary.queries) == _zeroes_8616({QueryStatus8616.NOT_RUN: 3, QueryStatus8616.SAT: 19, QueryStatus8616.UNSAT: 5, QueryStatus8616.UNKNOWN: 2, QueryStatus8616.TIMEOUT: 2, QueryStatus8616.UNAVAILABLE: 1, QueryStatus8616.ERROR: 1}, tuple(QueryStatus8616))
    assert dict(summary.query_causes) == _zeroes_8616(
        {QueryCause8616.NOT_RUN: 3, QueryCause8616.DECIDED: 24, QueryCause8616.SOLVER_TIMEOUT: 1, QueryCause8616.SOLVER_UNAVAILABLE: 1, QueryCause8616.RESOURCE_EXHAUSTED: 1, QueryCause8616.SOLVER_UNKNOWN: 2, QueryCause8616.SOLVER_EXCEPTION: 1},
        tuple(QueryCause8616),
    )
    retried = next(case for case in summary.cases if case.case == "retried")
    assert retried.accepted and retried.attempt == "a0002" and retried.history == ("a0001", "a0002") and retried.causes == ()
    fallback = next(case for case in summary.cases if case.case == "fallback")
    assert fallback.fallback_used is True and fallback.validation is ValidationOutcome8616.PASSED and fallback.accepted
    infeasible = next(case for case in summary.cases if case.case == "infeasible")
    assert infeasible.verdicts == (("identity", VerdictClass8616.INFEASIBLE),) and infeasible.accepted  # the classifier accepted it; it is still not a proof
    # Every group names its cause and carries the exact command that replays its smallest reproducer.
    assert {(group.stage, group.cause.value, group.dependency, group.observation) for group in summary.groups} == {
        ("widening", "counterexample", None, "dx"),
        ("widening", "counterexample", None, "cx"),
        ("widening", "inconclusive", None, "dx"),
        ("widening", "unsupported", "unsupported-effect", "dx"),
        ("widening", "limit", None, "dx"),
        ("widening", "error", None, "dx"),
        ("widening", "uncollected_validation", None, None),
        ("unrun", "missing_required_function", None, None),
    }
    assert all(group.reproducer.command[:4] == (sys.executable, "-m", "tools.dev.semantic_replay", "check") for group in summary.groups)
    assert summary.first_actionable is summary.groups[0] and summary.first_actionable.cause is FailureCause8616.COUNTEREXAMPLE
    assert summary.stop == "budget stop after 33 solver steps" and summary_json_8616(summary)["stop"] == summary.stop
    assert _line(summary_text_8616(summary), "stop:") == "stop: budget stop after 33 solver steps"
    # Without the frozen inventory the same verdicts stand and the requested totals are unavailable.
    unknown = summarize_8616(_collected(evidence, None))
    assert unknown.functions.cases == Totals8616(None, None, None, 16)
    # The verdicts stand; only the claim that a missing case is required needs the inventory.
    assert {case.case: (case.accepted, case.causes) for case in unknown.cases if case.state is InventoryState8616.TERMINAL} == {
        case.case: (case.accepted, case.causes) for case in summary.cases if case.state is InventoryState8616.TERMINAL
    }
    assert {case.case for case in unknown.cases if case.state is InventoryState8616.PENDING} == {"pending", "spare"}


def test_the_mixed_fixture_compares_before_interruption_after_recovery_and_after_a_retry() -> None:
    evidence = _mixed_evidence_8616()

    def replace(source: tuple[SelectedEvidence8616, ...], case: str, selected: AttemptBundle8616 | None, history: Sequence[str] | None = None) -> tuple[SelectedEvidence8616, ...]:
        """Return the fixture with the evidence of one case replaced."""
        return tuple(_evidence(case, selected, history=history) if item.case == case else item for item in source)

    # Before the interruption: the pending case never ran and the retry of the failed case never happened.
    failed = _case_bundle("retried", _obligation("identity", ObligationStatus8616.COUNTEREXAMPLE, expected="proved", observation="dx"), EXIT_INVALID)
    interrupted_evidence = replace(evidence, "retried", failed, ("a0001",))
    interrupted = summarize_8616(_collected(interrupted_evidence, MIXED_8616), stop="interrupted: dec-keeps-cf at before_artifacts")
    assert interrupted.functions.cases == Totals8616(18, 2, 0, 16) and interrupted.functions.accepted == 3 and interrupted.stop is not None
    failed_retry = next(case for case in interrupted.cases if case.case == "retried")
    assert failed_retry.causes == (FailureCause8616.FAILED_CONTROL,) and failed_retry.attempt == "a0001" and summary_exit_8616(interrupted) == EXIT_INVALID
    # Recovery brings the pending case to a result; the failed case is preserved until a retry selects it.
    recovered_evidence = replace(interrupted_evidence, "pending", _case_bundle("pending", _good(), EXIT_SATISFIED))
    recovered = summarize_8616(_collected(recovered_evidence, MIXED_8616))
    comparison = compare_reports_8616(interrupted, recovered)
    assert (comparison.added, comparison.removed, comparison.regressions) == ((), (), ()) and (comparison.recoveries, comparison.fixed_failures) == (("pending",), ("pending",))
    assert recovered.functions.accepted == 4 and next(case for case in recovered.cases if case.case == "retried").causes == (FailureCause8616.FAILED_CONTROL,)
    # A retry replaces the failed attempt by an accepted one.
    retried_evidence = replace(recovered_evidence, "retried", _bundle("retried", "a0002", [_good()]), ("a0001", "a0002"))
    retried = summarize_8616(_collected(retried_evidence, MIXED_8616))
    comparison = compare_reports_8616(recovered, retried)
    assert (comparison.recoveries, comparison.fixed_failures, comparison.regressions) == (("retried",), ("retried",), ()) and retried.functions.accepted == 5
    assert summary_exit_8616(retried) == EXIT_DIFFERENCE
    # An original failure fixed in one case and a new failure in another keep the total: the comparison still lists both.
    swapped = summarize_8616(_collected(replace(replace(retried_evidence, "countered", _case_bundle("countered", _good(), EXIT_SATISFIED)), "proved", _case_bundle("proved", _counter(), EXIT_DIFFERENCE)), MIXED_8616))
    comparison = compare_reports_8616(retried, swapped)
    assert comparison.totals_tie and (comparison.fixed_failures, comparison.new_failures, comparison.recoveries, comparison.regressions) == (("countered",), ("proved",), ("countered",), ("proved",))
