"""Typed obligation outcomes: statuses, retained causes and decoded witnesses.

Every status is exercised deterministically. Solver terminations that are
expensive or nondeterministic to provoke for real (timeout, unknown, solver
error) use a scripted session; one real solver test covers each supported
answer kind.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence

import pytest
import z3

from inertia.validation.symbolic_encoding import (
    SymbolicEncodingRefusal8616,
    SymbolicEncodingRefusalKind8616,
)
from inertia.validation.symbolic_obligation import (
    BOUNDARY_ORDER_8616,
    ComparisonMethod8616,
    ObligationResult8616,
    ObligationStatus8616,
    QueryCause8616,
    QueryOutcome8616,
    QueryStatus8616,
    SolverSession8616,
    SymbolicObservation8616,
    Z3SolverSession8616,
    check_obligation_8616,
    observation_difference_8616,
    solver_reason_cause_8616,
    solver_reason_status_8616,
)


class ScriptedSolver:
    """Test double returning scripted terminations and recording every query."""

    def __init__(self, *outcomes: QueryStatus8616, reason: str = "", values: dict[str, int] | None = None) -> None:
        """Script one termination per expected query in order.

        The cause comes from the same single reader of the solver text that the
        real session uses, so a scripted memory limit is a resource stop here too.
        """
        self._outcomes = [QueryOutcome8616(status, reason, cause=solver_reason_cause_8616(reason)) for status in outcomes]
        self._values = values or {}
        self.calls: list[tuple[object, ...]] = []

    def check(self, constraints: Sequence[object]) -> QueryOutcome8616:
        """Record the query and return the next scripted termination."""
        self.calls.append(tuple(constraints))
        return self._outcomes.pop(0)

    def holds(self, condition: object) -> bool | None:
        """Evaluate one condition after substituting the scripted witness values."""
        pinned = tuple(
            (variable, z3.BitVecVal(self._values[str(variable)], variable.size()))
            for variable in z3.z3util.get_vars(condition) if str(variable) in self._values
        )
        return z3.is_true(z3.simplify(z3.substitute(condition, *pinned))) if pinned else None

    def integer(self, term: object) -> int | None:
        """Return a scripted decoded value for one named term."""
        return self._values.get(str(term))


def observed(name: str, value: z3.BitVecRef | None, defined: z3.BoolRef | None = None, presence: z3.BoolRef | None = None) -> SymbolicObservation8616:
    """Build one observation; an unstated definedness or presence is unconditional."""
    return SymbolicObservation8616(name, value, z3.BoolVal(True) if defined is None else defined, presence)


def run(
    source: list[SymbolicObservation8616], candidate: list[SymbolicObservation8616], solver: SolverSession8616, *,
    domain: Sequence[object] = (), refusals: Sequence[SymbolicEncodingRefusal8616 | None] = (None, None),
) -> ObligationResult8616:
    """Check one obligation over the shared free input ``ax``."""
    ax = z3.BitVec("ax", 16)
    return check_obligation_8616(source, candidate, domain=domain, inputs=[("ax", ax)], solver=solver, refusals=refusals)


def test_identical_views_are_proved_by_a_real_query() -> None:
    ax = z3.BitVec("ax", 16)
    result = run([observed("ax", ax + 1)], [observed("ax", ax + 1)], Z3SolverSession8616(5000))
    assert result.status is ObligationStatus8616.PROVED
    assert result.feasibility.status is QueryStatus8616.SAT
    assert result.difference.status is QueryStatus8616.UNSAT
    assert result.method is ComparisonMethod8616.DIRECT_QUERY and result.witness == ()


def test_changed_value_is_a_counterexample_naming_the_first_observation() -> None:
    ax = z3.BitVec("ax", 16)
    solver = ScriptedSolver(QueryStatus8616.SAT, QueryStatus8616.SAT, QueryStatus8616.UNSAT, values={"ax": 7})
    result = run([observed("ax", ax + 1), observed("dx", ax)], [observed("ax", ax + 1), observed("dx", ax + 1)], solver)
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE
    assert result.first_observation == "dx"
    assert result.witness == (("ax", 7),)
    # The observation before the one the model showed is asked before it is passed over: alone, since it is the only one.
    assert len(solver.calls) == 3 and str(solver.calls[2][-1][0]) == "first-difference"


@pytest.mark.parametrize(
    "earlier",
    [
        (QueryStatus8616.SAT, QueryStatus8616.SAT), (QueryStatus8616.UNSAT,), (QueryStatus8616.TIMEOUT,),
        (QueryStatus8616.SAT, QueryStatus8616.TIMEOUT),
    ],
    ids=["can-differ", "cannot-differ", "undecided", "one-undecided"],
)
def test_the_first_observation_is_the_earliest_one_that_can_differ_whatever_the_model_shows(earlier: tuple[QueryStatus8616, ...]) -> None:
    ax = z3.BitVec("ax", 16)
    low_bit = z3.ZeroExt(15, z3.Extract(0, 0, ax))
    source = [observed("first", ax), observed("second", ax)]
    # The first observation differs only for an odd input; the second always differs. The scripted model shows the second alone.
    candidate = [observed("first", ax + low_bit), observed("second", ax + 1)]
    result = run(source, candidate, ScriptedSolver(QueryStatus8616.SAT, QueryStatus8616.SAT, *earlier, values={"ax": 2}))
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE
    # The observations before the shown one are asked together first; one query each follows only when one of them can differ.
    assert result.first_observation == ("first" if earlier[0] is QueryStatus8616.SAT and earlier[-1] is QueryStatus8616.SAT else "second")
    assert result.witness == (("ax", 2),)


def test_a_real_counterexample_locates_its_first_observation_with_one_query_unless_an_earlier_observation_can_differ() -> None:
    ax = z3.BitVec("ax", 16)
    solver = Z3SolverSession8616(5000, retain=True)
    equal, sometimes, always = ax, ax + z3.ZeroExt(15, z3.Extract(0, 0, ax)), ax + 1
    result = run(
        [observed("equal", equal), observed("sometimes", ax), observed("always", ax)],
        [observed("equal", equal), observed("sometimes", sometimes), observed("always", always)],
        solver,
    )
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE and result.first_observation == "sometimes"
    # One query over the observations before the one the model showed, and one each only when one of them can differ;
    # which observation the model shows depends on the run, the cause does not.
    statuses = [query.status for query in solver.queries]
    assert statuses[:2] == [QueryStatus8616.SAT, QueryStatus8616.SAT]
    assert statuses[2:] in ([QueryStatus8616.UNSAT], [QueryStatus8616.SAT, QueryStatus8616.UNSAT, QueryStatus8616.SAT])


def test_the_program_order_of_the_observations_decides_the_first_difference_not_the_contract_order() -> None:
    ax = z3.BitVec("ax", 16)
    low_bit = z3.ZeroExt(15, z3.Extract(0, 0, ax))
    # The contract lists the register first; the event comes earlier in program order. The model shows the register alone.
    event, boundary = BOUNDARY_ORDER_8616 - 1, BOUNDARY_ORDER_8616
    source = [dataclasses.replace(observed("ax", ax), order=boundary), dataclasses.replace(observed("store", ax), order=event)]
    candidate = [dataclasses.replace(observed("ax", ax + 1), order=boundary), dataclasses.replace(observed("store", ax + low_bit), order=event)]
    result = run(
        source, candidate, ScriptedSolver(QueryStatus8616.SAT, QueryStatus8616.SAT, QueryStatus8616.SAT, QueryStatus8616.SAT, values={"ax": 2}),
    )
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE and result.first_observation == "store"


def test_an_event_one_side_did_not_produce_is_ranked_where_the_other_side_produced_it() -> None:
    ax = z3.BitVec("ax", 16)
    event, boundary = BOUNDARY_ORDER_8616 - 1, BOUNDARY_ORDER_8616
    # The candidate never produced the event and takes the position of the source's: a missing event is still the first difference.
    source = [dataclasses.replace(observed("ax", ax), order=boundary), dataclasses.replace(observed("store", ax), order=event)]
    candidate = [dataclasses.replace(observed("ax", ax + 1), order=boundary), dataclasses.replace(observed("store", None), order=event)]
    result = run(
        source, candidate, ScriptedSolver(QueryStatus8616.SAT, QueryStatus8616.SAT, QueryStatus8616.SAT, QueryStatus8616.SAT, values={"ax": 2}),
    )
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE and result.first_observation == "store"


@pytest.mark.parametrize("source_side", [True, False])
def test_a_missing_or_extra_guarded_event_is_a_counterexample(source_side: bool) -> None:
    ax = z3.BitVec("ax", 16)
    guarded = observed("store", ax, presence=ax == 5)
    absent = observed("store", None)
    source, candidate = ([guarded], [absent]) if source_side else ([absent], [guarded])
    result = run(source, candidate, ScriptedSolver(QueryStatus8616.SAT, QueryStatus8616.SAT, values={"ax": 5}))
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE
    assert result.first_observation == "store" and result.witness == (("ax", 5),)
    difference = observation_difference_8616(source[0], candidate[0])
    assert z3.simplify(z3.substitute(difference, (ax, z3.BitVecVal(5, 16)))).sexpr() == "true"


def test_definedness_lost_on_the_candidate_is_a_violation() -> None:
    ax = z3.BitVec("ax", 16)
    result = run(
        [observed("ax", ax, z3.BoolVal(True))], [observed("ax", ax, ax != 3)],
        ScriptedSolver(QueryStatus8616.SAT, QueryStatus8616.SAT, values={"ax": 3}),
    )
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE and result.witness == (("ax", 3),)


def test_an_undefined_source_premise_is_inconclusive_not_agreement() -> None:
    ax = z3.BitVec("ax", 16)
    scripted = ScriptedSolver(QueryStatus8616.SAT, QueryStatus8616.UNSAT, QueryStatus8616.SAT, values={"ax": 3})
    result = run([observed("ax", ax, ax != 3)], [observed("ax", ax, ax != 3)], scripted)
    assert result.status is ObligationStatus8616.INCONCLUSIVE
    assert result.difference.status is QueryStatus8616.SAT and result.difference is not result.feasibility
    assert result.witness == (("ax", 3),) and len(scripted.calls) == 3


def test_contradictory_domain_is_infeasible_before_any_difference_query() -> None:
    ax = z3.BitVec("ax", 16)
    scripted = ScriptedSolver(QueryStatus8616.UNSAT)
    result = run([observed("ax", ax)], [observed("ax", ax)], scripted, domain=[ax == 0, ax == 1])
    assert result.status is ObligationStatus8616.INFEASIBLE
    assert result.difference.status is QueryStatus8616.NOT_RUN and len(scripted.calls) == 1


@pytest.mark.parametrize(
    "termination,expected",
    [
        (QueryStatus8616.TIMEOUT, ObligationStatus8616.LIMIT),
        (QueryStatus8616.UNKNOWN, ObligationStatus8616.INCONCLUSIVE),
        (QueryStatus8616.ERROR, ObligationStatus8616.ERROR),
    ],
)
def test_undecided_feasibility_keeps_its_typed_cause(termination: QueryStatus8616, expected: ObligationStatus8616) -> None:
    ax = z3.BitVec("ax", 16)
    result = run(
        [observed("ax", ax)], [observed("ax", ax)],
        ScriptedSolver(termination, reason="solver_unavailable"),
    )
    assert result.status is expected
    assert result.feasibility.status is termination and result.feasibility.reason == "solver_unavailable"
    assert result.difference.status is QueryStatus8616.NOT_RUN


@pytest.mark.parametrize(
    "termination,expected",
    [(QueryStatus8616.TIMEOUT, ObligationStatus8616.LIMIT), (QueryStatus8616.ERROR, ObligationStatus8616.ERROR)],
)
def test_undecided_difference_query_keeps_feasibility(termination: QueryStatus8616, expected: ObligationStatus8616) -> None:
    ax = z3.BitVec("ax", 16)
    result = run(
        [observed("ax", ax)], [observed("ax", ax + 1)],
        ScriptedSolver(QueryStatus8616.SAT, termination, reason="deadline"),
    )
    assert result.status is expected and result.feasibility.status is QueryStatus8616.SAT
    assert result.difference.reason == "deadline" and result.witness == ()


def test_encoding_refusal_is_unsupported_without_any_solver_query() -> None:
    ax = z3.BitVec("ax", 16)
    refusal = SymbolicEncodingRefusal8616(SymbolicEncodingRefusalKind8616.UNSUPPORTED_OPERATION, "operand", "Iex_ITE", 4, 0x1000)
    scripted = ScriptedSolver()
    result = run([observed("ax", ax)], [observed("ax", ax)], scripted, refusals=(None, refusal))
    assert result.status is ObligationStatus8616.UNSUPPORTED and result.refusal is refusal
    assert scripted.calls == [] and result.feasibility.status is QueryStatus8616.NOT_RUN


def test_differing_observation_sets_are_an_unsupported_mapping() -> None:
    ax = z3.BitVec("ax", 16)
    scripted = ScriptedSolver()
    result = run([observed("ax", ax)], [observed("dx", ax)], scripted)
    assert result.status is ObligationStatus8616.UNSUPPORTED and scripted.calls == []
    assert result.refusal is not None and result.refusal.kind is SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("timeout", QueryStatus8616.TIMEOUT),
        ("canceled", QueryStatus8616.TIMEOUT),
        ("max. memory exceeded", QueryStatus8616.UNKNOWN),
        ("memout", QueryStatus8616.UNKNOWN),
    ],
)
def test_solver_reason_mapping(reason: str, expected: QueryStatus8616) -> None:
    assert solver_reason_status_8616(reason) is expected


@pytest.mark.parametrize(
    "status,cause",
    [
        (QueryStatus8616.NOT_RUN, QueryCause8616.NOT_RUN),
        (QueryStatus8616.SAT, QueryCause8616.DECIDED),
        (QueryStatus8616.UNSAT, QueryCause8616.DECIDED),
        (QueryStatus8616.TIMEOUT, QueryCause8616.SOLVER_TIMEOUT),
        (QueryStatus8616.UNAVAILABLE, QueryCause8616.SOLVER_UNAVAILABLE),
        (QueryStatus8616.UNKNOWN, QueryCause8616.SOLVER_UNKNOWN),
        (QueryStatus8616.ERROR, QueryCause8616.SOLVER_EXCEPTION),
    ],
)
def test_every_termination_has_one_distinct_typed_cause(status: QueryStatus8616, cause: QueryCause8616) -> None:
    assert QueryOutcome8616(status).typed_cause() is cause


@pytest.mark.parametrize("reason", ["max. memory exceeded", "memout", "memory bounds exceeded"])
def test_a_memory_limit_is_a_resource_stop_not_an_undecidable_formula(reason: str) -> None:
    assert solver_reason_cause_8616(reason) is QueryCause8616.RESOURCE_EXHAUSTED
    assert solver_reason_cause_8616("timeout") is None
    assert solver_reason_cause_8616("(incomplete (theory arithmetic))") is None
    ax = z3.BitVec("ax", 16)
    result = run([observed("ax", ax)], [observed("ax", ax)], ScriptedSolver(QueryStatus8616.UNKNOWN, reason=reason))
    assert result.status is ObligationStatus8616.LIMIT
    assert result.feasibility.status is QueryStatus8616.UNKNOWN
    assert result.feasibility.typed_cause() is QueryCause8616.RESOURCE_EXHAUSTED


def test_an_unavailable_solver_is_inconclusive_with_its_own_cause() -> None:
    ax = z3.BitVec("ax", 16)
    result = run([observed("ax", ax)], [observed("ax", ax)], ScriptedSolver(QueryStatus8616.UNAVAILABLE, reason="no solver"))
    assert result.status is ObligationStatus8616.INCONCLUSIVE
    assert result.feasibility.typed_cause() is QueryCause8616.SOLVER_UNAVAILABLE
    assert result.difference.status is QueryStatus8616.NOT_RUN and result.witness == ()


def test_a_rejected_query_is_a_typed_error_with_the_solver_message(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []

    class Rejecting:
        def set(self, name: str, value: object) -> None:
            """Accept the solver options."""

        def add(self, *terms: object) -> None:
            """Refuse every assertion like a solver that cannot parse it."""
            seen.append("add")
            raise z3.Z3Exception("Parser error")

    monkeypatch.setattr(z3, "Solver", Rejecting)
    outcome = Z3SolverSession8616(5000).check([z3.BoolVal(True)])
    assert outcome.status is QueryStatus8616.ERROR and outcome.typed_cause() is QueryCause8616.SOLVER_EXCEPTION
    assert outcome.reason == "Z3Exception: Parser error" and seen == ["add"]


def test_real_solver_session_decodes_a_witness_and_rejects_a_bad_budget() -> None:
    ax = z3.BitVec("ax", 16)
    session = Z3SolverSession8616(5000)
    assert session.check([ax == 0x1234]).status is QueryStatus8616.SAT
    assert session.integer(ax) == 0x1234 and session.holds(ax == 0x1234) is True
    assert session.check([ax == 0, ax == 1]).status is QueryStatus8616.UNSAT
    assert session.integer(ax) is None and session.holds(ax == 0) is None
    with pytest.raises(ValueError, match="positive"):
        Z3SolverSession8616(0)


def test_lost_carry_mutant_is_detected_by_a_real_query() -> None:
    ax, cf = z3.BitVec("ax", 16), z3.BitVec("cf", 16)
    source = [observed("dx", ax + cf)]
    candidate = [observed("dx", ax)]
    result = check_obligation_8616(
        source, candidate, domain=[cf == 1, ax == 0], inputs=[("ax", ax), ("cf", cf)], solver=Z3SolverSession8616(5000),
    )
    assert result.status is ObligationStatus8616.COUNTEREXAMPLE and result.first_observation == "dx"
    assert dict(result.witness) == {"ax": 0, "cf": 1}
