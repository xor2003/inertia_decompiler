"""Solver strategies of the focused checks: a reused context, bounded work and a premise-first decision.

Controls: a context reused over one immutable base decides the same
obligations as fresh queries, in any order, and is back at its base after a
query that raises and after a forced timeout. A spent query, wall or
expression bound defers each further query with the bound that deferred it
and issues no solver call; the obligation ends as a typed limit. A missing
live input is reported before any solver query in the focused mode, while
the audit mode leaves it to the queries and may find more: the cheap check
never upgrades its answer.
"""

from __future__ import annotations

import dataclasses

import pytest
import z3

from inertia.ir.core import IRInstr
from inertia.validation.symbolic_obligation import (
    ObligationResult8616,
    ObligationStatus8616,
    QueryCause8616,
    QueryStatus8616,
    SymbolicObservation8616,
    Z3SolverSession8616,
    check_obligation_8616,
)
from tools.dev.semantic_replay.check import ADC16_STOP_ADDRESS, compare_views_8616, evaluate_family_8616
from tools.dev.semantic_replay.entry_contract import ADC16_ENTRY_CONTRACT_8616
from tools.dev.semantic_replay.families import FAMILY_CASES_8616
from tools.dev.semantic_replay.fixtures import (
    ADC16_ADDRESS,
    ADC16_BYTES,
    EncodedViews8616,
    lift_region_8616,
    lost_carry_mutant_8616,
)
from tools.dev.semantic_replay.solver import (
    BudgetedSolverSession8616,
    BudgetStop8616,
    IncrementalSolverSession8616,
    QueryBudget8616,
    RetainingSolverSession8616,
    missing_premise_8616,
)

ORDERS_8616: tuple[tuple[str, ...], ...] = (("identity", "lost_carry", "high_only"), ("high_only", "lost_carry", "identity"), ("lost_carry", "identity", "high_only"))


def _carry_pair_8616() -> tuple[EncodedViews8616, EncodedViews8616, list[tuple[str, z3.BoolRef]]]:
    """Return both views of the carry pair and the trusted entry constraints of its contract."""
    source = lift_region_8616(ADC16_BYTES, ADC16_STOP_ADDRESS)
    mutant = tuple(lost_carry_mutant_8616(source, ADC16_ADDRESS + 2))
    views, lost = EncodedViews8616(source, source), EncodedViews8616(source, mutant)
    return views, lost, ADC16_ENTRY_CONTRACT_8616.domain_constraints(dict(views.inputs()))


def _decide_8616(
    name: str, session: RetainingSolverSession8616, views: EncodedViews8616, lost: EncodedViews8616, trusted: list[tuple[str, z3.BoolRef]],
) -> ObligationResult8616:
    """Decide one named obligation of the carry pair under one session."""
    if name == "identity":
        return compare_views_8616(views, views, session, premises=trusted)
    if name == "lost_carry":
        return compare_views_8616(views, lost, session, premises=trusted)
    return compare_views_8616(views, lost, session, ("dx",), premises=trusted)


@pytest.mark.parametrize("order", ORDERS_8616)
def test_a_reused_context_decides_the_same_obligations_as_fresh_queries_in_any_order(order: tuple[str, ...]) -> None:
    views, lost, trusted = _carry_pair_8616()
    fresh = {name: _decide_8616(name, Z3SolverSession8616(5000), views, lost, trusted) for name in order}
    reused = IncrementalSolverSession8616(5000, base=trusted, retain=True)
    for name in order:
        result = _decide_8616(name, reused, views, lost, trusted)
        assert (result.status, result.first_observation) == (fresh[name].status, fresh[name].first_observation), name
        if result.status is ObligationStatus8616.COUNTEREXAMPLE:
            # Each context picks its own model: a witness counts only when it reproduces the difference when pinned.
            pinned = compare_views_8616(views, lost, Z3SolverSession8616(5000), None, dict(result.witness), trusted)
            assert pinned.status is ObligationStatus8616.COUNTEREXAMPLE, name
    # The base is asserted once; every query is pushed and popped around its own constraints: a proof asks the
    # The base is asserted once; every query is pushed and popped around its own constraints: a proof asks the
    # feasibility, the difference and the premise, a counterexample by the difference and then one query over
    # the observations before the one its model shows, followed by one each when one of them can differ.
    expected = sum(3 if fresh[name].status is ObligationStatus8616.PROVED else 2 for name in order)
    located = [query for query in reused.queries if query.constraints[-1][0] == "first-difference"]
    assert reused.assertion_count == len(trusted) and reused.checks == expected + len(located)
    assert [query.status for query in located] in ([QueryStatus8616.UNSAT], [QueryStatus8616.SAT, *([QueryStatus8616.UNSAT] * (len(located) - 2)), QueryStatus8616.SAT])


def test_the_reused_context_is_isolated_after_an_error_and_a_forced_timeout() -> None:
    base = z3.BitVec("base", 8) == 3
    value = z3.BitVec("value", 8)
    session = IncrementalSolverSession8616(20000, base=[("base", base)])
    refused = session.check([value])  # a bit-vector term is not a Boolean constraint: the solver refuses it
    assert refused.status is QueryStatus8616.ERROR and refused.typed_cause() is QueryCause8616.SOLVER_EXCEPTION
    assert session.assertion_count == 1 and session.checks == 0
    # Factoring a 128-bit product into three factors is far beyond one millisecond: the solver is forced to time out.
    x, y, z = z3.BitVecs("factor_x factor_y factor_z", 128)
    hard = z3.And(x * y * z == z3.BitVecVal((1 << 128) - 1, 128), x > 1, y > 1, z > 1)
    forced = IncrementalSolverSession8616(1)
    timed = forced.check([hard])
    assert timed.status is QueryStatus8616.TIMEOUT and forced.assertion_count == 0 and forced.checks == 1
    fresh = Z3SolverSession8616(20000)
    # The forced bound stays with the context until it is raised again; isolation does not depend on it.
    forced.set_timeout(20000)
    for context in (session, forced):
        decided = context.check([("value", value == 7)])
        assert decided.status is QueryStatus8616.SAT and decided.milliseconds > 0 and context.integer(value) == 7
        assert context.check([value == 7, value == 8]).status is fresh.check([value == 7, value == 8]).status is QueryStatus8616.UNSAT
    assert session.assertion_count == 1 and session.checks == 2 and forced.checks == 3


class _Clock8616:
    """A wall clock a test sets by hand."""

    def __init__(self) -> None:
        """Start at zero."""
        self.now = 0.0

    def __call__(self) -> float:
        """Return the time the test set."""
        return self.now


def _observations_8616(differing: bool = True) -> tuple[list[SymbolicObservation8616], list[SymbolicObservation8616]]:
    """Return two observations of one name that differ on every input, or agree on every input."""
    shared = z3.BitVec("shared_value", 8)
    return [SymbolicObservation8616("value", shared, z3.BoolVal(True))], [SymbolicObservation8616("value", z3.BitVec("right_value", 8) if differing else shared, z3.BoolVal(True))]


def test_a_spent_budget_defers_each_query_with_its_bound_and_issues_no_solver_call() -> None:
    left, right = _observations_8616()
    inner = Z3SolverSession8616(5000, retain=True)
    budgeted = BudgetedSolverSession8616(inner, QueryBudget8616(max_queries=2, max_wall_ms=100), clock=_Clock8616())
    left, right = _observations_8616(differing=False)
    limited = check_obligation_8616(left, right, domain=[], inputs=[], solver=budgeted)
    # Feasibility and the difference were decided; the premise query that would complete the proof was deferred and
    # ends the obligation as a limit. The owner reports the premise query in the difference slot once no difference is left.
    assert limited.status is ObligationStatus8616.LIMIT and [query.status for query in inner.queries] == [QueryStatus8616.SAT, QueryStatus8616.UNSAT]
    assert limited.premise is not None and limited.premise.status is QueryStatus8616.NOT_RUN and limited.premise.typed_cause() is QueryCause8616.RESOURCE_EXHAUSTED
    assert budgeted.deferred == ((BudgetStop8616.QUERIES, "2 of 2 queries issued"),) and len(inner.queries) == 2
    later = check_obligation_8616(left, right, domain=[], inputs=[], solver=budgeted)
    assert later.status is ObligationStatus8616.LIMIT and later.feasibility.status is QueryStatus8616.NOT_RUN and len(inner.queries) == 2
    # The deferred queries are the premise of the first obligation and the feasibility of the second.
    assert [stop for stop, _detail in budgeted.deferred] == [BudgetStop8616.QUERIES] * 2 and budgeted.issued == 2
    clock = _Clock8616()
    walled = BudgetedSolverSession8616(Z3SolverSession8616(5000, retain=True), QueryBudget8616(max_queries=10, max_wall_ms=100), clock=clock)
    clock.now = 0.5  # half a second has passed since the budget started
    stopped = check_obligation_8616(left, right, domain=[], inputs=[], solver=walled)
    assert stopped.status is ObligationStatus8616.LIMIT and walled.deferred == ((BudgetStop8616.WALL, "500.0 of 100 milliseconds spent"),) and walled.queries == []
    sized = BudgetedSolverSession8616(Z3SolverSession8616(5000, retain=True), QueryBudget8616(max_queries=10, max_wall_ms=100000, max_expression_chars=20), clock=_Clock8616())
    wide = SymbolicObservation8616("value", z3.BitVec("a_wide_free_input", 8) * z3.BitVec("another_wide_input", 8), z3.BoolVal(True))
    oversized = check_obligation_8616([wide], _observations_8616(differing=False)[1], domain=[], inputs=[], solver=sized)
    assert oversized.status is ObligationStatus8616.LIMIT and sized.deferred[0][0] is BudgetStop8616.EXPRESSION and "expression characters" in sized.deferred[0][1]
    with pytest.raises(ValueError, match="positive bounds"):
        QueryBudget8616(0, 100)


def _broken_region_8616() -> tuple[tuple[IRInstr, ...], tuple[IRInstr, ...]]:
    """Return the carry region and the same region without the move that defines its first operand."""
    source = lift_region_8616(ADC16_BYTES, ADC16_STOP_ADDRESS)
    return source, source[1:]


def test_a_missing_live_input_is_reported_before_any_solver_query_and_the_audit_may_find_more() -> None:
    _source, broken = _broken_region_8616()
    views = EncodedViews8616(broken, broken)
    assert views.source.refusal is None and views.source.premise_gaps
    counted = Z3SolverSession8616(5000, retain=True)
    early = compare_views_8616(views, views, counted, premise_first=True)
    # Both sides read the missing definition: the obligation carries the gap of each side.
    gaps = (*views.source.premise_gaps, *views.candidate_result.premise_gaps)
    assert early.status is ObligationStatus8616.INCONCLUSIVE and early.live_gaps == gaps and early.dead_gaps == ()
    assert early.feasibility.status is early.difference.status is QueryStatus8616.NOT_RUN and counted.queries == []
    queried = compare_views_8616(views, views, counted)
    assert len(counted.queries) == 3 and queried.status is ObligationStatus8616.INCONCLUSIVE and queried.live_gaps == early.live_gaps
    # A gap that no observation references is dead: it does not stop the comparison.
    unrelated = [SymbolicObservation8616("apart", z3.BitVec("apart_value", 8), z3.BoolVal(True))]
    assert missing_premise_8616(unrelated, unrelated, views.source.premise_gaps, (None, None)) is None
    # Through the case pipeline: the focused mode stops at the missing input, the audit mode prices the query and shows the lost definedness.
    family = FAMILY_CASES_8616["adc16-carry"]
    dropped = dataclasses.replace(family, typed_mutant=lambda region: region[1:])
    focused, _views, _lost = evaluate_family_8616(Z3SolverSession8616(5000, retain=True), dropped, premise_first=True)
    audit, _views, _lost = evaluate_family_8616(Z3SolverSession8616(5000, retain=True), dropped, premise_first=False)
    focused_mutant = next(item for item in focused if item.name == "mutant")
    audit_mutant = next(item for item in audit if item.name == "mutant")
    assert focused_mutant.result.status is ObligationStatus8616.INCONCLUSIVE and focused_mutant.result.live_gaps
    # The audit counterexample asks the feasibility, is settled by the difference and then asks, one query each,
    # the observations before the first difference.
    assert audit_mutant.result.status is ObligationStatus8616.COUNTEREXAMPLE and len(audit_mutant.retained) >= 2
    assert audit_mutant.retained[1].constraints[-1][0] == "difference"
    assert all(query.constraints[-1][0] == "first-difference" for query in audit_mutant.retained[2:])
    assert len(focused_mutant.retained) == 0
