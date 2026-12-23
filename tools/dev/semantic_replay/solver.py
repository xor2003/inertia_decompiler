"""Solver strategies of the focused checks: one reused context, bounded work and a premise-first refusal.

Layer: Tooling/development harness.
Responsibility: offer the solver boundary the validation owner checks
through, in three strategies an operator can compare. An incremental session
reuses one Z3 context over one immutable base and isolates every query with
push and pop, on the error path too. A budgeted session bounds the queries,
the wall time and the expression size of one case, stops issuing solver calls
once a bound is spent and records each deferred query with the bound that
deferred it. A premise-first decision reports a missing live input, or an
encoding refusal, before any solver runs: the investigation stops at that
boundary instead of pricing a symbolic answer it cannot trust. Nothing here
changes a verdict: each strategy feeds the same typed outcomes to the
validation owner's check, and the fresh per-query session stays the default.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

import z3

from inertia.validation.symbolic_encoding import (
    SymbolicEncodingRefusal8616,
    SymbolicPremiseGap8616,
    term_references_8616,
)
from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationResult8616,
    ObligationStatus8616,
    QueryCause8616,
    QueryOutcome8616,
    QueryStatus8616,
    RetainedQuery8616,
    SolverSession8616,
    SymbolicObservation8616,
    Z3SolverSession8616,
    solver_reason_cause_8616,
    solver_reason_status_8616,
)

__all__ = [
    "BudgetStop8616",
    "BudgetedSolverSession8616",
    "IncrementalSolverSession8616",
    "QueryBudget8616",
    "RetainingSolverSession8616",
    "check_unrestricted_8616",
    "missing_premise_8616",
]


class RetainingSolverSession8616(Protocol):
    """The solver boundary the harness checks through: the validation owner's boundary plus the retained queries."""

    def check(self, constraints: Sequence[object]) -> QueryOutcome8616:
        """Decide one conjunction and retain its model when satisfiable."""
        ...

    def holds(self, condition: object) -> bool | None:
        """Evaluate one Boolean condition under the retained model."""
        ...

    def integer(self, term: object) -> int | None:
        """Decode one bit-vector term under the retained model."""
        ...

    @property
    def timeout_ms(self) -> int:
        """Return the per-query timeout in milliseconds."""
        ...

    @property
    def queries(self) -> list[RetainedQuery8616]:
        """Return the queries retained so far, in the order they ran."""
        ...


def _named_8616(constraints: Sequence[object]) -> list[tuple[str, object]]:
    """Name every constraint: a supplied ``(name, term)`` pair or its assertion index."""
    named: list[tuple[str, object]] = []
    for index, item in enumerate(constraints):
        named.append((item[0], item[1]) if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str) else (f"c{index}", item))
    return named


def _sexpr_8616(term: object) -> str:
    """Return the canonical solver text of one constraint term, refusing a non-expression."""
    if not isinstance(term, z3.ExprRef):
        raise TypeError(f"constraint is not a Z3 expression: {term!r}")
    return str(term.sexpr())


def _termination_8616(result: z3.CheckSatResult, solver: z3.Solver) -> QueryStatus8616:
    """Return the typed termination of one finished solver call."""
    if result == z3.sat:
        return QueryStatus8616.SAT
    if result == z3.unsat:
        return QueryStatus8616.UNSAT
    return solver_reason_status_8616(str(solver.reason_unknown()))


def _outcome_8616(status: QueryStatus8616, reason: str, started: float, cause: QueryCause8616 | None = None) -> QueryOutcome8616:
    """Build one outcome with its measured wall time and its recorded typed cause."""
    return QueryOutcome8616(status, reason, (time.perf_counter() - started) * 1000.0, cause)


class _RetainingModelSession8616:
    """Shared model handling of the two Z3 sessions: the last satisfiable query's model, kept for decoding."""

    def __init__(self, timeout_ms: int, *, retain: bool) -> None:
        """Bind one per-query timeout in milliseconds and whether to retain query text."""
        if timeout_ms <= 0:
            raise ValueError("solver timeout must be a positive number of milliseconds")
        self._timeout_ms = timeout_ms
        self._model: z3.ModelRef | None = None
        self._retain = retain
        self.queries: list[RetainedQuery8616] = []

    @property
    def timeout_ms(self) -> int:
        """Return the per-query timeout in milliseconds."""
        return self._timeout_ms

    def holds(self, condition: object) -> bool | None:
        """Evaluate one Boolean condition under the retained model."""
        if self._model is None:
            return None
        return z3.is_true(z3.simplify(self._model.eval(condition, model_completion=True)))

    def integer(self, term: object) -> int | None:
        """Decode one bit-vector term under the retained model, completing free inputs."""
        if self._model is None:
            return None
        decoded = z3.simplify(self._model.eval(term, model_completion=True))
        return decoded.as_long() if isinstance(decoded, z3.BitVecNumRef) else None

    def _retain_8616(self, solver: z3.Solver, named: Sequence[tuple[str, object]], status: QueryStatus8616) -> None:
        """Keep the reproducible solver input of one query: text, named constraints, solver identity and bound."""
        if not self._retain:
            return
        smt2 = solver.to_smt2()
        self.queries.append(
            RetainedQuery8616(
                smt2, tuple((name, _sexpr_8616(term)) for name, term in named), status, z3.get_version_string(),
                (("timeout", str(self._timeout_ms)),), self._timeout_ms, hashlib.sha256(smt2.encode()).hexdigest(),
            )
        )


class IncrementalSolverSession8616(_RetainingModelSession8616):
    """One Z3 context reused for every query of one case over one immutable base.

    The base is asserted once. Every query then pushes its own constraints,
    decides, keeps its model and pops in a ``finally`` clause, so a query that
    raises, times out or is cancelled leaves the context exactly at the base:
    the next query sees the base and its own constraints, nothing else.
    """

    def __init__(self, timeout_ms: int, *, base: Sequence[object] = (), retain: bool = False) -> None:
        """Bind the per-query timeout, the immutable base and whether to retain query text."""
        super().__init__(timeout_ms, retain=retain)
        self._solver = z3.Solver()
        self._solver.set("timeout", self._timeout_ms)
        self._base = _named_8616(base)
        self._solver.add(*[term for _name, term in self._base])
        self._checks = 0

    @property
    def assertion_count(self) -> int:
        """Return how many assertions the context holds now; between queries it is the size of the base."""
        return len(self._solver.assertions())

    @property
    def checks(self) -> int:
        """Return how many solver calls this context made."""
        return self._checks

    def set_timeout(self, timeout_ms: int) -> None:
        """Bind another per-query timeout for the queries that follow; the base and the isolation stay as they are."""
        if timeout_ms <= 0:
            raise ValueError("solver timeout must be a positive number of milliseconds")
        self._solver.set("timeout", timeout_ms)
        self._timeout_ms = timeout_ms

    def check(self, constraints: Sequence[object]) -> QueryOutcome8616:
        """Decide the base conjoined with ``constraints`` under the bound, then return to the base."""
        return self._decide(self._solver, constraints)

    def check_unrestricted(self, constraints: Sequence[object]) -> QueryOutcome8616:
        """Exclude the local base from universal queries while retaining their model and cost."""
        if not self._base:
            return self.check(constraints)
        solver = z3.Solver()
        solver.set("timeout", self._timeout_ms)
        return self._decide(solver, constraints)

    def _decide(self, solver: z3.Solver, constraints: Sequence[object]) -> QueryOutcome8616:
        """Decide one scoped conjunction on the selected solver."""
        started = time.perf_counter()
        self._model = None
        solver.push()
        try:
            named = _named_8616(constraints)
            solver.add(*[term for _name, term in named])
            self._checks += 1
            result = solver.check()
            status = _termination_8616(result, solver)
            # The model belongs to the asserted query: it is taken while the query is still pushed.
            if status is QueryStatus8616.SAT:
                self._model = solver.model()
            self._retain_8616(solver, named, status)
        except z3.Z3Exception as error:
            return _outcome_8616(QueryStatus8616.ERROR, f"Z3Exception: {error}", started)
        finally:
            solver.pop()
        if status is QueryStatus8616.SAT:
            return _outcome_8616(status, "", started)
        if status is QueryStatus8616.UNSAT:
            return _outcome_8616(status, "", started)
        reason = str(solver.reason_unknown())
        return _outcome_8616(status, reason, started, solver_reason_cause_8616(reason))


class BudgetStop8616(StrEnum):
    """The bound that deferred one query."""

    QUERIES = "queries"
    WALL = "wall"
    EXPRESSION = "expression"


@dataclass(frozen=True, )
class QueryBudget8616:
    """What one case may spend on its residual solver queries."""

    max_queries: int
    max_wall_ms: int
    max_expression_chars: int | None = None

    def __post_init__(self) -> None:
        """Refuse a budget that is not a positive bound."""
        if self.max_queries < 1 or self.max_wall_ms < 1 or (self.max_expression_chars is not None and self.max_expression_chars < 1):
            raise ValueError("a query budget needs positive bounds")


class BudgetedSolverSession8616:
    """One session behind one budget: a spent bound defers the query and issues no solver call."""

    def __init__(self, session: RetainingSolverSession8616, budget: QueryBudget8616, *, clock: Callable[[], float] = time.perf_counter) -> None:
        """Wrap one session, start the wall clock of one budget and bind the clock a test can control."""
        self._session = session
        self.budget = budget
        self._clock = clock
        self._started = clock()
        self.issued = 0
        self.deferred: tuple[tuple[BudgetStop8616, str], ...] = ()

    @property
    def queries(self) -> list[RetainedQuery8616]:
        """Return the retained queries of the wrapped session."""
        return list(self._session.queries)

    def _defer_8616(self, stop: BudgetStop8616, detail: str) -> QueryOutcome8616:
        """Record one deferred query with the bound that deferred it and return its typed non-result."""
        object.__setattr__(self, "deferred", (*self.deferred, (stop, detail)))
        return QueryOutcome8616(QueryStatus8616.NOT_RUN, f"deferred: {stop.value} budget spent: {detail}", 0.0, QueryCause8616.RESOURCE_EXHAUSTED)

    def check(self, constraints: Sequence[object]) -> QueryOutcome8616:
        """Issue one query while every bound holds; otherwise defer it without calling the solver."""
        return self._issue(constraints, unrestricted=False)

    def check_unrestricted(self, constraints: Sequence[object]) -> QueryOutcome8616:
        """Charge the same budget for a universal query outside local premises."""
        return self._issue(constraints, unrestricted=True)

    def _issue(self, constraints: Sequence[object], *, unrestricted: bool) -> QueryOutcome8616:
        """Apply all resource bounds before dispatching to the chosen domain."""
        if self.issued >= self.budget.max_queries:
            return self._defer_8616(BudgetStop8616.QUERIES, f"{self.issued} of {self.budget.max_queries} queries issued")
        elapsed_ms = (self._clock() - self._started) * 1000.0
        if elapsed_ms > self.budget.max_wall_ms:
            return self._defer_8616(BudgetStop8616.WALL, f"{elapsed_ms:.1f} of {self.budget.max_wall_ms} milliseconds spent")
        if self.budget.max_expression_chars is not None:
            size = sum(len(_sexpr_8616(term)) for _name, term in _named_8616(constraints))
            if size > self.budget.max_expression_chars:
                return self._defer_8616(BudgetStop8616.EXPRESSION, f"{size} of {self.budget.max_expression_chars} expression characters")
        self.issued += 1
        if unrestricted:
            return check_unrestricted_8616(self._session, constraints)
        return self._session.check(constraints)

    @property
    def timeout_ms(self) -> int:
        """Return the per-query timeout of the wrapped session."""
        return self._session.timeout_ms

    def holds(self, condition: object) -> bool | None:
        """Evaluate one Boolean condition under the wrapped session's retained model."""
        return self._session.holds(condition)

    def integer(self, term: object) -> int | None:
        """Decode one bit-vector term under the wrapped session's retained model."""
        return self._session.integer(term)


def missing_premise_8616(
    source: Sequence[SymbolicObservation8616], candidate: Sequence[SymbolicObservation8616], gaps: Sequence[SymbolicPremiseGap8616],
    refusals: Sequence[SymbolicEncodingRefusal8616 | None],
) -> ObligationResult8616 | None:
    """Return the result of a comparison the solver cannot settle, or ``None`` when it may run.

    An encoding refusal of either side leaves the comparison unsupported and
    a missing definition that any observation references leaves it
    inconclusive; both are decided from the typed views alone, without one
    solver query. A gap that no observation references is dead here and does
    not stop the comparison; the owner's check reports it as such.
    """
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    refused = next((item for item in refusals if item is not None), None)
    if refused is not None:
        return ObligationResult8616(ObligationStatus8616.UNSUPPORTED, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run, refusal=refused)
    terms = [part for item in (*source, *candidate) for part in (item.value, item.defined, item.known, item.presence) if part is not None]
    live = tuple(gap for gap in gaps if any(term_references_8616(term, gap.value) for term in terms))
    if not live:
        return None
    first = next(
        (item.name for item in source for part in (item.value, item.defined, item.known, item.presence) if part is not None and any(term_references_8616(part, gap.value) for gap in live)),
        None,
    )
    dead = tuple(gap for gap in gaps if gap not in live)
    return ObligationResult8616(
        ObligationStatus8616.INCONCLUSIVE, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run, first, refusal=None,
        live_gaps=live, dead_gaps=dead,
    )


def check_unrestricted_8616(session: SolverSession8616, constraints: Sequence[object]) -> QueryOutcome8616:
    """Only use sessions that can establish an unrestricted proof domain."""
    if isinstance(session, (IncrementalSolverSession8616, BudgetedSolverSession8616)):
        return session.check_unrestricted(constraints)
    if isinstance(session, Z3SolverSession8616):
        return session.check(constraints)
    return QueryOutcome8616(QueryStatus8616.UNAVAILABLE, "session cannot establish an unrestricted domain")
