# cython: language_level=3, infer_types=True
"""Typed symbolic obligation check over two encoded views of one region.

Layer: Validation.
Responsibility: compare two observation sets that were encoded from two
existing typed views under one shared entry domain, and report one typed
outcome per obligation. The check first proves the entry domain nonempty,
then asks one disjunction of labeled observation differences, locates the
earliest observation that can differ and finally separates agreement from a
premise the source itself leaves undefined. It
keeps the solver termination, the infeasibility, the encoding refusal, the
resource limit and the infrastructure error as distinct causes and never
upgrades a refusal or an unknown into agreement. A result is diagnostic
evidence for a declared scope only: it never grants DCE, widening, recovery,
fallback or matrix acceptance, and the existing tail validation verdict
remains authoritative.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

import z3

from .symbolic_encoding import (
    SymbolicEncodingRefusal8616,
    SymbolicEncodingRefusalKind8616,
    SymbolicPremiseGap8616,
    term_references_8616,
)

__all__ = [
    "BOUNDARY_ORDER_8616",
    "ComparisonMethod8616",
    "ObligationResult8616",
    "ObligationStatus8616",
    "QueryCause8616",
    "QueryOutcome8616",
    "QueryStatus8616",
    "RetainedQuery8616",
    "SolverSession8616",
    "SymbolicObservation8616",
    "Z3SolverSession8616",
    "check_obligation_8616",
    "expression_digest_8616",
    "observation_difference_8616",
    "solver_reason_cause_8616",
    "solver_reason_status_8616",
    "symbolic_known_mask_8616",
]

#: Order of the boundary state: it is observed after every event of the region.
BOUNDARY_ORDER_8616: int = 1 << 30
_TIMEOUT_REASONS_8616: frozenset[str] = frozenset({"timeout", "canceled"})
_MEMORY_REASONS_8616: frozenset[str] = frozenset({"max. memory exceeded", "memout", "memory bounds exceeded"})


class ObligationStatus8616(StrEnum):
    """Typed outcome of one obligation over its declared scope."""

    PROVED = "proved"
    COUNTEREXAMPLE = "counterexample"
    INFEASIBLE = "infeasible"
    INCONCLUSIVE = "inconclusive"
    UNSUPPORTED = "unsupported"
    LIMIT = "limit"
    ERROR = "error"


class QueryStatus8616(StrEnum):
    """Typed termination of one solver query; refusals never become answers."""

    NOT_RUN = "not_run"
    SAT = "sat"
    UNSAT = "unsat"
    UNKNOWN = "unknown"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class QueryCause8616(StrEnum):
    """Typed cause of one query termination: what kind of thing ended the query."""

    NOT_RUN = "not_run"
    DECIDED = "decided"
    SOLVER_TIMEOUT = "solver_timeout"
    SOLVER_UNAVAILABLE = "solver_unavailable"
    RESOURCE_EXHAUSTED = "resource_exhausted"
    SOLVER_UNKNOWN = "solver_unknown"
    SOLVER_EXCEPTION = "solver_exception"


_DEFAULT_CAUSES_8616: dict[QueryStatus8616, QueryCause8616] = {
    QueryStatus8616.NOT_RUN: QueryCause8616.NOT_RUN,
    QueryStatus8616.SAT: QueryCause8616.DECIDED,
    QueryStatus8616.UNSAT: QueryCause8616.DECIDED,
    QueryStatus8616.TIMEOUT: QueryCause8616.SOLVER_TIMEOUT,
    QueryStatus8616.UNAVAILABLE: QueryCause8616.SOLVER_UNAVAILABLE,
    QueryStatus8616.UNKNOWN: QueryCause8616.SOLVER_UNKNOWN,
    QueryStatus8616.ERROR: QueryCause8616.SOLVER_EXCEPTION,
}


class ComparisonMethod8616(StrEnum):
    """Method that produced one obligation outcome."""

    DIRECT_QUERY = "direct_query"
    TYPED_IDENTITY = "typed_identity"
    INVARIANT = "invariant"
    INSTANTIATED_LEMMA = "instantiated_lemma"
    PRIOR_PROOF_REUSE = "prior_proof_reuse"
    CONCRETE_REPLAY = "concrete_replay"


@dataclass(frozen=True, )
class SymbolicObservation8616:
    """One required observation of one side, bound to its own source identity.

    ``value`` is ``None`` when the side never produced the observation.
    ``presence`` is ``None`` when the observation is unconditional; otherwise
    it is the guard under which the side produces it. ``known`` is the
    per-bit mask of the bits the side proves; a difference counts only on bits
    both sides prove, and a bit the source proves but the candidate does not
    is a violation. ``defined`` states whether every bit is proven; when
    ``known`` is absent it decides all bits together.

    ``order`` is the position of the observation in the order the region
    produces it: an event carries the position of its machine instruction and the
    boundary state is observed after every event. Both sides place every
    observation of the contract, an event one side did not produce where the
    other side produced it, and the source's order ranks the pairs. The first
    differing observation is the earliest that can differ in this order, ties keeping
    the contract order; ``0`` is the order of an observation its producer
    did not place.

    Attributes:
        name: The observation name shared by both sides.
        value: The observed term, or ``None`` when the side never produced it.
        defined: Whether every bit of the value is proven.
        presence: The guard under which the side produces it, or ``None``.
        known: The per-bit mask of the proven bits, or ``None``.
        order: Where the region produces the observation; see above.
    """

    name: str
    value: z3.BitVecRef | None
    defined: z3.BoolRef
    presence: z3.BoolRef | None = None
    known: z3.BitVecRef | None = None
    order: int = 0


@dataclass(frozen=True, )
class QueryOutcome8616:
    """Termination, retained solver cause and cost of one query."""

    status: QueryStatus8616
    reason: str = ""
    milliseconds: float = 0.0
    cause: QueryCause8616 | None = None

    def typed_cause(self) -> QueryCause8616:
        """Return the recorded cause, or the default cause of the termination."""
        return self.cause if self.cause is not None else _DEFAULT_CAUSES_8616[self.status]


@dataclass(frozen=True, )
class ObligationResult8616:
    """Typed result of one obligation with its scope evidence.

    ``labeled_differences`` keeps the difference term of every observation in
    contract order, so a caller can retain a reproducible query or localize a
    satisfiable result without rebuilding the formula.
    """

    status: ObligationStatus8616
    method: ComparisonMethod8616
    feasibility: QueryOutcome8616
    difference: QueryOutcome8616
    first_observation: str | None = None
    witness: tuple[tuple[str, int], ...] = ()
    refusal: SymbolicEncodingRefusal8616 | None = None
    labeled_differences: tuple[tuple[str, object], ...] = ()
    premise: QueryOutcome8616 | None = None
    live_gaps: tuple[SymbolicPremiseGap8616, ...] = ()
    dead_gaps: tuple[SymbolicPremiseGap8616, ...] = ()


@dataclass(frozen=True, )
class RetainedQuery8616:
    """Reproducible solver input of one query: text, named constraints and solver identity."""

    smt2: str
    constraints: tuple[tuple[str, str], ...]
    status: QueryStatus8616
    solver_version: str
    options: tuple[tuple[str, str], ...]
    timeout_ms: int
    digest: str


def expression_digest_8616(term: object) -> tuple[int, str]:
    """Return the s-expression size in characters and the SHA-256 of one term's canonical text."""
    text = _sexpr_8616(term)
    return len(text), hashlib.sha256(text.encode()).hexdigest()


def _sexpr_8616(term: object) -> str:
    """Return the canonical solver text of one constraint term, refusing a non-expression."""
    if not isinstance(term, z3.ExprRef):
        raise TypeError(f"constraint is not a Z3 expression: {term!r}")
    return str(term.sexpr())


def _named_8616(constraints: Sequence[object]) -> list[tuple[str, object]]:
    """Name every constraint: a supplied ``(name, term)`` pair or its assertion index."""
    return [_named_pair_8616(item, f"c{index}") for index, item in enumerate(constraints)]


def _named_pair_8616(item: object, default: str) -> tuple[str, object]:
    """Return the supplied name and term of one constraint, or its default name."""
    if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str):
        return (item[0], item[1])
    return (default, item)


class SolverSession8616(Protocol):
    """Boundary to one solver; production uses Z3 and tests supply doubles."""

    def check(self, constraints: Sequence[object]) -> QueryOutcome8616:
        """Decide one conjunction and retain its model when satisfiable."""
        ...

    def holds(self, condition: object) -> bool | None:
        """Evaluate one Boolean condition under the retained model."""
        ...

    def integer(self, term: object) -> int | None:
        """Decode one bit-vector term under the retained model."""
        ...


def solver_reason_status_8616(reason: str) -> QueryStatus8616:
    """Map one solver ``reason_unknown`` text to its typed termination."""
    if reason in _TIMEOUT_REASONS_8616:
        return QueryStatus8616.TIMEOUT
    return QueryStatus8616.UNKNOWN


def solver_reason_cause_8616(reason: str) -> QueryCause8616 | None:
    """Return the typed cause of one ``reason_unknown`` that is not the default of its status.

    The solver reports why it gave no answer only as text; this is the single
    place that reads it. A memory limit is a resource stop, never an
    undecidable formula.
    """
    return QueryCause8616.RESOURCE_EXHAUSTED if reason in _MEMORY_REASONS_8616 else None


def _termination_8616(result: z3.CheckSatResult, solver: z3.Solver) -> QueryStatus8616:
    """Return the typed termination of one finished solver call."""
    if result == z3.sat:
        return QueryStatus8616.SAT
    if result == z3.unsat:
        return QueryStatus8616.UNSAT
    return solver_reason_status_8616(str(solver.reason_unknown()))


def _decided_status_8616(outcome: QueryOutcome8616) -> ObligationStatus8616 | None:
    """Return the obligation status one non-answer termination decides alone."""
    if outcome.typed_cause() is QueryCause8616.RESOURCE_EXHAUSTED:
        return ObligationStatus8616.LIMIT
    status = outcome.status
    return {
        QueryStatus8616.TIMEOUT: ObligationStatus8616.LIMIT,
        QueryStatus8616.UNKNOWN: ObligationStatus8616.INCONCLUSIVE,
        QueryStatus8616.UNAVAILABLE: ObligationStatus8616.INCONCLUSIVE,
        QueryStatus8616.ERROR: ObligationStatus8616.ERROR,
        QueryStatus8616.NOT_RUN: ObligationStatus8616.INCONCLUSIVE,
    }.get(status)


class Z3SolverSession8616:
    """One Z3 query budget: a fresh solver per query, the model kept for decoding.

    With ``retain`` on, every decided query keeps its solver text, named
    constraints, solver version, options and timeout so a failing query can be
    replayed from the artifact alone. Retention is off by default: normal
    decompilation must not pay for diagnostics it does not request.
    """

    def __init__(self, timeout_ms: int, *, retain: bool = False) -> None:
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

    def check(self, constraints: Sequence[object]) -> QueryOutcome8616:
        """Decide one conjunction under the bound and retain the solver cause."""
        started = time.perf_counter()
        self._model = None
        solver = z3.Solver()
        solver.set("timeout", self._timeout_ms)
        try:
            named = _named_8616(constraints)
            solver.add(*[term for _name, term in named])
            result = solver.check()
        except z3.Z3Exception as error:
            return self._outcome(QueryStatus8616.ERROR, f"Z3Exception: {error}", started)
        if self._retain:
            smt2 = solver.to_smt2()
            self.queries.append(
                RetainedQuery8616(
                    smt2, tuple((name, _sexpr_8616(term)) for name, term in named), _termination_8616(result, solver),
                    z3.get_version_string(), (("timeout", str(self._timeout_ms)),), self._timeout_ms,
                    hashlib.sha256(smt2.encode()).hexdigest(),
                )
            )
        if result == z3.sat:
            self._model = solver.model()
            return self._outcome(QueryStatus8616.SAT, "", started)
        if result == z3.unsat:
            return self._outcome(QueryStatus8616.UNSAT, "", started)
        reason = str(solver.reason_unknown())
        return self._outcome(solver_reason_status_8616(reason), reason, started, solver_reason_cause_8616(reason))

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
        return decoded.as_long() if z3.is_bv_value(decoded) else None

    @staticmethod
    def _outcome(status: QueryStatus8616, reason: str, started: float, cause: QueryCause8616 | None = None) -> QueryOutcome8616:
        """Build one outcome with its measured wall time and its recorded typed cause."""
        return QueryOutcome8616(status, reason, (time.perf_counter() - started) * 1000.0, cause)


def _presence_8616(observation: SymbolicObservation8616) -> z3.BoolRef:
    """Return the guard under which one side produces one observation.

    An observation without a guard is unconditional when the side produces a
    value and never produced when the side has no value for it.
    """
    if observation.presence is not None:
        return observation.presence
    return z3.BoolVal(observation.value is not None)


def symbolic_known_mask_8616(observation: SymbolicObservation8616) -> z3.BitVecRef:
    """Return the per-bit mask of the bits one side proves for one present observation."""
    if observation.value is None:
        raise TypeError(f"observation {observation.name!r} is absent and has no proven bits")
    if observation.known is not None:
        return observation.known
    full = z3.BitVecVal(-1, observation.value.size())
    return z3.If(observation.defined, full, z3.BitVecVal(0, full.size()))


def observation_difference_8616(
    source: SymbolicObservation8616, candidate: SymbolicObservation8616,
) -> z3.BoolRef:
    """Return the labeled difference of one observation shared by both sides.

    A difference is a changed presence, a bit the defined source loses on the
    candidate, or two values that differ on a bit both sides prove. Bits that
    the source itself does not prove never count.
    """
    source_here, candidate_here = _presence_8616(source), _presence_8616(candidate)
    if source.value is None or candidate.value is None:
        return source_here != candidate_here
    known_source, known_candidate = symbolic_known_mask_8616(source), symbolic_known_mask_8616(candidate)
    shared = known_source & known_candidate
    lost = known_source & ~known_candidate
    differing = (source.value ^ candidate.value) & shared
    return z3.Or(
        source_here != candidate_here,
        z3.And(source_here, candidate_here, z3.Or(lost != z3.BitVecVal(0, lost.size()), differing != z3.BitVecVal(0, differing.size()))),
    )


def _unsupported_result_8616(
    source: Sequence[SymbolicObservation8616], candidate: Sequence[SymbolicObservation8616],
    refusals: Sequence[SymbolicEncodingRefusal8616 | None],
) -> ObligationResult8616 | None:
    """Return the unsupported result, or ``None`` when the comparison may run."""
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    refused = next((item for item in refusals if item is not None), None)
    if refused is not None:
        return ObligationResult8616(ObligationStatus8616.UNSUPPORTED, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run, refusal=refused)
    source_names = sorted(item.name for item in source)
    if source_names == sorted(item.name for item in candidate) and len(set(source_names)) == len(source_names):
        return None
    return ObligationResult8616(
        ObligationStatus8616.UNSUPPORTED, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run,
        refusal=SymbolicEncodingRefusal8616(
            SymbolicEncodingRefusalKind8616.UNSUPPORTED_MAPPING, "observation",
            "source and candidate observation sets differ",
        ),
    )


def _pair_observations_8616(
    source: Sequence[SymbolicObservation8616], candidate: Sequence[SymbolicObservation8616],
) -> list[tuple[SymbolicObservation8616, SymbolicObservation8616]]:
    """Pair source and candidate observations by name in source order."""
    candidate_by_name = {item.name: item for item in candidate}
    return [(item, candidate_by_name[item.name]) for item in source]


def _premise_outcome_8616(
    pairs: Sequence[tuple[SymbolicObservation8616, SymbolicObservation8616]], domain: Sequence[object],
    solver: SolverSession8616,
) -> tuple[ObligationStatus8616, QueryOutcome8616, str | None]:
    """Separate proved agreement from a source premise left undefined.

    The returned status is ``PROVED`` when every required source observation
    is defined on the whole domain, ``INCONCLUSIVE`` with the first undefined
    observation otherwise, or the typed non-answer of the premise query.
    """
    missing = [z3.And(_presence_8616(own), _unproven_8616(own)) for own, _other in pairs]
    premise = solver.check([*domain, ("premise", z3.Or(*missing) if missing else z3.BoolVal(False))])
    undecided = _decided_status_8616(premise)
    if undecided is not None:
        return undecided, premise, None
    if premise.status is QueryStatus8616.UNSAT:
        return ObligationStatus8616.PROVED, premise, None
    first = None
    for own, _other in pairs:
        if solver.holds(z3.And(_presence_8616(own), _unproven_8616(own))) is True:
            first = own.name
            break
    return ObligationStatus8616.INCONCLUSIVE, premise, first


def _decode_witness_8616(
    solver: SolverSession8616, inputs: Sequence[tuple[str, z3.BitVecRef]],
) -> tuple[tuple[str, int], ...]:
    """Decode the free entry inputs under the retained model, skipping undecided ones."""
    decoded = [(name, solver.integer(term)) for name, term in inputs]
    return tuple((name, value) for name, value in decoded if value is not None)


def _unproven_8616(observation: SymbolicObservation8616) -> z3.BoolRef:
    """Return whether one side leaves at least one bit of one present observation unproven."""
    if observation.value is None:
        return z3.BoolVal(False)
    known = symbolic_known_mask_8616(observation)
    return known != z3.BitVecVal(-1, known.size())


def _split_gaps_8616(
    source: Sequence[SymbolicObservation8616], candidate: Sequence[SymbolicObservation8616], gaps: Sequence[SymbolicPremiseGap8616],
) -> tuple[tuple[SymbolicPremiseGap8616, ...], tuple[SymbolicPremiseGap8616, ...]]:
    """Split the premise gaps into those an observation references and those none does.

    A gap no observation references structurally cannot influence any
    observable bit: that absence is the liveness evidence for ignoring it.
    """
    terms = [part for item in (*source, *candidate) for part in (item.value, item.defined, item.known, item.presence) if part is not None]
    live = tuple(gap for gap in gaps if any(term_references_8616(term, gap.value) for term in terms))
    return live, tuple(gap for gap in gaps if gap not in live)


def _earliest_difference_8616(
    domain: Sequence[object], labeled: Sequence[tuple[str, object]], orders: Sequence[int], solver: SolverSession8616,
    inputs: Sequence[tuple[str, z3.BitVecRef]],
) -> tuple[str | None, tuple[tuple[str, int], ...]]:
    """Return the earliest observation of the contract that can differ and a witness that shows it.

    The observations are visited in the order the region produces them, ties
    keeping the contract order. Which observation a solver's model happens
    to change first is not stable between runs, so the observations before
    the one the model shows are asked as well: one query over their
    disjunction settles that none can differ, and otherwise each is asked on
    its own until the first that can. That one is the cause, and the witness
    is decoded again under the model that shows it. When the solver cannot
    decide such a question the shown observation stands as the first known
    difference, with the witness of the first model, instead of a guess.
    """
    ranked = sorted(range(len(labeled)), key=lambda index: (orders[index], index))
    shown = next((index for index in ranked if solver.holds(labeled[index][1]) is True), None)
    witness = _decode_witness_8616(solver, inputs)
    if shown is None:
        return None, witness
    before = ranked[:ranked.index(shown)]
    settled = QueryStatus8616.UNSAT
    if before:
        settled = solver.check([*domain, ("first-difference", z3.Or(*[labeled[index][1] for index in before]))]).status
    if settled is QueryStatus8616.SAT:
        for index in before:
            name, term = labeled[index]
            outcome = solver.check([*domain, ("first-difference", term)])
            if outcome.status is QueryStatus8616.SAT:
                return name, _decode_witness_8616(solver, inputs)
            if outcome.status is not QueryStatus8616.UNSAT:
                break
    return labeled[shown][0], witness


def check_obligation_8616(
    source: Sequence[SymbolicObservation8616], candidate: Sequence[SymbolicObservation8616], *,
    domain: Sequence[object], inputs: Sequence[tuple[str, z3.BitVecRef]],
    solver: SolverSession8616, refusals: Sequence[SymbolicEncodingRefusal8616 | None] = (None, None),
    gaps: Sequence[SymbolicPremiseGap8616] = (),
) -> ObligationResult8616:
    """Check one obligation: nonempty domain, one disjunction of differences, then the premise.

    ``refusals`` carries the encoding refusal of each side; any refusal makes
    the obligation unsupported without a solver query. ``gaps`` carries the
    missing live-input premises of both sides: one that an observation
    references leaves the result inconclusive through definedness, and one
    that nothing references is reported as dead. The shared ``domain``
    constrains the same entry inputs for both sides, so a missing or extra
    path cannot hide behind conjoined branch guards. A difference that the
    source itself leaves undefined is inconclusive, never agreement.
    """
    unsupported = _unsupported_result_8616(source, candidate, refusals)
    if unsupported is not None:
        return unsupported
    live, dead = _split_gaps_8616(source, candidate, gaps)
    method = ComparisonMethod8616.DIRECT_QUERY
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    pairs = _pair_observations_8616(source, candidate)
    labeled = tuple((own.name, observation_difference_8616(own, other)) for own, other in pairs)
    named_domain = [_named_pair_8616(item, f"domain[{index}]") for index, item in enumerate(domain)]
    feasibility = solver.check(named_domain)
    if feasibility.status is QueryStatus8616.UNSAT:
        return ObligationResult8616(ObligationStatus8616.INFEASIBLE, method, not_run, not_run, labeled_differences=labeled, live_gaps=live, dead_gaps=dead)
    undecided = _decided_status_8616(feasibility)
    if undecided is not None:
        return ObligationResult8616(undecided, method, feasibility, not_run, labeled_differences=labeled, live_gaps=live, dead_gaps=dead)
    difference = solver.check([*named_domain, ("difference", z3.Or(*[term for _name, term in labeled]) if labeled else z3.BoolVal(False))])
    undecided = _decided_status_8616(difference)
    if undecided is not None:
        return ObligationResult8616(undecided, method, feasibility, difference, labeled_differences=labeled, live_gaps=live, dead_gaps=dead)
    if difference.status is QueryStatus8616.UNSAT:
        status, premise, first = _premise_outcome_8616(pairs, named_domain, solver)
        witness = _decode_witness_8616(solver, inputs) if status is ObligationStatus8616.INCONCLUSIVE else ()
        return ObligationResult8616(status, method, feasibility, premise, first, witness, labeled_differences=labeled, premise=premise, live_gaps=live, dead_gaps=dead)
    first, witness = _earliest_difference_8616(named_domain, labeled, [own.order for own, _other in pairs], solver, inputs)
    return ObligationResult8616(
        ObligationStatus8616.COUNTEREXAMPLE, method, feasibility, difference, first,
        witness, labeled_differences=labeled, live_gaps=live, dead_gaps=dead,
    )
