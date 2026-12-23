"""Offline-proven rules applied at a typed site after every premise is verified there.

Layer: Tooling/development harness.
Responsibility: state repeated pure rules as lemmas, prove each quantitative
one once with one solver query over free symbols of its declared sorts, and
apply one at a use site only after checking, from the typed instructions of
that site, every premise the lemma needs: the verified substitution of the
operands, the width, the exact carry producer and consumer, and the absence
of an intervening clobber. A structural invariant, such as the identity of a
scalar move, is decided by its typed substitution alone. A site the checks do
not accept, or an observation the conclusion does not cover, is left to the
direct query: nothing is proved by a rule name. Proof results are reused in
one process under a key of the lemma statement, its version and sorts, the
verified premises, the solver identity and the bound; any change misses. The
rules say nothing about flags, memory or order, which stay separate
obligations.
"""

from __future__ import annotations

import dataclasses
import hashlib
import typing
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from enum import StrEnum

import z3

from inertia.ir.core import IRAddress, IRBinaryValue, IRCondition, IRInstr, IRValue, MemSpace
from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationResult8616,
    ObligationStatus8616,
    QueryOutcome8616,
    QueryStatus8616,
    SolverSession8616,
    expression_digest_8616,
)

from .solver import check_unrestricted_8616

__all__ = [
    "ADC16_CONCATENATED_SUM_8616",
    "COPY_IDENTITY_8616",
    "AdcSite8616",
    "Lemma8616",
    "LemmaApplication8616",
    "LemmaDecision8616",
    "LemmaKind8616",
    "LemmaPremiseKind8616",
    "PremiseCheck8616",
    "ProofKey8616",
    "ProofReuse8616",
    "adc_site_8616",
    "apply_adc16_lemma_8616",
    "apply_copy_lemma_8616",
    "decide_lemma_8616",
    "proof_key_8616",
    "prove_lemma_8616",
    "substitute_copy_8616",
]

_EFFECT_OPERATIONS_8616: frozenset[str] = frozenset({"STORE", "CALL", "CJMP", "RET"})


class LemmaKind8616(StrEnum):
    """How a lemma is established: one query over free symbols, or the typed substitution itself."""

    PROVEN_QUERY = "proven_query"
    STRUCTURAL_INVARIANT = "structural_invariant"


class LemmaPremiseKind8616(StrEnum):
    """One premise a lemma use site must show from its typed instructions."""

    WIDTH = "width"
    SUBSTITUTION = "substitution"
    CARRY_PRODUCER = "carry_producer"
    NO_CLOBBER = "no_clobber"
    CARRY_CONSUMER = "carry_consumer"
    PURE_FORM = "pure_form"


@dataclass(frozen=True, )
class PremiseCheck8616:
    """One premise of one lemma use site, with what the site shows for it."""

    kind: LemmaPremiseKind8616
    holds: bool
    detail: str


@dataclass(frozen=True, )
class Lemma8616:
    """One rule: its identity, version, kind, operand sorts, the effects its conclusion covers and, when quantitative, its statement."""

    lemma_id: str
    version: str
    kind: LemmaKind8616
    sorts: tuple[int, ...]
    covered: tuple[str, ...]
    premise_kinds: tuple[LemmaPremiseKind8616, ...]
    statement: Callable[[], z3.BoolRef] | None = None

    def digest(self) -> str:
        """Return the digest of the lemma's canonical statement text; a structural invariant has no query to digest."""
        if self.statement is None:
            return ""
        return expression_digest_8616(self.statement())[1]


def _concatenated_sum_8616() -> z3.BoolRef:
    """Return the ADD/ADC identity over four free 16-bit operands.

    The low half is the wrapped sum, the high half adds the carry the low
    sum produced, and the pair equals the 32-bit sum of the two operand pairs.
    """
    ax, bx, cx, dx = (z3.BitVec(f"lemma_{name}", 16) for name in ("ax", "bx", "cx", "dx"))
    wide = z3.ZeroExt(1, ax) + z3.ZeroExt(1, bx)
    carry = z3.ZeroExt(15, z3.Extract(16, 16, wide))
    statement = z3.Concat(dx + cx + carry, ax + bx) == z3.Concat(dx, ax) + z3.Concat(cx, bx)
    if not isinstance(statement, z3.BoolRef):
        raise TypeError("the carry lemma requires a symbolic equality")
    return statement


#: The ADD/ADC pair identity; its conclusion covers the concatenated register pair and nothing else.
ADC16_CONCATENATED_SUM_8616: Lemma8616 = Lemma8616(
    "adc16-concatenated-sum", "v1", LemmaKind8616.PROVEN_QUERY, (16, 16, 16, 16), ("pair",),
    (LemmaPremiseKind8616.WIDTH, LemmaPremiseKind8616.SUBSTITUTION, LemmaPremiseKind8616.CARRY_PRODUCER, LemmaPremiseKind8616.NO_CLOBBER, LemmaPremiseKind8616.CARRY_CONSUMER),
    _concatenated_sum_8616,
)
#: A scalar move is its operand once every read of its destination is rebound to the source; a typed substitution decides it.
COPY_IDENTITY_8616: Lemma8616 = Lemma8616(
    "copy-identity", "v1", LemmaKind8616.STRUCTURAL_INVARIANT, (8, 16, 32), ("region",),
    (LemmaPremiseKind8616.PURE_FORM, LemmaPremiseKind8616.SUBSTITUTION, LemmaPremiseKind8616.NO_CLOBBER),
)


def prove_lemma_8616(lemma: Lemma8616, session: SolverSession8616) -> ObligationResult8616:
    """Prove one lemma for every operand of its sorts with one query, or report the operand that refutes it."""
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    if lemma.statement is None:
        return ObligationResult8616(ObligationStatus8616.PROVED, ComparisonMethod8616.INVARIANT, not_run, not_run)
    statement = lemma.statement()
    query = check_unrestricted_8616(session, [("refutation", z3.Not(statement))])
    status = {
        QueryStatus8616.NOT_RUN: ObligationStatus8616.LIMIT,
        QueryStatus8616.UNSAT: ObligationStatus8616.PROVED, QueryStatus8616.SAT: ObligationStatus8616.COUNTEREXAMPLE,
        QueryStatus8616.TIMEOUT: ObligationStatus8616.LIMIT, QueryStatus8616.UNKNOWN: ObligationStatus8616.INCONCLUSIVE,
        QueryStatus8616.UNAVAILABLE: ObligationStatus8616.INCONCLUSIVE, QueryStatus8616.ERROR: ObligationStatus8616.ERROR,
    }[query.status]
    return ObligationResult8616(status, ComparisonMethod8616.INSTANTIATED_LEMMA, not_run, query, labeled_differences=(("statement", statement),))


@dataclass(frozen=True, )
class ProofKey8616:
    """What a reused proof must be keyed on; a change to any field is a miss."""

    lemma_id: str
    version: str
    statement_digest: str
    sorts: tuple[int, ...]
    premise_digest: str
    solver_version: str
    timeout_ms: int


def proof_key_8616(application: LemmaApplication8616, solver_version: str, timeout_ms: int) -> ProofKey8616:
    """Return the reuse key of one application: the lemma, what the site showed for it, the solver and the bound."""
    return ProofKey8616(
        application.lemma.lemma_id, application.lemma.version, application.lemma.digest(), application.lemma.sorts,
        application.premise_digest(), solver_version, timeout_ms,
    )


class ProofReuse8616:
    """Process-local reuse of lemma proofs; nothing is persisted and nothing but a proof is reused."""

    def __init__(self) -> None:
        """Start with an empty reuse table."""
        self._proofs: dict[ProofKey8616, ObligationResult8616] = {}
        self.hits = 0
        self.misses = 0

    def lookup(self, key: ProofKey8616) -> ObligationResult8616 | None:
        """Return the proof stored under exactly this key, or ``None``; each lookup counts as a hit or a miss."""
        proof = self._proofs.get(key)
        if proof is None or proof.status is not ObligationStatus8616.PROVED:
            # A timeout, an unknown, a refuted statement or a changed premise is never reused.
            self.misses += 1
            return None
        self.hits += 1
        return proof

    def store(self, key: ProofKey8616, proof: ObligationResult8616) -> None:
        """Keep one proved result under its key; anything else is not stored."""
        if proof.status is ObligationStatus8616.PROVED:
            self._proofs[key] = proof


def _register_write_8616(instruction: IRInstr) -> str | None:
    """Return the register one instruction writes, or ``None``."""
    destination = instruction.dst
    if isinstance(destination, IRValue) and destination.space is MemSpace.REG and destination.name is not None:
        return destination.name.lower()
    return None


def _definition_8616(instruction: IRInstr) -> int | None:
    """Return the pinned temporary one instruction defines, or ``None``."""
    destination = instruction.dst
    if isinstance(destination, IRValue) and destination.space is MemSpace.TMP and destination.source_tmp is not None:
        return destination.source_tmp
    return None


def _reads_8616(value: object, found: set[int]) -> None:
    """Collect every pinned temporary one typed operand reads, through an address, a condition or a conversion."""
    if isinstance(value, IRValue):
        if value.source_tmp is not None:
            found.add(value.source_tmp)
        if value.active_unary is not None:
            _reads_8616(value.active_unary.operand, found)
        if value.index is not None:
            _reads_8616(value.index, found)
    elif isinstance(value, IRAddress):
        for base in value.base_values:
            _reads_8616(base, found)
    elif isinstance(value, IRCondition):
        for argument in value.args:
            _reads_8616(argument, found)


def _operands_8616(instruction: IRInstr) -> set[int]:
    """Return the pinned temporaries one instruction reads."""
    found: set[int] = set()
    for argument in instruction.args:
        _reads_8616(argument, found)
    return found


def _register_reads_8616(instruction: IRInstr) -> tuple[str, ...]:
    """Return the registers one instruction reads as scalar operands, in operand order.

    A register read is a ``REG`` operand whether it names the register
    directly or through the temporary the move of that read was pinned to.
    """
    return tuple(
        argument.name.lower() for argument in instruction.args
        if isinstance(argument, IRValue) and argument.space is MemSpace.REG and argument.name is not None
    )


def _depends_8616(region: Sequence[IRInstr], index: int, wanted: Collection[int]) -> bool:
    """Return whether instruction ``index`` reads, directly or through the definitions before it, one of the ``wanted`` temporaries."""
    tainted = set(wanted)
    for position in range(index):
        if _operands_8616(region[position]) & tainted:
            defined = _definition_8616(region[position])
            if defined is not None:
                tainted.add(defined)
    return bool(_operands_8616(region[index]) & tainted)


def _at_8616(region: Sequence[IRInstr], address: int) -> list[int]:
    """Return the indices of the instructions one source address lifted to."""
    return [index for index, item in enumerate(region) if item.addr == address]


@dataclass(frozen=True, )
class AdcSite8616:
    """One ADD followed by one ADC as the frontend lifted them: operands, results, width and the carry lane."""

    low_operands: tuple[str, ...]
    low_result: str
    high_operands: tuple[str, ...]
    high_result: str
    width: int
    carry_mask: int
    low_flags_write: int
    high_flags_read: int


def _carry_lane_8616(region: Sequence[IRInstr], index: int, high_indices: Sequence[int]) -> bool:
    """Return whether ``index`` ands the carry bit out of a flags word an earlier ``Shr`` of this address produced."""
    arguments = region[index].args
    if len(arguments) != 2:
        return False
    first, second = arguments
    if not isinstance(first, IRValue) or not isinstance(second, IRValue):
        return False
    if not str(region[index].op).startswith("Iop_And") or first.space is not MemSpace.CONST or second.source_tmp is None:
        return False
    return any(
        earlier < index and str(region[earlier].op).startswith("Iop_Shr") and _definition_8616(region[earlier]) == second.source_tmp
        and _register_reads_8616(region[earlier]) == ("flags",)
        for earlier in high_indices
    )


def adc_site_8616(region: Sequence[IRInstr], low: int, high: int) -> AdcSite8616 | None:
    """Recognize one ADD/ADC pair in one straight-line region, or return ``None`` where the lifted form is not that pair.

    The recognition follows the shape the frontend lifts the pair to: an add
    of two register reads at the first address whose result reaches a register
    write and the flags write, and at the second address a carry lane
    ``mask & (flags >> 0)`` that feeds a second add of two register reads
    whose result reaches a register write.
    """
    low_indices, high_indices = _at_8616(region, low), _at_8616(region, high)
    producers = [index for index in low_indices if str(region[index].op).startswith("Iop_Add") and len(_register_reads_8616(region[index])) == 2]
    if not producers or not high_indices:
        return None
    operation = str(region[producers[0]].op)
    defined = {definition for definition in (_definition_8616(region[index]) for index in producers if str(region[index].op) == operation) if definition is not None}
    results = [index for index in low_indices if _register_write_8616(region[index]) not in {None, "flags"} and _operands_8616(region[index]) & defined]
    flags_writes = [index for index in low_indices if _register_write_8616(region[index]) == "flags" and _depends_8616(region, index, defined)]
    if not results or not flags_writes:
        return None
    lane = next((index for index in high_indices if _carry_lane_8616(region, index, high_indices)), None)
    if lane is None:
        return None
    lane_argument = region[lane].args[1]
    assert isinstance(lane_argument, IRValue) and lane_argument.source_tmp is not None
    shift = next(
        earlier for earlier in high_indices
        if earlier < lane and str(region[earlier].op).startswith("Iop_Shr") and _definition_8616(region[earlier]) == lane_argument.source_tmp
    )
    flags_read = next(
        index for index in high_indices
        if index < shift and str(region[index].op) == "MOV" and _register_reads_8616(region[index]) == ("flags",) and _register_write_8616(region[index]) is None
    )
    lane_temp = _definition_8616(region[lane])
    adds = [index for index in high_indices if str(region[index].op) == operation]
    feeding = [index for index in adds if lane_temp is not None and _depends_8616(region, index, {lane_temp})]
    heads = [index for index in adds if len(_register_reads_8616(region[index])) == 2 and index not in feeding]
    if not heads or not feeding:
        return None
    head_defined = _definition_8616(region[heads[0]])
    tails = [index for index in feeding if head_defined is not None and _depends_8616(region, index, {head_defined})]
    tail_defined = _definition_8616(region[tails[0]]) if tails else None
    high_results = [index for index in high_indices if _register_write_8616(region[index]) not in {None, "flags"} and _operands_8616(region[index]) & {tail_defined}]
    if not tails or tail_defined is None or not high_results:
        return None
    lane_mask = region[lane].args[0]
    assert isinstance(lane_mask, IRValue) and lane_mask.const is not None
    return AdcSite8616(
        _register_reads_8616(region[producers[0]]), _register_write_8616(region[results[0]]) or "", _register_reads_8616(region[heads[0]]),
        _register_write_8616(region[high_results[0]]) or "", int(region[producers[0]].size) * 8, lane_mask.const,
        flags_writes[0], flags_read,
    )


def _clobber_8616(region: Sequence[IRInstr], site: AdcSite8616) -> str | None:
    """Return the first instruction between the low flags write and the high carry read that rewrites flags or has an effect."""
    for index in range(site.low_flags_write + 1, site.high_flags_read):
        if _register_write_8616(region[index]) == "flags" or str(region[index].op) in _EFFECT_OPERATIONS_8616:
            return f"{region[index].addr:#x} {region[index].op}"
    return None


def _application_8616(lemma: Lemma8616, checks: tuple[PremiseCheck8616, ...], required: Sequence[str], covered: Sequence[str]) -> LemmaApplication8616:
    """Fold the premise checks of one site into an application: accepted only when every premise holds.

    A rejected application covers nothing: what the conclusion would have
    covered is decided by the direct query instead.
    """
    accepted = all(check.holds for check in checks)
    return LemmaApplication8616(lemma, checks, accepted, tuple(covered) if accepted else (), tuple(name for name in required if name not in covered))


def apply_adc16_lemma_8616(
    source: Sequence[IRInstr], candidate: Sequence[IRInstr], low: int, high: int, required: Sequence[str],
) -> LemmaApplication8616:
    """Check every premise of the ADD/ADC lemma at one site of both regions, and list what its conclusion would cover."""
    lemma = ADC16_CONCATENATED_SUM_8616
    own, other = adc_site_8616(source, low, high), adc_site_8616(candidate, low, high)
    if own is None or other is None:
        refused = PremiseCheck8616(LemmaPremiseKind8616.PURE_FORM, False, f"the lifted form at {low:#x} and {high:#x} is not an ADD/ADC pair on both sides")
        return _application_8616(lemma, (refused,), required, ())
    width = lemma.sorts[0]
    own_clobber, other_clobber = _clobber_8616(source, own), _clobber_8616(candidate, other)
    checks = (
        PremiseCheck8616(LemmaPremiseKind8616.WIDTH, own.width == other.width == width, f"source adds {own.width} bits, candidate adds {other.width} bits, lemma sort {width}"),
        PremiseCheck8616(
            LemmaPremiseKind8616.SUBSTITUTION,
            (own.low_operands, own.high_operands, own.low_result, own.high_result) == (other.low_operands, other.high_operands, other.low_result, other.high_result),
            f"source {own.low_operands}->{own.low_result} {own.high_operands}->{own.high_result}; candidate {other.low_operands}->{other.low_result} {other.high_operands}->{other.high_result}",
        ),
        PremiseCheck8616(LemmaPremiseKind8616.CARRY_PRODUCER, True, f"the add at {low:#x} writes flags on both sides"),
        PremiseCheck8616(
            LemmaPremiseKind8616.NO_CLOBBER, own_clobber is None and other_clobber is None,
            f"source clobber {own_clobber}; candidate clobber {other_clobber}",
        ),
        PremiseCheck8616(LemmaPremiseKind8616.CARRY_CONSUMER, own.carry_mask == 1 and other.carry_mask == 1, f"source lane mask {own.carry_mask}, candidate lane mask {other.carry_mask}"),
    )
    return _application_8616(lemma, checks, required, (f"{own.high_result}:{own.low_result}",))


def _rebound_8616(value: object, destination: int, source: IRValue) -> tuple[object, bool]:
    """Return one typed operand with every read pinned to ``destination`` replaced by ``source``, and whether anything changed.

    The change is tracked explicitly: a pinned temporary is not part of
    the operand's own equality, so a rebound operand can still compare
    equal to the one it replaces.
    """
    if isinstance(value, IRValue):
        # A read of the moved temporary is any operand pinned to it: the importer pins a register read to the
        # move that first read the register, also inside a conversion or an index it still applies.
        if value.source_tmp == destination:
            return source, True
        operand, operand_changed = _rebound_8616(value.active_unary.operand, destination, source) if value.active_unary is not None else (None, False)
        indexed, index_changed = _rebound_8616(value.index, destination, source) if value.index is not None else (None, False)
        if not (operand_changed or index_changed):
            return value, False
        unary = None if value.active_unary is None else dataclasses.replace(value.active_unary, operand=typing.cast("IRValue", operand))
        return dataclasses.replace(value, active_unary=unary, index=typing.cast("IRValue | IRBinaryValue | None", indexed)), True
    if isinstance(value, IRBinaryValue):
        left, left_changed = _rebound_8616(value.lhs, destination, source)
        right, right_changed = _rebound_8616(value.rhs, destination, source)
        if not (left_changed or right_changed):
            return value, False
        return dataclasses.replace(value, lhs=typing.cast("IRValue | IRBinaryValue", left), rhs=typing.cast("IRValue | IRBinaryValue", right)), True
    if isinstance(value, IRAddress):
        bases = tuple(_rebound_8616(base, destination, source) for base in value.base_values)
        if not any(changed for _base, changed in bases):
            return value, False
        return dataclasses.replace(value, base_values=typing.cast("tuple[IRValue, ...]", tuple(base for base, _changed in bases))), True
    if isinstance(value, IRCondition):
        arguments = tuple(_rebound_8616(argument, destination, source) for argument in value.args)
        if not any(changed for _argument, changed in arguments):
            return value, False
        return dataclasses.replace(value, args=tuple(argument for argument, _changed in arguments)), True
    return value, False


def substitute_copy_8616(region: Sequence[IRInstr], index: int, *, wrong_source: IRValue | None = None) -> tuple[IRInstr, ...]:
    """Return the region without the scalar move at ``index``, every direct read of its destination replaced by its source.

    ``wrong_source`` builds the negative control: the reads are rebound to
    another operand, which is the substitution the site check rejects.
    """
    move = region[index]
    destination = _definition_8616(move)
    if str(move.op) != "MOV" or len(move.args) != 1 or destination is None or not isinstance(move.args[0], IRValue):
        raise ValueError(f"instruction {index} is not a scalar move of one operand into a pinned temporary")
    source = move.args[0] if wrong_source is None else wrong_source
    kept = [dataclasses.replace(item, args=tuple(_rebound_8616(argument, destination, source)[0] for argument in item.args)) for position, item in enumerate(region) if position != index]
    return tuple(kept)

def apply_copy_lemma_8616(source: Sequence[IRInstr], candidate: Sequence[IRInstr], index: int, required: Sequence[str]) -> LemmaApplication8616:
    """Check every premise of the copy identity at one scalar move of the source, against the candidate region.

    An impure move fails the form premise alone: the premises after it are not reached.
    """
    lemma = COPY_IDENTITY_8616
    move = source[index]
    argument = move.args[0] if move.args else None
    destination = move.dst
    pure = (
        str(move.op) == "MOV" and len(move.args) == 1 and isinstance(argument, IRValue) and argument.space in {MemSpace.REG, MemSpace.TMP, MemSpace.CONST}
        and argument.active_unary is None and argument.index is None and isinstance(destination, IRValue) and argument.size == destination.size
    )
    argument_size = argument.size if isinstance(argument, IRValue) else None
    destination_size = destination.size if isinstance(destination, IRValue) else None
    checks = [PremiseCheck8616(LemmaPremiseKind8616.PURE_FORM, pure, f"{move.op} of one {argument_size}-byte operand into {destination_size} bytes of a temporary")]
    if not pure:
        return _application_8616(lemma, tuple(checks), required, ())
    expected = substitute_copy_8616(source, index)
    first = next((position for position, (own, other) in enumerate(zip(expected, candidate, strict=False)) if own != other), None)
    same = first is None and len(expected) == len(candidate)
    detail = "every read of the moved temporary is its source and nothing else differs" if same else f"instruction {first} of the candidate is not the substituted source"
    checks.append(PremiseCheck8616(LemmaPremiseKind8616.SUBSTITUTION, same, detail))
    if isinstance(argument, IRValue) and argument.space is MemSpace.REG and argument.name is not None:
        # A rebased read names the register itself: that is the moved value only while nothing rewrites the register before the last rebased read.
        readers = [position for position, item in enumerate(expected) if argument in item.args]
        last = max(readers, default=-1)
        clobber = next((position for position in range(index, last + 1) if _register_write_8616(expected[position]) == argument.name.lower()), None)
        checks.append(PremiseCheck8616(LemmaPremiseKind8616.NO_CLOBBER, clobber is None, f"the register {argument.name} is rewritten at instruction {clobber} before its last rebased read at {last}"))
    return _application_8616(lemma, tuple(checks), required, required)


@dataclass(frozen=True, )
class LemmaApplication8616:
    """One lemma at one site: its premise checks, whether it applies, and what its conclusion does and does not cover."""

    lemma: Lemma8616
    premises: tuple[PremiseCheck8616, ...]
    accepted: bool
    covered: tuple[str, ...]
    uncovered: tuple[str, ...]

    def premise_digest(self) -> str:
        """Return the digest of the verified premises: which premises were checked and how each was shown."""
        return hashlib.sha256(repr([(check.kind.value, check.holds, check.detail) for check in self.premises]).encode()).hexdigest()


@dataclass(frozen=True, )
class LemmaDecision8616:
    """How one obligation was decided: by a lemma, by a reused proof, or by the direct query."""

    result: ObligationResult8616
    by_lemma: tuple[str, ...]
    cache_hit: bool
    solver_queries: int


def decide_lemma_8616(
    application: LemmaApplication8616, session: SolverSession8616, reuse: ProofReuse8616 | None, direct: Callable[[], ObligationResult8616],
    *, solver_version: str, timeout_ms: int,
) -> LemmaDecision8616:
    """Decide one obligation: by the lemma where it applies and covers everything, otherwise by the direct query.

    An application that is not accepted, or that leaves an observation
    uncovered, never produces a proof of its own: the direct query decides.
    """
    if not application.accepted or application.uncovered:
        return LemmaDecision8616(direct(), (), False, 0)
    lemma = application.lemma
    if lemma.statement is None:
        not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
        return LemmaDecision8616(ObligationResult8616(ObligationStatus8616.PROVED, ComparisonMethod8616.INVARIANT, not_run, not_run), application.covered, False, 0)
    if reuse is not None:
        cached = reuse.lookup(proof_key_8616(application, solver_version, timeout_ms))
        if cached is not None:
            return LemmaDecision8616(dataclasses.replace(cached, method=ComparisonMethod8616.PRIOR_PROOF_REUSE), application.covered, True, 0)
    proved = prove_lemma_8616(lemma, session)
    if reuse is not None:
        reuse.store(proof_key_8616(application, solver_version, timeout_ms), proved)
    if proved.status is not ObligationStatus8616.PROVED:
        # A lemma that did not prove itself decides nothing: the direct query does.
        return LemmaDecision8616(direct(), (), False, int(proved.difference.status is not QueryStatus8616.NOT_RUN))
    return LemmaDecision8616(proved, application.covered, False, 1)
