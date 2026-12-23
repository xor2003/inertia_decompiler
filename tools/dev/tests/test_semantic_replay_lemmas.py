"""Offline-proven rules at a typed site: verified substitution, rejected premises and proof reuse.

Controls: the ADD/ADC lemma applies only where the site shows its width, its
operands, its carry producer and consumer and no clobber in between; a site
of another width, a stale carry, an intervening clobber or an observation the
conclusion does not cover is left to the direct query. A scalar move is
decided by its typed substitution, and a wrong substitution is refused. A
reused proof agrees with a fresh one and is reused only under its whole key:
a changed premise, version, solver or bound misses, and a refuted lemma is
never stored.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable

import pytest
import z3

from inertia.ir.core import IRInstr, IRValue, MemSpace
from inertia.validation.symbolic_encoding import SymbolicEncodingRefusalKind8616
from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationResult8616,
    ObligationStatus8616,
    QueryOutcome8616,
    QueryStatus8616,
    Z3SolverSession8616,
)
from tools.dev.semantic_replay.check import compare_views_8616
from tools.dev.semantic_replay.entry_contract import ADC16_ENTRY_CONTRACT_8616
from tools.dev.semantic_replay.fixtures import (
    ADC16_ADDRESS,
    ADC16_BYTES,
    EncodedViews8616,
    lift_region_8616,
    lost_carry_mutant_8616,
)
from tools.dev.semantic_replay.lemmas import (
    ADC16_CONCATENATED_SUM_8616,
    COPY_IDENTITY_8616,
    Lemma8616,
    LemmaApplication8616,
    LemmaKind8616,
    LemmaPremiseKind8616,
    ProofReuse8616,
    adc_site_8616,
    apply_adc16_lemma_8616,
    apply_copy_lemma_8616,
    decide_lemma_8616,
    proof_key_8616,
    prove_lemma_8616,
    substitute_copy_8616,
)

LOW_8616, HIGH_8616 = ADC16_ADDRESS, ADC16_ADDRESS + 2
PAIR_8616: tuple[str, ...] = ("dx:ax",)
SOLVER_8616 = z3.get_version_string()


def _region_8616(code: bytes = ADC16_BYTES) -> tuple[IRInstr, ...]:
    """Return the typed region one straight fixture lifts to, up to its return."""
    return lift_region_8616(code, ADC16_ADDRESS + len(code) - 1)


def _failing_8616(application: LemmaApplication8616) -> list[LemmaPremiseKind8616]:
    """Return the premises one application did not show."""
    return [check.kind for check in application.premises if not check.holds]


def _direct_8616(calls: list[int], result: ObligationResult8616) -> Callable[[], ObligationResult8616]:
    """Return one direct decider that counts its calls and answers with ``result``."""

    def direct() -> ObligationResult8616:
        """Record one call and return the prepared answer."""
        calls.append(1)
        return result

    return direct


def _proved_8616() -> ObligationResult8616:
    """Return one proved result standing in for a direct query."""
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    return ObligationResult8616(ObligationStatus8616.PROVED, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run)


def _counterexample_8616() -> ObligationResult8616:
    """Return one counterexample result standing in for a direct query."""
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    return ObligationResult8616(ObligationStatus8616.COUNTEREXAMPLE, ComparisonMethod8616.DIRECT_QUERY, not_run, not_run, "dx")


def test_the_sum_lemma_applies_at_a_verified_site_and_costs_one_query_or_none() -> None:
    source = _region_8616()
    site = adc_site_8616(source, LOW_8616, HIGH_8616)
    assert site is not None
    assert (site.low_operands, site.low_result, site.high_operands, site.high_result, site.width, site.carry_mask) == (("ax", "bx"), "ax", ("dx", "cx"), "dx", 16, 1)
    application = apply_adc16_lemma_8616(source, source, LOW_8616, HIGH_8616, PAIR_8616)
    assert application.accepted and application.covered == PAIR_8616 and application.uncovered == ()
    assert tuple(check.kind for check in application.premises) == ADC16_CONCATENATED_SUM_8616.premise_kinds and all(check.holds for check in application.premises)
    calls: list[int] = []
    reuse = ProofReuse8616()
    fresh = decide_lemma_8616(application, Z3SolverSession8616(5000, retain=True), reuse, _direct_8616(calls, _proved_8616()), solver_version=SOLVER_8616, timeout_ms=5000)
    assert fresh.result.status is ObligationStatus8616.PROVED and fresh.result.method is ComparisonMethod8616.INSTANTIATED_LEMMA
    assert fresh.by_lemma == PAIR_8616 and not fresh.cache_hit and fresh.solver_queries == 1 and calls == []
    second = decide_lemma_8616(application, Z3SolverSession8616(5000, retain=True), reuse, _direct_8616(calls, _proved_8616()), solver_version=SOLVER_8616, timeout_ms=5000)
    assert second.cache_hit and second.solver_queries == 0 and second.result.method is ComparisonMethod8616.PRIOR_PROOF_REUSE and (reuse.hits, reuse.misses) == (1, 1)
    # The direct query decides the same obligation with three queries: a hit avoids all of them, a fresh proof two of the three.
    views = EncodedViews8616(source, source)
    trusted = ADC16_ENTRY_CONTRACT_8616.domain_constraints(dict(views.inputs()))
    direct = Z3SolverSession8616(5000, retain=True)
    assert compare_views_8616(views, views, direct, ("dx", "ax"), premises=trusted).status is ObligationStatus8616.PROVED and len(direct.queries) == 3
    statement = prove_lemma_8616(ADC16_CONCATENATED_SUM_8616, Z3SolverSession8616(5000, retain=True))
    assert statement.status is ObligationStatus8616.PROVED and statement.difference.status is QueryStatus8616.UNSAT


def test_a_site_of_another_width_is_rejected() -> None:
    region = _region_8616(bytes.fromhex("00d810cac3"))  # add al, bl; adc dl, cl
    high = ADC16_ADDRESS + 2
    assert adc_site_8616(region, LOW_8616, high) is not None
    application = apply_adc16_lemma_8616(region, region, LOW_8616, high, PAIR_8616)
    assert not application.accepted and _failing_8616(application) == [LemmaPremiseKind8616.WIDTH] and application.covered == ()
    calls: list[int] = []
    decision = decide_lemma_8616(application, Z3SolverSession8616(5000), ProofReuse8616(), _direct_8616(calls, _proved_8616()), solver_version=SOLVER_8616, timeout_ms=5000)
    assert calls == [1] and decision.by_lemma == () and decision.result.method is ComparisonMethod8616.DIRECT_QUERY


def test_an_intervening_rewrite_of_the_carry_is_rejected_and_left_to_the_direct_query() -> None:
    source = _region_8616(bytes.fromhex("01d84011cac3"))  # add ax, bx; inc ax; adc dx, cx
    high = ADC16_ADDRESS + 3
    own = adc_site_8616(source, LOW_8616, high)
    assert own is not None
    # The imported IR computes flags where they are read and INC preserves the carry, so INC adds no flags write here.
    # A rewrite of the flags between the producer and the consumer is injected as a typed edit of the candidate.
    producer = source[own.low_flags_write]
    zero = IRValue(MemSpace.CONST, const=0, size=2)
    clobbering = (*source[:own.high_flags_read], dataclasses.replace(producer, args=(zero,)), *source[own.high_flags_read:])
    application = apply_adc16_lemma_8616(source, clobbering, LOW_8616, high, PAIR_8616)
    assert not application.accepted and _failing_8616(application) == [LemmaPremiseKind8616.NO_CLOBBER] and application.covered == ()
    views, lost = EncodedViews8616(source, source), EncodedViews8616(source, clobbering)
    trusted = ADC16_ENTRY_CONTRACT_8616.domain_constraints(dict(views.inputs()))
    session = Z3SolverSession8616(5000)
    decision = decide_lemma_8616(application, session, None, lambda: compare_views_8616(views, lost, session, premises=trusted), solver_version=SOLVER_8616, timeout_ms=5000)
    assert decision.result.status is ObligationStatus8616.COUNTEREXAMPLE and decision.result.first_observation == "dx"
    # Where another instruction produces the flags the ADC consumes, the low add produces none: there is no ADD/ADC site.
    cleared = _region_8616(bytes.fromhex("01d809c011cac3"))  # add ax, bx; or ax, ax; adc dx, cx
    assert adc_site_8616(cleared, LOW_8616, ADC16_ADDRESS + 4) is None
    refused = apply_adc16_lemma_8616(cleared, cleared, LOW_8616, ADC16_ADDRESS + 4, PAIR_8616)
    assert not refused.accepted and _failing_8616(refused) == [LemmaPremiseKind8616.PURE_FORM]


def test_a_stale_carry_is_rejected_and_its_site_is_left_to_the_direct_query() -> None:
    source = _region_8616()
    stale = tuple(lost_carry_mutant_8616(source, HIGH_8616))
    application = apply_adc16_lemma_8616(source, stale, LOW_8616, HIGH_8616, PAIR_8616)
    assert not application.accepted and _failing_8616(application) == [LemmaPremiseKind8616.CARRY_CONSUMER]
    assert "mask 0" in application.premises[-1].detail
    views, lost = EncodedViews8616(source, source), EncodedViews8616(source, stale)
    trusted = ADC16_ENTRY_CONTRACT_8616.domain_constraints(dict(views.inputs()))
    session = Z3SolverSession8616(5000)
    decision = decide_lemma_8616(application, session, None, lambda: compare_views_8616(views, lost, session, premises=trusted), solver_version=SOLVER_8616, timeout_ms=5000)
    assert decision.result.status is ObligationStatus8616.COUNTEREXAMPLE and decision.result.first_observation == "dx"


def test_an_observation_the_conclusion_does_not_cover_stays_open_and_decides_the_obligation() -> None:
    source = _region_8616()
    zeroed = tuple(
        dataclasses.replace(item, args=(IRValue(MemSpace.CONST, const=0, size=2),)) if item.addr == HIGH_8616 and str(item.op) == "MOV" and item.dst is not None and item.dst.space is MemSpace.REG and item.dst.name == "flags" else item
        for item in source
    )
    required = ("dx:ax", "flags")
    application = apply_adc16_lemma_8616(source, zeroed, LOW_8616, HIGH_8616, required)
    # Every premise of the pair holds: the lemma covers the pair and says nothing about the flags the candidate rewrote.
    assert application.accepted and application.covered == PAIR_8616 and application.uncovered == ("flags",)
    views, lost = EncodedViews8616(source, source), EncodedViews8616(source, zeroed)
    trusted = ADC16_ENTRY_CONTRACT_8616.domain_constraints(dict(views.inputs()))
    session = Z3SolverSession8616(5000)
    decision = decide_lemma_8616(application, session, ProofReuse8616(), lambda: compare_views_8616(views, lost, session, ("dx", "ax", "flags"), premises=trusted), solver_version=SOLVER_8616, timeout_ms=5000)
    assert decision.by_lemma == () and decision.result.status is ObligationStatus8616.COUNTEREXAMPLE and decision.result.first_observation == "flags"


def test_the_copy_rule_is_decided_by_its_typed_substitution_and_a_wrong_one_is_refused() -> None:
    source = _region_8616()
    moved = source[0]
    assert str(moved.op) == "MOV" and moved.dst is not None and moved.dst.space is MemSpace.TMP and isinstance(moved.args[0], IRValue) and moved.args[0].name == "ax"
    rebound = substitute_copy_8616(source, 0)
    assert len(rebound) == len(source) - 1 and all(argument.source_tmp != moved.dst.source_tmp for item in rebound for argument in item.args if isinstance(argument, IRValue))
    names = ("ax", "dx", "flags")
    good = apply_copy_lemma_8616(source, rebound, 0, names)
    # The source is the entry register, read through the move: nothing rewrites ax before the last rebased read.
    assert good.accepted and good.covered == names and good.uncovered == ()
    assert tuple(check.kind for check in good.premises) == COPY_IDENTITY_8616.premise_kinds and all(check.holds for check in good.premises)
    calls: list[int] = []
    decided = decide_lemma_8616(good, Z3SolverSession8616(5000), ProofReuse8616(), _direct_8616(calls, _counterexample_8616()), solver_version=SOLVER_8616, timeout_ms=5000)
    assert decided.result.status is ObligationStatus8616.PROVED and decided.result.method is ComparisonMethod8616.INVARIANT and decided.solver_queries == 0 and calls == []
    # The typed substitution is an identity for every input: the direct query agrees with the rule.
    assert compare_views_8616(EncodedViews8616(source, rebound), EncodedViews8616(source, rebound), Z3SolverSession8616(5000)).status is ObligationStatus8616.PROVED
    wrong = substitute_copy_8616(source, 0, wrong_source=IRValue(MemSpace.REG, name="bx", size=2))
    refused = apply_copy_lemma_8616(source, wrong, 0, names)
    assert not refused.accepted and _failing_8616(refused) == [LemmaPremiseKind8616.SUBSTITUTION]
    views, lost = EncodedViews8616(source, source), EncodedViews8616(source, wrong)
    session = Z3SolverSession8616(5000)
    decision = decide_lemma_8616(refused, session, None, lambda: compare_views_8616(views, lost, session), solver_version=SOLVER_8616, timeout_ms=5000)
    # The site check refuses the substitution. Left to the query, the encoder refuses it too: the producer still carries
    # the operation label naming the operands it no longer reads, which no exact encoding earns.
    assert decision.result.status is ObligationStatus8616.UNSUPPORTED and decision.result.refusal is not None
    assert decision.result.refusal.kind is SymbolicEncodingRefusalKind8616.UNSUPPORTED_VALUE and "decoration" in decision.result.refusal.detail
    # A rebased read names the register itself: once ax is rewritten before such a read, the substitution changes the value.
    late = (*source[:68], IRInstr("MOV", IRValue(MemSpace.REG, name="cx", size=2), (source[2].args[0],), size=2, addr=ADC16_ADDRESS + 2), *source[68:])
    late_candidate = substitute_copy_8616(late, 0)
    late_application = apply_copy_lemma_8616(late, late_candidate, 0, ("cx",))
    assert not late_application.accepted and _failing_8616(late_application) == [LemmaPremiseKind8616.NO_CLOBBER]
    late_session = Z3SolverSession8616(5000)
    late_decision = decide_lemma_8616(late_application, late_session, None, lambda: compare_views_8616(EncodedViews8616(late, late), EncodedViews8616(late, late_candidate), late_session, ("cx",)), solver_version=SOLVER_8616, timeout_ms=5000)
    assert late_decision.result.status is ObligationStatus8616.COUNTEREXAMPLE and late_decision.result.first_observation == "cx"
    with pytest.raises(ValueError, match="not a scalar move"):
        substitute_copy_8616(source, 2)
    # A move that converts its operand is not the pure form the rule covers.
    converted = next(item for item in source if str(item.op) == "MOV" and isinstance(item.args[0], IRValue) and item.args[0].active_unary is not None)
    index = source.index(converted)
    assert _failing_8616(apply_copy_lemma_8616(source, substitute_copy_8616(source, index), index, names)) == [LemmaPremiseKind8616.PURE_FORM]


def test_proof_reuse_hits_only_on_the_whole_key_and_never_stores_a_refuted_lemma() -> None:
    source = _region_8616()
    application = apply_adc16_lemma_8616(source, source, LOW_8616, HIGH_8616, PAIR_8616)
    reuse = ProofReuse8616()
    key = proof_key_8616(application, SOLVER_8616, 5000)
    fresh = prove_lemma_8616(ADC16_CONCATENATED_SUM_8616, Z3SolverSession8616(5000))
    assert reuse.lookup(key) is None and reuse.misses == 1  # nothing is reused before it was proved
    reuse.store(key, fresh)
    hit = reuse.lookup(key)
    assert hit is not None and hit.status is fresh.status and hit.method is fresh.method and reuse.hits == 1
    elsewhere = dataclasses.replace(application, premises=(*application.premises[:-1], dataclasses.replace(application.premises[-1], detail="another site shows it")))
    newer = dataclasses.replace(application, lemma=dataclasses.replace(ADC16_CONCATENATED_SUM_8616, version="v2"))
    assert reuse.lookup(proof_key_8616(elsewhere, SOLVER_8616, 5000)) is None  # a changed premise
    assert reuse.lookup(proof_key_8616(newer, SOLVER_8616, 5000)) is None  # a changed version
    assert reuse.lookup(proof_key_8616(application, SOLVER_8616 + ".1", 5000)) is None  # a changed solver
    assert reuse.lookup(proof_key_8616(application, SOLVER_8616, 1000)) is None  # a changed bound
    assert reuse.misses == 5
    false_lemma = Lemma8616("false-pair", "v1", LemmaKind8616.PROVEN_QUERY, (16, 16, 16, 16), ("pair",), ADC16_CONCATENATED_SUM_8616.premise_kinds, lambda: z3.BoolVal(False))
    refuted = prove_lemma_8616(false_lemma, Z3SolverSession8616(5000))
    assert refuted.status is ObligationStatus8616.COUNTEREXAMPLE and refuted.difference.status is QueryStatus8616.SAT
    reuse.store(key, refuted)
    assert reuse.lookup(key) is fresh and reuse.hits == 2  # a refutation never replaces a proof
    undecided = dataclasses.replace(fresh, status=ObligationStatus8616.LIMIT)
    reuse.store(key, undecided)
    assert reuse.lookup(key) is fresh  # nor does a limit


def test_universal_lemma_ignores_local_assumptions_without_bypassing_budget() -> None:
    from tools.dev.semantic_replay.solver import (
        BudgetedSolverSession8616,
        IncrementalSolverSession8616,
        QueryBudget8616,
    )

    ax, bx, cx, dx = z3.BitVecs("lemma_ax lemma_bx lemma_cx lemma_dx", 16)
    dropped = dataclasses.replace(
        ADC16_CONCATENATED_SUM_8616,
        statement=lambda: z3.Concat(dx + cx, ax + bx) == z3.Concat(dx, ax) + z3.Concat(cx, bx),
    )
    local = IncrementalSolverSession8616(5000, base=[ax == 0], retain=True)
    bounded = BudgetedSolverSession8616(local, QueryBudget8616(1, 10000))
    assert prove_lemma_8616(dropped, bounded).status is ObligationStatus8616.COUNTEREXAMPLE
    assert prove_lemma_8616(dropped, bounded).status is ObligationStatus8616.LIMIT
    assert bounded.issued == local.checks == 1
    assert local.check([ax != 0]).status is QueryStatus8616.UNSAT

    source = _region_8616()
    application = dataclasses.replace(apply_adc16_lemma_8616(source, source, LOW_8616, HIGH_8616, PAIR_8616), lemma=dropped)
    reuse = ProofReuse8616()
    calls: list[int] = []
    refuted = prove_lemma_8616(dropped, Z3SolverSession8616(5000))
    for session, count in ((bounded, 0), (local, 1), (Z3SolverSession8616(5000), 1)):
        decision = decide_lemma_8616(
            application, session, reuse, _direct_8616(calls, refuted), solver_version=SOLVER_8616, timeout_ms=5000,
        )
        assert decision.result.status is ObligationStatus8616.COUNTEREXAMPLE
        assert not decision.cache_hit and decision.solver_queries == count
    assert len(calls) == 3 and reuse.hits == 0
