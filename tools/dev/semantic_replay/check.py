"""Check one typed case and assemble its versioned attempt records.

Layer: Tooling/development harness.
Responsibility: run the obligations of one named case through the validation
owner under one retained solver session and assemble the obligations, witness
and result records of one attempt. It never changes a verdict: an obligation
whose status differs from the control the case declares is a failed control.
Proof, replay and acceptance stay separate fields. The trusted entry
assumptions of the real entry contract constrain every domain, so a decoded
witness is a state the replay owner can realize; it is still validated before
it is saved.
"""

from __future__ import annotations

import dataclasses
import hashlib
import pathlib
import re
import time
from collections.abc import Mapping, Sequence

import z3

from inertia.ir.core import IRInstr, MemSpace
from inertia.validation.symbolic_encoding import symbolic_entry_state_8616
from inertia.validation.symbolic_obligation import (
    ComparisonMethod8616,
    ObligationResult8616,
    ObligationStatus8616,
    QueryOutcome8616,
    QueryStatus8616,
    RetainedQuery8616,
    Z3SolverSession8616,
    check_obligation_8616,
    expression_digest_8616,
)
from inertia.validation.symbolic_region import SymbolicCallContract8616, SymbolicLane8616, SymbolicRegionEncoder8616

from . import SCHEMA_VERSION
from .bundle import (
    QUERY_FILE_8616,
    BundleError8616,
    CauseRecord8616,
    ObligationRecord8616,
    ObligationsRecord8616,
    PremiseRecord8616,
    QueryRecord8616,
    QueryStepWire8616,
    ReplayStatus8616,
    ResultRecord8616,
    ViewReference8616,
    WitnessRecord8616,
    load_attempt_8616,
    region_digest_8616,
)
from .entry_contract import ADC16_ENTRY_CONTRACT_8616, EntryContract8616, complete_witness_8616
from .exit_codes import EXIT_DIFFERENCE, EXIT_INCOMPLETE, EXIT_INVALID, EXIT_SATISFIED
from .families import (
    ENTRY_REGISTERS_8616,
    EXPECTED_FLAG_MASK_8616,
    EXPECTED_REGISTERS_8616,
    FAMILY_CASES_8616,
    FIXED_ENTRY_8616,
    LIFTED_CODE_SEGMENT_8616,
    RETURN_FRAME_8616,
    ExpectedVector8616,
    FamilyCase8616,
    family_region_8616,
)
from .fixtures import (
    ADC16_ADDRESS,
    ADC16_BYTES,
    EncodedViews8616,
    RegionSetup8616,
    concatenated_sum_lemma_8616,
    lift_block_8616,
    lift_region_8616,
    lost_carry_mutant_8616,
    memory_bindings_8616,
)
from .paths import PathSetViews8616, encode_paths_8616
from .replay import replay_invariant_result_8616
from .reports import ObligationReport8616
from .solver import RetainingSolverSession8616, missing_premise_8616
from .wire import BitVectorWire8616, bundle_identifier_8616

__all__ = [
    "EXIT_DIFFERENCE",
    "EXIT_INCOMPLETE",
    "EXIT_INVALID",
    "EXIT_SATISFIED",
    "MODES_8616",
    "AttemptRecords8616",
    "CaseReport8616",
    "ObligationReport8616",
    "adc16_obligations_8616",
    "aggregate_reports_8616",
    "attempt_records_8616",
    "case_pair_8616",
    "cause_record_8616",
    "compare_views_8616",
    "counts_8616",
    "evaluate_family_8616",
    "exit_code_8616",
    "family_obligations_8616",
    "family_pair_8616",
    "fixture_bytes_8616",
    "invariant_result_8616",
    "obligation_record_8616",
    "paired_views_8616",
    "predicted_state_8616",
    "premises_8616",
    "regression_prior_8616",
    "retained_query_text_8616",
    "run_case",
    "shared_inputs_8616",
    "side_encoder_8616",
    "straight_pair_8616",
]

MODES_8616: tuple[str, ...] = ("focused", "regression", "audit")
_INCOMPLETE_8616: frozenset[str] = frozenset({"inconclusive", "limit", "unsupported", "error"})
LEMMAS_8616: tuple[str, ...] = ("adc16-concatenated-sum-v1",)
_FIXTURES_8616: dict[str, tuple[bytes, EntryContract8616]] = {
    "adc16": (ADC16_BYTES, ADC16_ENTRY_CONTRACT_8616),
    **{name: (family.source, ADC16_ENTRY_CONTRACT_8616) for name, family in FAMILY_CASES_8616.items()},
}
_ACCESSED_SPACES_8616: tuple[MemSpace, ...] = (MemSpace.SS, MemSpace.DS, MemSpace.ES, MemSpace.CS)
_ATTEMPT_NAME_8616 = re.compile(r"a[0-9]{4}")
ADC16_STOP_ADDRESS: int = ADC16_ADDRESS + 4


@dataclasses.dataclass(frozen=True, )
class CaseReport8616:
    """Typed outcome of one case: obligations, witness, prediction, decisions and cost."""

    case: str
    stage: str
    mode: str
    obligations: tuple[ObligationReport8616, ...]
    witness: dict[str, int]
    completions: tuple[str, ...]
    definedness: dict[str, int]
    prediction: dict[str, dict[str, int]]
    widths: dict[str, int]
    decisions: tuple[str, ...]
    milliseconds: dict[str, float]
    fixture_id: str
    fixture_digest: str
    contract: EntryContract8616
    #: The retained queries that chose the witness model; they belong to no obligation of the case.
    witness_queries: tuple[RetainedQuery8616, ...] = ()


@dataclasses.dataclass(frozen=True, )
class AttemptRecords8616:
    """The records and the retained solver text of one attempt ready to publish."""

    obligations: ObligationsRecord8616 | None
    witness: WitnessRecord8616 | None
    result: ResultRecord8616
    query_smt2: str | None


def premises_8616(views: CaseViews8616, contract: EntryContract8616) -> tuple[PremiseRecord8616, ...]:
    """List the entry inputs and the owner-fixed state every obligation of one case relies on."""
    free = tuple(PremiseRecord8616(f"entry:{name}", "free-input", "symbolic-entry-state", term.size()) for name, term in views.inputs())
    fixed = tuple(PremiseRecord8616(text.split("=")[0], "entry-contract", contract.name, None) for text in contract.assumptions())
    return (*free, *fixed)


def shared_inputs_8616(views: CaseViews8616, other: CaseViews8616) -> list[tuple[str, z3.BitVecRef]]:
    """Return the free inputs of both compared sides: one name and one term per free input."""
    inputs = views.inputs()
    seen = {term.get_id() for _name, term in inputs}
    for name, term in other.inputs():
        if term.get_id() not in seen:
            seen.add(term.get_id())
            inputs.append((name, term))
    return inputs


def paired_views_8616(views: EncodedViews8616, candidate: EncodedViews8616) -> EncodedViews8616:
    """Return the views of the two encoders a comparison reads: the source of the first and the candidate of the second.

    The source side of ``candidate`` encodes the same instructions under the
    candidate's own callee contracts and is never read as the source. The
    events of the two encoders read are named by their site over exactly
    these two, so an event one side inserts or drops shifts no other.
    """
    if views is candidate:
        return views
    return EncodedViews8616.from_encoders(
        views.source_encoder, candidate.candidate_encoder, views.source, candidate.candidate_result,
        dataclasses.replace(candidate.setup, observed=tuple(dict.fromkeys((*views.setup.observed, *candidate.setup.observed)))),
        candidate.entry, aligned=candidate.aligned,
    )


def compare_views_8616(
    views: EncodedViews8616, candidate: EncodedViews8616, session: RetainingSolverSession8616,
    names: tuple[str, ...] | None = None, pinned: dict[str, int] | None = None,
    premises: Sequence[tuple[str, z3.BoolRef]] = (), premise_first: bool = False,
) -> ObligationResult8616:
    """Decide the source-versus-candidate obligation of two views over the fixed observation contract.

    Without ``pinned`` the obligation ranges over the whole entry domain; with it
    every free input of either side is fixed to one stored witness. ``premises``
    are trusted entry assumptions and constrain the domain in both cases. The
    missing live-input premises of both sides travel with the obligation, so a
    live gap ends inconclusive and a dead one is reported as dead. With
    ``premise_first`` such a live gap, or an encoding refusal, ends the
    comparison before any solver query: the investigation stops at the
    missing input instead of pricing an answer it cannot trust.
    """
    pair = paired_views_8616(views, candidate)
    contract = pair.observation_names() if names is None else names
    inputs = shared_inputs_8616(views, candidate)
    fixed = [] if pinned is None else [(f"witness:{name}", term == pinned[name]) for name, term in inputs]
    own, other = pair.observations(views.source_encoder, contract), pair.observations(candidate.candidate_encoder, contract)
    early = missing_premise_8616(own, other, (*views.source.premise_gaps, *candidate.candidate_result.premise_gaps), (views.source.refusal, candidate.candidate_result.refusal)) if premise_first else None
    if early is not None:
        return early
    return check_obligation_8616(
        own, other,
        domain=[*premises, *fixed], inputs=inputs, solver=session,
        refusals=(views.source.refusal, candidate.candidate_result.refusal), gaps=(*views.source.premise_gaps, *candidate.candidate_result.premise_gaps),
    )


def _gap_premises_8616(result: ObligationResult8616) -> tuple[PremiseRecord8616, ...]:
    """Return the missing definitions an obligation saw, live and dead, with the reader that found them."""
    return tuple(
        PremiseRecord8616(f"gap:t{gap.source_tmp}@{gap.reader_index}", kind, "reader" if gap.reader_addr is None else f"reader@{gap.reader_addr:#x}", gap.value.size())
        for kind, gaps in (("missing-live-input", result.live_gaps), ("dead-definition", result.dead_gaps)) for gap in gaps
    )


def _lemma_result_8616(session: RetainingSolverSession8616, views: EncodedViews8616, premises: Sequence[tuple[str, z3.BoolRef]]) -> ObligationResult8616:
    """Ask whether the concatenated-sum identity can be violated on any input."""
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    violation = z3.Not(concatenated_sum_lemma_8616(views))
    query = session.check([*premises, ("difference", violation)])
    status = {
        QueryStatus8616.SAT: ObligationStatus8616.COUNTEREXAMPLE,
        QueryStatus8616.UNSAT: ObligationStatus8616.PROVED,
        QueryStatus8616.TIMEOUT: ObligationStatus8616.LIMIT,
        QueryStatus8616.UNKNOWN: ObligationStatus8616.INCONCLUSIVE,
        QueryStatus8616.ERROR: ObligationStatus8616.ERROR,
    }[query.status]
    return ObligationResult8616(status, ComparisonMethod8616.INSTANTIATED_LEMMA, not_run, query, labeled_differences=(("dx:ax", violation),))


def _retained_report_8616(
    name: str, expected: str | None, result: ObligationResult8616, session: RetainingSolverSession8616, start: int,
    source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...], observations: tuple[str, ...],
    premises: tuple[PremiseRecord8616, ...], lemma_id: str | None = None,
) -> ObligationReport8616:
    """Bind one obligation to the queries it ran, which start at ``start`` in the session log."""
    return ObligationReport8616(name, expected, result, source, candidate, observations, premises, lemma_id, tuple(session.queries[start:]))


def fixture_bytes_8616(case: str) -> bytes:
    """Return the raw fixture bytes of one named case."""
    if case not in _FIXTURES_8616:
        raise ValueError(f"unknown case {case!r}: registered cases are {sorted(_FIXTURES_8616)}")
    return _FIXTURES_8616[case][0]


def case_pair_8616(case: str) -> tuple[tuple[IRInstr, ...], tuple[IRInstr, ...], CaseViews8616, CaseViews8616, EntryContract8616]:
    """Lift the bytes of one named case and build its typed candidate, both views and its entry contract."""
    if case not in _FIXTURES_8616:
        raise ValueError(f"unknown case {case!r}: registered cases are {sorted(_FIXTURES_8616)}")
    if case in FAMILY_CASES_8616:
        return family_pair_8616(case)
    _fixture, contract = _FIXTURES_8616[case]
    source = lift_region_8616(ADC16_BYTES, ADC16_STOP_ADDRESS)
    mutant = tuple(lost_carry_mutant_8616(source, ADC16_ADDRESS + 2))
    return source, mutant, EncodedViews8616(source, source), EncodedViews8616(source, mutant), contract


def adc16_obligations_8616(session: RetainingSolverSession8616) -> tuple[tuple[ObligationReport8616, ...], CaseViews8616, CaseViews8616]:
    """Build and decide the three obligations of the ADD/ADC carry case under one retained session.

    Each report keeps exactly the queries its own decision ran, so a retained
    solver text belongs to one obligation and never to its predecessor.
    """
    source = lift_region_8616(ADC16_BYTES, ADC16_STOP_ADDRESS)
    mutant = tuple(lost_carry_mutant_8616(source, ADC16_ADDRESS + 2))
    views, lost = EncodedViews8616(source, source), EncodedViews8616(source, mutant)
    contract = ADC16_ENTRY_CONTRACT_8616
    trusted = contract.domain_constraints(dict(views.inputs()))
    names = views.observation_names()
    premises = premises_8616(views, contract)
    reports: list[ObligationReport8616] = []
    for name, expected, source_view, candidate_view, candidate, observations, lemma_id in (
        ("identity", "proved", views, views, source, names, None),
        # Each obligation fixes its contract on the pair it compares: the events of a pair are named by their sites on both sides.
        ("lost_carry", "counterexample", views, lost, mutant, paired_views_8616(views, lost).observation_names(), None),
    ):
        start = len(session.queries)
        result = compare_views_8616(source_view, candidate_view, session, observations, premises=trusted)
        reports.append(_retained_report_8616(name, expected, result, session, start, source, candidate, observations, premises, lemma_id))
    start = len(session.queries)
    reports.append(_retained_report_8616(
        "concatenated_sum", "proved", _lemma_result_8616(session, views, trusted), session, start, source, source, ("dx:ax",), premises, LEMMAS_8616[0],
    ))
    return tuple(reports), views, lost


type CaseViews8616 = EncodedViews8616 | PathSetViews8616


def side_encoder_8616(views: CaseViews8616, witness: Mapping[str, int], premises: Sequence[tuple[str, z3.BoolRef]] = (), *, mutant: bool = False) -> SymbolicRegionEncoder8616:
    """Return the encoder of the side to evaluate: the boundary of a straight-line region, or the path a witness takes."""
    if isinstance(views, PathSetViews8616):
        return views.active(witness, premises, mutant=mutant)
    return views.candidate_encoder if mutant else views.source_encoder


def _family_contract_8616(family: FamilyCase8616) -> EntryContract8616:
    """Return the entry contract of one family: the real-mode contract plus the registers the fixture fixes.

    A segment register the fixture fixes binds that segment for the replay
    owner as well, so a byte it patches through that segment lands where the
    typed region reads it.
    """
    if not family.fixed and not family.fixed_memory:
        return ADC16_ENTRY_CONTRACT_8616
    bound = dict(family.fixed)
    return dataclasses.replace(
        ADC16_ENTRY_CONTRACT_8616, fixed_registers=(*ADC16_ENTRY_CONTRACT_8616.fixed_registers, *family.fixed),
        free_registers=tuple(name for name in ADC16_ENTRY_CONTRACT_8616.free_registers if name not in bound),
        segments=tuple((space, bound.get(space, value)) for space, value in ADC16_ENTRY_CONTRACT_8616.segments),
        fixed_memory=(*ADC16_ENTRY_CONTRACT_8616.fixed_memory, *family.fixed_memory),
    )


def _family_setup_8616(family: FamilyCase8616, contract: EntryContract8616, contracts: tuple[SymbolicCallContract8616, ...], entries: tuple[int, ...]) -> RegionSetup8616:
    """Return the region setup of one family fixture under the real-mode entry contract."""
    return RegionSetup8616(
        ENTRY_REGISTERS_8616, (*EXPECTED_REGISTERS_8616, *family.observed), (*FIXED_ENTRY_8616, *family.fixed), (*RETURN_FRAME_8616, *family.memory),
        memory_bindings_8616(contract, _ACCESSED_SPACES_8616, LIFTED_CODE_SEGMENT_8616), entries, contracts,
    )


def straight_pair_8616(family: FamilyCase8616, contract: EntryContract8616) -> tuple[tuple[IRInstr, ...], tuple[IRInstr, ...], EncodedViews8616, EncodedViews8616]:
    """Lift one straight-line family fixture and its mutant, and build both views."""
    source = family_region_8616(family.source, family.side_blocks(False))
    mutant = family.typed_mutant(source) if family.typed_mutant is not None else family_region_8616(
        family.source if family.mutant is None else family.mutant, family.side_blocks(True),
    )
    views = EncodedViews8616(source, source, setup=_family_setup_8616(family, contract, family.side_contracts(False), ()))
    lost = EncodedViews8616(source, mutant, setup=_family_setup_8616(family, contract, family.side_contracts(True), ()))
    return source, mutant, views, lost


def _control_pair_8616(family: FamilyCase8616, contract: EntryContract8616) -> tuple[tuple[IRInstr, ...], tuple[IRInstr, ...], PathSetViews8616, PathSetViews8616]:
    """Lift one control-flow fixture as two bounded path sets over its basic blocks."""
    mutant_code = family.source if family.mutant is None else family.mutant
    source_blocks = {address: lift_block_8616(family.source, address) for address in family.side_blocks(False)}
    candidate_blocks = {address: lift_block_8616(mutant_code, address) for address in family.side_blocks(True)}
    source_setup = _family_setup_8616(family, contract, family.side_contracts(False), family.side_blocks(False))
    candidate_setup = _family_setup_8616(family, contract, family.side_contracts(True), family.side_blocks(True))
    source_set = encode_paths_8616(source_blocks, EncodedViews8616((), (), setup=source_setup), visits=family.visits)
    candidate_set = encode_paths_8616(candidate_blocks, EncodedViews8616((), (), setup=candidate_setup), visits=family.visits)
    setup = _family_setup_8616(family, contract, family.side_contracts(False), ())
    entry = symbolic_entry_state_8616(setup.registers, fixed=dict(setup.fixed))
    views = PathSetViews8616(source_set, candidate_set, source_blocks, candidate_blocks, setup, entry)
    source = tuple(item for address in sorted(source_blocks) for item in source_blocks[address].instructions)
    mutant = tuple(item for address in sorted(candidate_blocks) for item in candidate_blocks[address].instructions)
    return source, mutant, views, views


def family_pair_8616(case: str) -> tuple[tuple[IRInstr, ...], tuple[IRInstr, ...], CaseViews8616, CaseViews8616, EntryContract8616]:
    """Lift one family fixture and its mutant, and build both views under the real-mode entry contract."""
    family = FAMILY_CASES_8616[case]
    contract = _family_contract_8616(family)
    source, mutant, views, lost = _control_pair_8616(family, contract) if family.control else straight_pair_8616(family, contract)
    return source, mutant, views, lost, contract


def invariant_result_8616(
    views: CaseViews8616, vector: ExpectedVector8616, premises: Sequence[tuple[str, z3.BoolRef]],
) -> ObligationResult8616:
    """Check one hand-worked vector against the encoded prediction under that pinned input.

    The vector fixes the inputs the region reads; every other free input and
    every input only the mutant reads is zero for this check. A register is
    compared exactly, flags only on the bits the vectors work by hand. For a
    path set the prediction is read on the path the vector takes. The outcome
    is an invariant record under one concrete input; it is never a proof over
    the entry domain.
    """
    witness = {name: vector.inputs.get(name, 0) for name, _term in views.inputs()}
    values, masks = predicted_state_8616(views, side_encoder_8616(views, witness, premises), witness, premises)
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    pinned = tuple(sorted(vector.inputs.items()))

    def differs(name: str, expected: int) -> bool:
        mask = EXPECTED_FLAG_MASK_8616 if name == "flags" else 0xFFFF
        return masks.get(name, 0) & mask != mask or values.get(name, 0) & mask != expected & mask

    differences = tuple((name, expected) for name, expected in sorted(vector.registers.items()) if differs(name, expected))
    if not differences:
        return ObligationResult8616(ObligationStatus8616.PROVED, ComparisonMethod8616.INVARIANT, not_run, not_run, witness=pinned)
    return ObligationResult8616(
        ObligationStatus8616.COUNTEREXAMPLE, ComparisonMethod8616.INVARIANT, not_run, not_run, differences[0][0], pinned,
        labeled_differences=tuple((name, z3.BitVecVal(expected & 0xFFFF, 16)) for name, expected in differences),
    )


def _observation_names_8616(views: CaseViews8616, other: CaseViews8616) -> tuple[str, ...]:
    """Return the observation contract of a straight-line comparison; a path set carries its names per path."""
    if not isinstance(views, EncodedViews8616) or not isinstance(other, EncodedViews8616):
        return ()
    return paired_views_8616(views, other).observation_names()


def _compare_straight_8616(
    views: CaseViews8616, candidate: CaseViews8616, session: RetainingSolverSession8616, names: tuple[str, ...], premises: Sequence[tuple[str, z3.BoolRef]],
    premise_first: bool = False,
) -> ObligationResult8616:
    """Compare two straight-line views; a path set is compared through its path reports instead."""
    if not isinstance(views, EncodedViews8616) or not isinstance(candidate, EncodedViews8616):
        raise TypeError("a path set is compared through its path reports, not as a straight-line region")
    return compare_views_8616(views, candidate, session, names, premises=premises, premise_first=premise_first)


def aggregate_reports_8616(
    name: str, expected: str | None, reports: Sequence[ObligationReport8616], source: tuple[IRInstr, ...], candidate: tuple[IRInstr, ...],
    premises: tuple[PremiseRecord8616, ...],
) -> ObligationReport8616:
    """Fold the reports of one comparison into one obligation.

    The first counterexample decides; without one the first status that is not
    a proof decides, so an unsupported pairing or an inconclusive path is never
    reported as agreement. The folded reports stay visible by name.
    """
    order = {ObligationStatus8616.COUNTEREXAMPLE: 0, ObligationStatus8616.PROVED: 3}
    chosen = min(reports, key=lambda item: order.get(item.result.status, 2)) if reports else None
    status = chosen.result.status if chosen is not None else ObligationStatus8616.PROVED
    observation = None
    if chosen is not None and status is ObligationStatus8616.COUNTEREXAMPLE:
        observation = f"{chosen.name}:{chosen.result.first_observation}" if chosen.result.first_observation else chosen.name
    kept = chosen.result if chosen is not None else None
    not_run = QueryOutcome8616(QueryStatus8616.NOT_RUN)
    return ObligationReport8616(
        name, expected,
        ObligationResult8616(
            status, ComparisonMethod8616.DIRECT_QUERY, not_run if kept is None else kept.feasibility, not_run if kept is None else kept.difference,
            observation, () if kept is None else kept.witness, None if kept is None else kept.refusal,
            () if kept is None else kept.labeled_differences, None if kept is None else kept.premise,
            () if kept is None else kept.live_gaps, () if kept is None else kept.dead_gaps,
        ),
        source, candidate, tuple(item.name for item in reports), premises, None, tuple(query for item in reports for query in item.retained),
    )


def family_obligations_8616(session: RetainingSolverSession8616, case: str) -> tuple[tuple[ObligationReport8616, ...], CaseViews8616, CaseViews8616]:
    """Build and decide the obligations of the registered family fixture of one case name."""
    return evaluate_family_8616(session, FAMILY_CASES_8616[case])


def evaluate_family_8616(
    session: RetainingSolverSession8616, family: FamilyCase8616, *, premise_first: bool = False,
) -> tuple[tuple[ObligationReport8616, ...], CaseViews8616, CaseViews8616]:
    """Build and decide the obligations of one family fixture.

    Every family proves the identity of the source with itself, must detect
    its mutant, and shows its passing input and its neighbor twice: against
    the hand-worked registers through the symbolic prediction and through the
    existing replay owner. A control-flow family answers the first two through
    its bounded path sets. With ``premise_first`` a missing live input ends an
    obligation before any solver query; the audit mode leaves it to the queries.
    """
    contract = _family_contract_8616(family)
    source, mutant, views, lost = _control_pair_8616(family, contract) if family.control else straight_pair_8616(family, contract)
    trusted = contract.domain_constraints(dict(views.inputs()))
    premises = premises_8616(views, contract)
    reports: list[ObligationReport8616] = []
    if isinstance(views, PathSetViews8616):
        for name, expected, candidate in (("identity", "proved", views.source), ("mutant", "counterexample", views.candidate)):
            reports.append(aggregate_reports_8616(name, expected, views.compare(views.source, candidate, session, trusted, premise_first=premise_first), source, mutant, premises))
    else:
        for name, expected, candidate, candidate_view in (("identity", "proved", source, views), ("mutant", "counterexample", mutant, lost)):
            # Each obligation fixes its contract on the pair it compares: the events of a pair are named by their sites on both sides.
            names = tuple(_observation_names_8616(views, candidate_view))
            start = len(session.queries)
            result = _compare_straight_8616(views, candidate_view, session, names, trusted, premise_first)
            reports.append(_retained_report_8616(name, expected, result, session, start, source, candidate, names, premises))
    for name, vector in (("passing_input", family.passing), ("neighbor", family.neighbor)):
        reports.append(ObligationReport8616(name, "proved", invariant_result_8616(views, vector, trusted), source, source, (), premises, None, ()))
    if family.replays:
        for name, vector in (("passing_replay", family.passing), ("neighbor_replay", family.neighbor)):
            result = replay_invariant_result_8616(family.source, vector, contract)
            expected = "proved" if result.status is not ObligationStatus8616.INCONCLUSIVE or result.refusal is None else None
            reports.append(ObligationReport8616(name, expected, result, source, source, (), premises, None, ()))
    return tuple(reports), views, lost


def _witness_model_8616(
    views: CaseViews8616, lost: CaseViews8616, session: RetainingSolverSession8616, trusted: Sequence[tuple[str, z3.BoolRef]], first: Sequence[tuple[str, int]],
) -> tuple[dict[str, int], tuple[RetainedQuery8616, ...], str]:
    """Return the model a case publishes as its witness, the queries that chose it and the decision naming the choice.

    The replay owner observes the final registers of the fixture, not the
    identity of the event that differed and not the state at which a bounded
    region stops. A straight region therefore prefers a model whose difference
    is a register difference and a path set one whose source path returns.
    Each exists whenever the detected difference has such a witness;
    otherwise the model of the first difference stands.
    """
    if isinstance(views, PathSetViews8616):
        inside = views.source.inside()
        if inside is None:
            return dict(first), (), "witness:returning-path:none:no path of the source returns"
        start = len(session.queries)
        reports = views.compare(views.source, views.candidate, session, trusted, within=inside)
        found = next((item for item in reports if item.result.status is ObligationStatus8616.COUNTEREXAMPLE), None)
        decision = f"witness:returning-path:counterexample:{found.name}" if found is not None else "witness:returning-path:none:no difference under a returning path"
        return (dict(found.result.witness), tuple(session.queries[start:]), decision) if found is not None else (dict(first), tuple(session.queries[start:]), decision)
    if isinstance(views, EncodedViews8616) and isinstance(lost, EncodedViews8616):
        start = len(session.queries)
        registers = tuple(name for name in views.observation_names() if ":" not in name)
        observable = compare_views_8616(lost, lost, session, registers, premises=trusted)
        decision = f"witness:registers:{observable.status.value}:{observable.first_observation}"
        model = dict(observable.witness) if observable.status is ObligationStatus8616.COUNTEREXAMPLE else dict(first)
        return model, tuple(session.queries[start:]), decision
    raise TypeError(f"a witness of {type(views).__name__} views is not decoded")


def _elapsed_8616(started: float) -> float:
    """Return the milliseconds elapsed since one counter reading."""
    return (time.perf_counter() - started) * 1000.0


def regression_prior_8616(run: pathlib.Path, case: str) -> WitnessRecord8616 | None:
    """Return the witness of the latest published attempt of one case that decoded one, or ``None``.

    A corrupt or superseded attempt is retained on disk and skipped here with
    its typed cause; it never becomes the prior of a regression.
    """
    case_directory = run / bundle_identifier_8616(case, "case")
    attempts = sorted(item.name for item in case_directory.iterdir() if _ATTEMPT_NAME_8616.fullmatch(item.name)) if case_directory.is_dir() else []
    for attempt in reversed(attempts):
        try:
            bundle = load_attempt_8616(run, case, attempt)
        except BundleError8616:
            continue
        if bundle.witness is not None:
            return bundle.witness
    return None


def run_case(
    case: str, *, stage: str, timeout_ms: int = 5000, mode: str = "focused", prior: WitnessRecord8616 | None = None,
) -> CaseReport8616:
    """Run every obligation of one named case and keep the first decoded witness."""
    if case not in _FIXTURES_8616:
        raise ValueError(f"unknown case {case!r}: registered cases are {sorted(_FIXTURES_8616)}")
    if mode not in MODES_8616:
        raise ValueError(f"unknown mode {mode!r}: expected one of {MODES_8616}")
    fixture, _registered = _FIXTURES_8616[case]
    contract = _family_contract_8616(FAMILY_CASES_8616[case]) if case in FAMILY_CASES_8616 else _registered
    total = time.perf_counter()
    session = Z3SolverSession8616(timeout_ms, retain=True)
    obligations, views, lost = (
        evaluate_family_8616(session, FAMILY_CASES_8616[case], premise_first=mode != "audit") if case in FAMILY_CASES_8616 else adc16_obligations_8616(session)
    )
    check_ms = _elapsed_8616(total)
    decisions: list[str] = []
    trusted = contract.domain_constraints(dict(views.inputs()))
    if mode == "regression" and prior is not None:
        stored = {name: item.value for name, item in prior.inputs}
        straight: EncodedViews8616 | None = lost if isinstance(lost, EncodedViews8616) else None
        if straight is not None:
            replayed = compare_views_8616(straight, straight, session, pinned=stored, premises=trusted)
        else:
            assert isinstance(lost, PathSetViews8616)
            replayed = aggregate_reports_8616("regression", None, lost.compare(lost.source, lost.candidate, session, trusted, stored), (), (), ()).result
        decisions.append(f"regression:{prior.attempt}:{replayed.status.value}:{replayed.first_observation}")
    if mode == "audit":
        decisions.append("audit:no-shortcuts-enabled")
    counterexample = next((item for item in obligations if item.result.status is ObligationStatus8616.COUNTEREXAMPLE), None)
    witness: dict[str, int] = {}
    completions: tuple[str, ...] = ()
    definedness: dict[str, int] = {}
    prediction: dict[str, dict[str, int]] = {}
    shared = shared_inputs_8616(views, lost)
    witness_queries: tuple[RetainedQuery8616, ...] = ()
    if counterexample is not None:
        model, witness_queries, decision = _witness_model_8616(views, lost, session, trusted, counterexample.result.witness)
        decisions.append(decision)
        witness, completions = complete_witness_8616(contract, model, [(name, term.size()) for name, term in shared])
        values, definedness = predicted_state_8616(views, side_encoder_8616(views, witness, trusted), witness, trusted)
        prediction = {"source": values, "candidate": predicted_state_8616(lost, side_encoder_8616(lost, witness, trusted, mutant=True), witness, trusted)[0]}
    return CaseReport8616(
        case, stage, mode, obligations, witness, completions, definedness, prediction,
        {name: term.size() for name, term in shared}, tuple(decisions),
        {"check_ms": check_ms, "total_ms": _elapsed_8616(total)},
        case, hashlib.sha256(fixture).hexdigest(), contract, witness_queries,
    )


def predicted_state_8616(
    views: CaseViews8616, encoder: SymbolicRegionEncoder8616, witness: Mapping[str, int], premises: Sequence[tuple[str, z3.BoolRef]] = (),
) -> tuple[dict[str, int], dict[str, int]]:
    """Evaluate one side under the pinned witness; return the observed registers and free inputs with their definedness masks.

    Every observed register is read as its state at the boundary; a memory
    byte or a call response is reported as the free term itself.
    """
    solver = z3.Solver()
    terms = views.input_terms()
    observed = [
        (name, "register", z3.BitVec(f"observed_{name}", 16))
        for name in views.setup.observed if name not in {item[0] for item in terms}
    ]
    missing = [name for name, _kind, _term in terms if name not in witness]
    if missing:
        raise ValueError(f"the pinned witness leaves {missing} undecided")
    for name, _kind, term in terms:
        solver.add(term == witness[name])
    for _name, premise in premises:
        solver.add(premise)
    if solver.check() != z3.sat:
        raise ValueError("the pinned witness no longer satisfies the entry contract")
    model = solver.model()
    values: dict[str, int] = {}
    masks: dict[str, int] = {}
    for name, kind, term in (*terms, *observed):
        lane = encoder.read_register(name) if kind == "register" else SymbolicLane8616(term, z3.BitVecVal((1 << term.size()) - 1, term.size()), term.size())
        if lane is None:
            raise ValueError(f"the side does not expose register {name!r} at the boundary")
        decoded = z3.simplify(model.eval(lane.value, model_completion=True))
        known = z3.simplify(model.eval(lane.known, model_completion=True))
        if not isinstance(decoded, z3.BitVecNumRef) or not isinstance(known, z3.BitVecNumRef):
            raise ValueError(f"the side leaves {name} undecided under the pinned witness")
        values[name], masks[name] = decoded.as_long(), known.as_long()
    return values, masks


def exit_code_8616(report: CaseReport8616) -> int:
    """Map one case report to the operator exit code with precedence 2, 1, 3, 0."""
    if not report.obligations:
        return EXIT_INVALID
    for item in report.obligations:
        if item.expected is not None and item.result.status.value != item.expected:
            return EXIT_INVALID
    if any(item.result.status is ObligationStatus8616.COUNTEREXAMPLE and item.expected is None for item in report.obligations):
        return EXIT_DIFFERENCE
    if any(item.result.status.value in _INCOMPLETE_8616 for item in report.obligations):
        return EXIT_INCOMPLETE
    return EXIT_SATISFIED


def _view_8616(instructions: tuple[IRInstr, ...]) -> ViewReference8616:
    """Return the typed reference of one encoded region."""
    return ViewReference8616(
        "typed-ir", region_digest_8616(instructions), len(instructions),
        None if not instructions else f"{instructions[0].addr:#x}", None if not instructions else f"{instructions[-1].addr:#x}",
    )


def _step_8616(outcome: QueryOutcome8616) -> QueryStepWire8616:
    """Return the wire step of one query outcome."""
    return QueryStepWire8616(outcome.status, outcome.typed_cause(), outcome.reason, outcome.milliseconds)


def query_record_8616(result: ObligationResult8616, retained: Sequence[RetainedQuery8616]) -> QueryRecord8616:
    """Return the query evidence of one obligation and whether its solver text is retained."""
    terms = [term for _name, term in result.labeled_differences]
    size, digest = expression_digest_8616(z3.Or(*terms) if terms else z3.BoolVal(False))
    failing = result.status is not ObligationStatus8616.PROVED
    kept = failing and bool(retained)
    if kept:
        omitted = None
    elif not retained:
        refusal = "" if result.refusal is None else f": {result.refusal.kind.value} {result.refusal.detail}"
        omitted = f"no solver ran: {result.status.value}{refusal}"
    else:
        omitted = "passing summary: regenerate from the fixture digest, the premise list and the named constraints"
    return QueryRecord8616(
        _step_8616(result.feasibility), _step_8616(result.difference), None if result.premise is None else _step_8616(result.premise),
        digest, size, QUERY_FILE_8616 if kept else None, omitted,
        tuple(sorted((name, expression_digest_8616(term)[1]) for name, term in result.labeled_differences)),
    )


def obligation_record_8616(report: ObligationReport8616) -> ObligationRecord8616:
    """Return the wire record of one obligation."""
    result, refusal = report.result, report.result.refusal
    return ObligationRecord8616(
        report.name, report.expected, result.status, result.method, result.first_observation, report.observations,
        _view_8616(report.source), _view_8616(report.candidate), (*report.premises, *_gap_premises_8616(result)), (), (), report.lemma_id, query_record_8616(result, report.retained),
        None if refusal is None else refusal.kind.value, None if refusal is None else refusal.detail,
        None if refusal is None else refusal.instruction_index,
    )


def cause_record_8616(obligations: Sequence[ObligationReport8616], stage: str) -> CauseRecord8616 | None:
    """Return the first typed cause: a failed control, else the first counterexample."""
    chosen = next((item for item in obligations if item.expected is not None and item.result.status.value != item.expected), None)
    chosen = chosen or next((item for item in obligations if item.result.status is ObligationStatus8616.COUNTEREXAMPLE), None)
    if chosen is None:
        return None
    result, refusal = chosen.result, chosen.result.refusal
    return CauseRecord8616(
        result.status, chosen.name, result.first_observation, None if refusal is None else refusal.kind.value,
        None if refusal is None else refusal.detail, None if refusal is None else refusal.instruction_index,
        None if refusal is None or refusal.instruction_addr is None else f"{refusal.instruction_addr:#x}",
        (
            f"stage={stage}", f"source={region_digest_8616(chosen.source)}", f"candidate={region_digest_8616(chosen.candidate)}",
            *(f"premise={item.name}@{item.provenance}" for item in chosen.premises),
        ),
        result.difference.reason or result.feasibility.reason or None,
    )


def counts_8616(obligations: Sequence[ObligationReport8616]) -> tuple[tuple[str, int], ...]:
    """Count the obligations by outcome and the solver queries they ran."""
    return (
        ("obligations", len(obligations)),
        ("proved", sum(item.result.status is ObligationStatus8616.PROVED for item in obligations)),
        ("counterexample", sum(item.result.status is ObligationStatus8616.COUNTEREXAMPLE for item in obligations)),
        ("incomplete", sum(item.result.status.value in _INCOMPLETE_8616 for item in obligations)),
        ("solver_queries", sum(len(item.retained) for item in obligations)),
    )


def retained_query_text_8616(obligations: Sequence[ObligationReport8616], witness_queries: Sequence[RetainedQuery8616] = ()) -> str | None:
    """Return the solver text of every retained query behind a non-proved obligation and of the witness model, or ``None``."""
    texts = [
        f"; obligation {item.name}: {query.status.value}\n(set-option :timeout {query.timeout_ms})\n{query.smt2}"
        for item in obligations if item.result.status is not ObligationStatus8616.PROVED for query in item.retained
    ]
    texts.extend(f"; obligation witness-model: {query.status.value}\n(set-option :timeout {query.timeout_ms})\n{query.smt2}" for query in witness_queries)
    return "\n".join(texts) if texts else None


def attempt_records_8616(report: CaseReport8616, *, details: Sequence[tuple[str, str]] = ()) -> AttemptRecords8616:
    """Assemble the obligations, witness and result records of one case report and its retained solver text."""
    witness = None
    decoded = next((item for item in report.obligations if item.result.status is ObligationStatus8616.COUNTEREXAMPLE), None)
    if decoded is not None and report.witness:
        witness = WitnessRecord8616(
            SCHEMA_VERSION, "", report.case, "", decoded.name,
            tuple(sorted((name, BitVectorWire8616(report.widths.get(name, 16), value)) for name, value in report.witness.items())),
            tuple(sorted((name, BitVectorWire8616(report.widths.get(name, 16), report.definedness.get(name, (1 << report.widths.get(name, 16)) - 1))) for name in report.witness)),
            (*report.completions, *report.contract.assumptions()), decoded.result.status, decoded.result.first_observation,
            report.fixture_id, None, (), (), report.contract.name,
        )
    code = exit_code_8616(report)
    result = ResultRecord8616(
        SCHEMA_VERSION, "", report.case, "", report.stage, report.mode, cause_record_8616(report.obligations, report.stage),
        tuple((item.name, item.result.status.value) for item in report.obligations), ReplayStatus8616.NOT_REQUESTED, "", (),
        code, code == EXIT_SATISFIED, ("bytes->typed-ir", "typed-ir:source->candidate", "typed-ir:lemma"), counts_8616(report.obligations), code,
        tuple(sorted(report.milliseconds.items())), report.decisions, (), tuple(sorted(details)),
    )
    obligations = ObligationsRecord8616(SCHEMA_VERSION, "", report.case, "", tuple(obligation_record_8616(item) for item in report.obligations))
    return AttemptRecords8616(obligations, witness, result, retained_query_text_8616(report.obligations, report.witness_queries))
