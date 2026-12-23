"""Coverage of the required instruction families by representation.

Layer: Tooling/development harness.
Responsibility: derive, from the obligation results of one fixture, which
representations established each of its facts: raw bytes lifted by the real
frontend with a hand-worked vector asserted against the lifted region, a
typed-IR comparison of source against candidate, or a concrete replay of the
raw bytes through the existing execution owner. A fact counts for byte
lifting only when raw bytes went through the real frontend: a typed-only
mutant, a changed call contract or a reduced slice counts as typed IR alone
and is reported as such. The report names every required family row of the
delivery plan, the alternatives each combined row needs, and what is missing,
typed-only or unavailable in each, so an IR-only test cannot pass for byte
lifting. One collector runs every fixture through the existing case
pipeline and the existing replay owner and hands their results to the
derivation.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum

from inertia.validation.symbolic_obligation import ObligationStatus8616

from .bundle import ReplayStatus8616
from .check import run_case
from .families import FAMILY_CASES_8616, FamilyCase8616
from .replay import compare_witness_8616
from .reports import ObligationReport8616

__all__ = [
    "COMBINED_ROWS_8616",
    "REQUIRED_FAMILIES_8616",
    "VECTOR_OBLIGATIONS_8616",
    "CaseCoverage8616",
    "CoverageCell8616",
    "CoverageReport8616",
    "FamilyCoverage8616",
    "MutantCoverage8616",
    "MutantForm8616",
    "Representation8616",
    "VectorCoverage8616",
    "case_coverage_8616",
    "collect_coverage_8616",
    "coverage_json_8616",
    "coverage_report_8616",
    "coverage_text_8616",
    "family_coverage_8616",
    "mutant_replay_reachable_8616",
]


class Representation8616(StrEnum):
    """Where one fact about a fixture was established."""

    BYTES_TO_TYPED_IR = "bytes->typed-ir"
    TYPED_IR_COMPARISON = "typed-ir:source->candidate"
    CONCRETE_REPLAY = "concrete-replay"


class CoverageCell8616(StrEnum):
    """How one fact of one fixture is established, or why it is not."""

    COVERED = "covered"
    TYPED_ONLY = "typed_only"
    UNAVAILABLE = "unavailable"
    MISSING = "missing"


class MutantForm8616(StrEnum):
    """What a mutant changes: a second byte sequence, an external call contract or the lifted typed region."""

    BYTES = "bytes"
    CONTRACT = "contract"
    TYPED = "typed"


#: The required family rows of the delivery plan, in its order.
REQUIRED_FAMILIES_8616: tuple[tuple[str, str], ...] = (
    ("add-adc-sub-sbb", "ADD/ADC and SUB/SBB"),
    ("cmp-jcc", "CMP/Jcc"),
    ("inc-dec", "INC/DEC"),
    ("al-ah-ax", "AL/AH/AX"),
    ("ss-vs-ds", "SS versus DS"),
    ("lea-vs-mov", "LEA versus MOV"),
    ("push-pop", "PUSH/POP"),
    ("call-ret", "CALL/RET and far forms"),
    ("nested-calls", "Nested calls"),
    ("adjacent-fields", "Adjacent fields"),
    ("loop-exits", "Loop exits"),
)

#: Combined rows and how many distinct fixtures each needs to exercise both alternatives.
COMBINED_ROWS_8616: dict[str, int] = {"add-adc-sub-sbb": 2, "cmp-jcc": 2, "inc-dec": 2, "call-ret": 2, "loop-exits": 2}


#: The obligation that predicts each hand-worked vector on the lifted region, and the one that replays it.
VECTOR_OBLIGATIONS_8616: dict[str, tuple[str, str]] = {"passing": ("passing_input", "passing_replay"), "neighbor": ("neighbor", "neighbor_replay")}


@dataclass(frozen=True, )
class VectorCoverage8616:
    """Where one hand-worked vector was asserted: against the lifted region and through the replay owner."""

    lifted: CoverageCell8616
    replayed: CoverageCell8616


@dataclass(frozen=True, )
class MutantCoverage8616:
    """What the mutant changes, where the typed-IR comparison detected it, and whether raw bytes reproduced it."""

    form: MutantForm8616
    detected_at: str | None
    replayed: CoverageCell8616


@dataclass(frozen=True, )
class CaseCoverage8616:
    """Coverage of one fixture by representation."""

    case: str
    family: str
    passing: VectorCoverage8616
    neighbor: VectorCoverage8616
    mutant: MutantCoverage8616

    def counts(self, representation: Representation8616) -> tuple[int, int]:
        """Return how many of this fixture's facts each representation established, and how many it could reach."""
        cells: tuple[CoverageCell8616, ...] = {
            Representation8616.BYTES_TO_TYPED_IR: (self.passing.lifted, self.neighbor.lifted),
            Representation8616.CONCRETE_REPLAY: (self.passing.replayed, self.neighbor.replayed, self.mutant.replayed),
            Representation8616.TYPED_IR_COMPARISON: (CoverageCell8616.COVERED if self.mutant.detected_at is not None else CoverageCell8616.MISSING,),
        }[representation]
        reachable = tuple(cell for cell in cells if cell is not CoverageCell8616.UNAVAILABLE)
        return sum(cell is CoverageCell8616.COVERED for cell in reachable), len(reachable)


def mutant_replay_reachable_8616(family: FamilyCase8616) -> bool:
    """Return whether the replay owner can execute a fixture's raw bytes under its mutant witness.

    A witness names the external responses of a call, a bounded loop stops
    before its fixture returns and a contract mutant has no bytes of its own:
    none of these has a concrete replay through the owner.
    """
    return family.replays and not family.bounded and not family.contracts and family.mutant is not None


def _vector_8616(results: dict[str, ObligationReport8616], label: str, *, lifted_by_bytes: bool) -> VectorCoverage8616:
    """Return where one hand-worked vector was asserted, from the two obligations that predict and replay it."""
    lifted_name, replay_name = VECTOR_OBLIGATIONS_8616[label]
    prediction = results.get(lifted_name)
    if prediction is None:
        lifted = CoverageCell8616.MISSING
    elif not lifted_by_bytes:
        lifted = CoverageCell8616.TYPED_ONLY
    else:
        lifted = CoverageCell8616.COVERED if prediction.result.status is ObligationStatus8616.PROVED else CoverageCell8616.MISSING
    replay = results.get(replay_name)
    if replay is None or (replay.result.status is ObligationStatus8616.INCONCLUSIVE and replay.result.refusal is not None):
        replayed = CoverageCell8616.UNAVAILABLE
    else:
        replayed = CoverageCell8616.COVERED if replay.result.status is ObligationStatus8616.PROVED else CoverageCell8616.MISSING
    return VectorCoverage8616(lifted, replayed)


def case_coverage_8616(
    case: str, reports: Sequence[ObligationReport8616], *, mutant_replayed: CoverageCell8616 | None = None, lifted_by_bytes: bool = True,
) -> CaseCoverage8616:
    """Derive the coverage of one fixture from the obligation results of its evaluation.

    ``mutant_replayed`` states whether the decoded witness reproduced the
    difference on the raw source bytes; the caller decides it through the
    replay owner. ``lifted_by_bytes`` is false for a typed-only fixture: its
    lifted facts then count as typed IR and never as byte lifting.
    """
    family = FAMILY_CASES_8616[case]
    results = {item.name: item for item in reports}
    if family.typed_mutant is not None:
        form = MutantForm8616.TYPED
    elif family.mutant is None:
        form = MutantForm8616.CONTRACT
    else:
        form = MutantForm8616.BYTES
    detected = results.get("mutant")
    detected_at = detected.result.first_observation if detected is not None and detected.result.status is ObligationStatus8616.COUNTEREXAMPLE else None
    replayed = CoverageCell8616.UNAVAILABLE if not mutant_replay_reachable_8616(family) or mutant_replayed is None else mutant_replayed
    return CaseCoverage8616(
        case, family.family, _vector_8616(results, "passing", lifted_by_bytes=lifted_by_bytes), _vector_8616(results, "neighbor", lifted_by_bytes=lifted_by_bytes),
        MutantCoverage8616(form, detected_at, replayed),
    )


@dataclass(frozen=True, )
class FamilyCoverage8616:
    """Coverage of one required family row: its fixtures, whether the row is complete and what it lacks."""

    family: str
    title: str
    cases: tuple[CaseCoverage8616, ...]
    complete: bool
    lacking: tuple[str, ...]

    def counts(self, representation: Representation8616) -> tuple[int, int]:
        """Return how many facts of the row each representation established, and how many it could reach."""
        established = [case.counts(representation) for case in self.cases]
        return sum(item[0] for item in established), sum(item[1] for item in established)


def _lacking_8616(coverage: CaseCoverage8616) -> list[str]:
    """List what one fixture leaves missing, typed-only or wrongly placed for its row."""
    family = FAMILY_CASES_8616[coverage.case]
    lacking: list[str] = []
    for label, vector in (("passing", coverage.passing), ("neighbor", coverage.neighbor)):
        if vector.lifted is not CoverageCell8616.COVERED:
            lacking.append(f"{label}.lifted={vector.lifted.value}")
        if family.replays and vector.replayed is not CoverageCell8616.COVERED:
            lacking.append(f"{label}.replayed={vector.replayed.value}")
    if coverage.mutant.detected_at != family.detected_at:
        lacking.append(f"mutant.detected_at={coverage.mutant.detected_at}")
    if mutant_replay_reachable_8616(family) and coverage.mutant.replayed is not CoverageCell8616.COVERED:
        lacking.append(f"mutant.replayed={coverage.mutant.replayed.value}")
    return lacking


def family_coverage_8616(family_key: str, title: str, coverages: Iterable[CaseCoverage8616]) -> FamilyCoverage8616:
    """Fold the fixtures of one family into its row and decide whether the row is complete.

    A row is complete when it holds as many distinct fixtures as its
    alternatives need, every fixture has its passing input and its neighbor
    asserted on bytes lifted by the real frontend and its mutant detected
    where the row declares, every vector and mutant the replay owner can
    execute is also asserted on the raw bytes, and at least one fixture of
    the row has a concrete replay at all: a row established on typed IR alone
    never counts as complete.
    """
    cases = tuple(sorted(coverages, key=lambda item: item.case))
    lacking = [f"{coverage.case}:{item}" for coverage in cases for item in _lacking_8616(coverage)]
    if not any(FAMILY_CASES_8616[coverage.case].replays for coverage in cases):
        lacking.append("no fixture of the row has a concrete replay")
    complete = len(cases) >= COMBINED_ROWS_8616.get(family_key, 1) and not lacking
    return FamilyCoverage8616(family_key, title, cases, complete, tuple(lacking))


@dataclass(frozen=True, )
class CoverageReport8616:
    """Coverage of every required family row, plus the fixtures outside those rows."""

    rows: tuple[FamilyCoverage8616, ...]
    additional: tuple[CaseCoverage8616, ...]

    @property
    def complete(self) -> bool:
        """Return whether every required row is complete."""
        return all(row.complete for row in self.rows)

    @property
    def byte_lifted(self) -> int:
        """Return how many fixtures of the required rows had raw bytes lifted by the real frontend; typed IR never counts."""
        return sum(case.passing.lifted is CoverageCell8616.COVERED for row in self.rows for case in row.cases)


def coverage_report_8616(coverages: Iterable[CaseCoverage8616]) -> CoverageReport8616:
    """Build the report of every required family row from the coverage of the fixtures."""
    given = tuple(coverages)
    rows = tuple(
        family_coverage_8616(key, title, (case for case in given if FAMILY_CASES_8616[case.case].family == key))
        for key, title in REQUIRED_FAMILIES_8616
    )
    required = {key for key, _title in REQUIRED_FAMILIES_8616}
    return CoverageReport8616(rows, tuple(case for case in given if FAMILY_CASES_8616[case.case].family not in required))


def _case_json_8616(item: CaseCoverage8616) -> dict[str, object]:
    """Return the wire form of the coverage of one fixture."""

    def vector(covered: VectorCoverage8616) -> dict[str, str]:
        return {"lifted": covered.lifted.value, "replayed": covered.replayed.value}

    return {
        "case": item.case, "family": item.family, "passing": vector(item.passing), "neighbor": vector(item.neighbor),
        "mutant": {"form": item.mutant.form.value, "detected_at": item.mutant.detected_at, "replayed": item.mutant.replayed.value},
    }


def coverage_json_8616(report: CoverageReport8616) -> dict[str, object]:
    """Return the wire form of one coverage report: the same rows, cells and counts as the text."""
    return {
        "schema": "semantic-replay.coverage/1",
        "complete": report.complete,
        "byte_lifted": report.byte_lifted,
        "rows": [
            {
                "family": row.family, "title": row.title, "complete": row.complete, "lacking": list(row.lacking),
                "counts": {representation.value: list(row.counts(representation)) for representation in Representation8616},
                "cases": [_case_json_8616(case) for case in row.cases],
            }
            for row in report.rows
        ],
        "additional": [_case_json_8616(case) for case in report.additional],
    }


def coverage_text_8616(report: CoverageReport8616) -> list[str]:
    """Return the operator table of one coverage report: one line per row, then the fixtures outside the rows."""
    lines = [f"coverage: complete={report.complete} byte_lifted={report.byte_lifted}"]
    for row in report.rows:
        counts = " ".join(f"{representation.value}={hit}/{wanted}" for representation in Representation8616 for hit, wanted in (row.counts(representation),))
        lacking = "" if not row.lacking else " lacking=" + " ".join(row.lacking)
        lines.append(f"{row.title}: cases={len(row.cases)} complete={row.complete} {counts}{lacking}")
    for item in report.additional:
        lines.append(f"additional {item.case}: passing.lifted={item.passing.lifted.value} mutant.form={item.mutant.form.value} mutant.detected_at={item.mutant.detected_at}")
    return lines


def collect_coverage_8616(cases: Sequence[str] = tuple(FAMILY_CASES_8616)) -> tuple[CoverageReport8616, dict[str, tuple[ObligationReport8616, ...]]]:
    """Run every fixture through the case pipeline and, where the owner can, its mutant witness through the replay owner.

    The second item keeps the obligation reports of each fixture, so a caller
    can derive the coverage again under other assumptions without running
    anything twice.
    """
    coverages: list[CaseCoverage8616] = []
    reports: dict[str, tuple[ObligationReport8616, ...]] = {}
    for case in cases:
        family = FAMILY_CASES_8616[case]
        report = run_case(case, stage="widening")
        replayed: CoverageCell8616 | None = None
        if mutant_replay_reachable_8616(family) and report.witness:
            outcome = compare_witness_8616(family.source, report.witness, report.prediction, report.contract)
            if outcome.status in {ReplayStatus8616.UNAVAILABLE, ReplayStatus8616.RESOURCE_STOP, ReplayStatus8616.ERROR}:
                replayed = CoverageCell8616.UNAVAILABLE
            else:
                reproduced = outcome.source_status is ReplayStatus8616.REPRODUCED and outcome.candidate_status is ReplayStatus8616.MISMATCH_WITH_MODEL
                replayed = CoverageCell8616.COVERED if reproduced else CoverageCell8616.MISSING
        reports[case] = report.obligations
        coverages.append(case_coverage_8616(case, report.obligations, mutant_replayed=replayed))
    return coverage_report_8616(coverages), reports
