"""Coverage of the required instruction families by representation.

Controls: every required row of the delivery plan holds as many fixtures as
its alternatives need, and each fixture has its passing input and its
neighbor asserted on bytes lifted by the real frontend, its mutant detected
where the row declares, and every vector and mutant witness the replay owner
can execute asserted on the raw bytes. A fixture lifted from typed IR only
never counts for byte lifting and never completes a row. The text and the
JSON report agree, and the operator command writes the same report.
"""

from __future__ import annotations

import dataclasses
import json
import pathlib

import pytest

from tools.dev.semantic_replay import __main__ as operator
from tools.dev.semantic_replay.check import EXIT_INCOMPLETE, EXIT_SATISFIED
from tools.dev.semantic_replay.coverage import (
    COMBINED_ROWS_8616,
    REQUIRED_FAMILIES_8616,
    CaseCoverage8616,
    CoverageCell8616,
    CoverageReport8616,
    FamilyCoverage8616,
    MutantForm8616,
    Representation8616,
    case_coverage_8616,
    collect_coverage_8616,
    coverage_json_8616,
    coverage_report_8616,
    coverage_text_8616,
    family_coverage_8616,
)
from tools.dev.semantic_replay.families import FAMILY_CASES_8616
from tools.dev.semantic_replay.reports import ObligationReport8616

Collected8616 = tuple[CoverageReport8616, dict[str, tuple[ObligationReport8616, ...]]]

#: One fixture per single row, two per combined row.
REQUIRED_FIXTURES_8616: int = sum(COMBINED_ROWS_8616.get(key, 1) for key, _title in REQUIRED_FAMILIES_8616)


@pytest.fixture(scope="module")
def collected() -> Collected8616:
    """Run every fixture once through the case pipeline and the replay owner and keep the derivation inputs."""
    return collect_coverage_8616()


def _row(report: CoverageReport8616, key: str) -> FamilyCoverage8616:
    """Return one required row of one coverage report."""
    return next(row for row in report.rows if row.family == key)


def _case(report: CoverageReport8616, key: str, case: str) -> CaseCoverage8616:
    """Return the coverage of one fixture of one required row."""
    return next(item for item in _row(report, key).cases if item.case == case)


def test_every_required_row_is_complete_in_each_representation_it_can_reach(collected: Collected8616) -> None:
    report, _reports = collected
    assert report.complete and tuple((row.family, row.title) for row in report.rows) == REQUIRED_FAMILIES_8616
    assert sum(len(row.cases) for row in report.rows) == REQUIRED_FIXTURES_8616 == report.byte_lifted
    for row in report.rows:
        assert len(row.cases) >= COMBINED_ROWS_8616.get(row.family, 1) and row.lacking == (), row
        # Each vector is asserted twice: on the bytes the real frontend lifted and on the bytes the replay owner executed.
        assert row.counts(Representation8616.BYTES_TO_TYPED_IR) == (2 * len(row.cases),) * 2
        assert row.counts(Representation8616.TYPED_IR_COMPARISON) == (len(row.cases),) * 2
        hit, wanted = row.counts(Representation8616.CONCRETE_REPLAY)
        assert hit == wanted > 0
    # The far-call fixture has no concrete replay; the near call of the same row supplies it.
    assert {item.case: item.mutant.form for item in _row(report, "call-ret").cases} == {"call-far-layout": MutantForm8616.CONTRACT, "call-ret-cleanup": MutantForm8616.BYTES}
    assert {item.case: item.passing.replayed for item in _row(report, "call-ret").cases} == {"call-far-layout": CoverageCell8616.UNAVAILABLE, "call-ret-cleanup": CoverageCell8616.COVERED}
    # The bounded loop cannot return a witness; the pre-test loop of the same row replays its vectors and its mutant.
    assert {item.case: item.mutant.replayed for item in _row(report, "loop-exits").cases} == {"loop-exit-test": CoverageCell8616.UNAVAILABLE, "loop-pretest": CoverageCell8616.COVERED}
    assert {item.family for item in report.additional} == {"loader:mz", "baseline"}
    assert {family.family for family in FAMILY_CASES_8616.values()} >= {key for key, _title in REQUIRED_FAMILIES_8616}


def test_the_text_and_the_json_report_state_the_same_rows(collected: Collected8616) -> None:
    report, _reports = collected
    wire = json.loads(json.dumps(coverage_json_8616(report)))
    lines = coverage_text_8616(report)
    assert wire["complete"] is True and wire["byte_lifted"] == REQUIRED_FIXTURES_8616 and lines[0] == "coverage: complete=True byte_lifted=16"
    assert [row["title"] for row in wire["rows"]] == [title for _key, title in REQUIRED_FAMILIES_8616]
    assert len(lines) == 1 + len(wire["rows"]) + len(wire["additional"])
    for row, line in zip(wire["rows"], lines[1:1 + len(wire["rows"])], strict=True):
        assert line.startswith(f"{row['title']}: cases={len(row['cases'])} complete=True ") and "bytes->typed-ir=" in line and "concrete-replay=" in line
        assert row["counts"]["bytes->typed-ir"] == [2 * len(row["cases"])] * 2 and row["counts"]["typed-ir:source->candidate"] == [len(row["cases"])] * 2
    assert lines[1 + len(wire["rows"]):] == [f"additional {item['case']}: passing.lifted=covered mutant.form=bytes mutant.detected_at={item['mutant']['detected_at']}" for item in wire["additional"]]


def test_a_typed_only_fixture_never_counts_for_byte_lifting(collected: Collected8616) -> None:
    report, reports = collected
    typed = case_coverage_8616("sbb16-borrow", reports["sbb16-borrow"], mutant_replayed=CoverageCell8616.COVERED, lifted_by_bytes=False)
    assert typed.passing.lifted is CoverageCell8616.TYPED_ONLY and typed.neighbor.lifted is CoverageCell8616.TYPED_ONLY
    # The comparison and the replay may still hold; the row still lacks what only lifting raw bytes can show.
    assert typed.counts(Representation8616.BYTES_TO_TYPED_IR) == (0, 2) and typed.counts(Representation8616.TYPED_IR_COMPARISON) == (1, 1)
    row = family_coverage_8616("add-adc-sub-sbb", "ADD/ADC and SUB/SBB", (typed,))
    assert not row.complete and row.lacking == ("sbb16-borrow:passing.lifted=typed_only", "sbb16-borrow:neighbor.lifted=typed_only")
    assert coverage_report_8616((typed,)).byte_lifted == 0
    # The carry fixture's mutant is a typed edit of the lifted region: the comparison detects it, but it has no raw
    # bytes of its own, so no concrete replay of it exists and it counts for typed IR alone.
    carry = _case(report, "add-adc-sub-sbb", "adc16-carry")
    assert carry.mutant.form is MutantForm8616.TYPED and carry.mutant.detected_at == "dx" and carry.mutant.replayed is CoverageCell8616.UNAVAILABLE
    assert carry.counts(Representation8616.TYPED_IR_COMPARISON) == (1, 1) and carry.counts(Representation8616.CONCRETE_REPLAY) == (2, 2)
    borrow = _case(report, "add-adc-sub-sbb", "sbb16-borrow")
    assert borrow.mutant.form is MutantForm8616.BYTES and borrow.mutant.detected_at == "dx" and borrow.mutant.replayed is CoverageCell8616.COVERED


def test_a_row_whose_replay_is_unavailable_or_missing_is_not_complete(collected: Collected8616) -> None:
    report, _reports = collected
    pretest, bounded = _case(report, "loop-exits", "loop-pretest"), _case(report, "loop-exits", "loop-exit-test")
    unavailable = dataclasses.replace(pretest, passing=dataclasses.replace(pretest.passing, replayed=CoverageCell8616.UNAVAILABLE))
    row = family_coverage_8616("loop-exits", "Loop exits", (bounded, unavailable))
    assert not row.complete and row.lacking == ("loop-pretest:passing.replayed=unavailable",)
    silent = dataclasses.replace(pretest, mutant=dataclasses.replace(pretest.mutant, detected_at=None))
    assert not family_coverage_8616("loop-exits", "Loop exits", (bounded, silent)).complete
    far = _case(report, "call-ret", "call-far-layout")
    alone = family_coverage_8616("call-ret", "CALL/RET and far forms", (far,))
    assert not alone.complete and alone.lacking == ("no fixture of the row has a concrete replay",)
    undetected = case_coverage_8616("push-pop", ())
    assert undetected.mutant.detected_at is None and undetected.passing.lifted is CoverageCell8616.MISSING and undetected.mutant.replayed is CoverageCell8616.UNAVAILABLE
    assert family_coverage_8616("push-pop", "PUSH/POP", ()).lacking == ("no fixture of the row has a concrete replay",)


def test_the_coverage_command_writes_the_report_and_reports_an_incomplete_selection(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], collected: Collected8616,
) -> None:
    report, reports = collected
    monkeypatch.setattr(operator, "collect_coverage_8616", lambda: (report, reports))
    assert operator.main(["coverage", "--output", str(tmp_path / "coverage")]) == EXIT_SATISFIED
    saved = json.loads((tmp_path / "coverage" / "coverage.json").read_text(encoding="utf-8"))
    lines = capsys.readouterr().out.splitlines()
    assert saved == json.loads(json.dumps(coverage_json_8616(report))) and lines[-2:] == [f"coverage: {tmp_path / 'coverage' / 'coverage.json'}", "exit: 0"]
    assert lines[:-2] == coverage_text_8616(report)
    loops = _row(report, "loop-exits")
    lacking = CoverageReport8616((*report.rows[:-1], dataclasses.replace(loops, complete=False, lacking=("loop-pretest:passing.replayed=unavailable",))), ())
    monkeypatch.setattr(operator, "collect_coverage_8616", lambda: (lacking, reports))
    assert operator.main(["coverage", "--output", str(tmp_path / "lacking")]) == EXIT_INCOMPLETE
    assert json.loads((tmp_path / "lacking" / "coverage.json").read_text(encoding="utf-8"))["complete"] is False
    # The output directory is required: the parser rejects the request before any fixture runs.
    with pytest.raises(SystemExit) as stopped:
        operator.main(["coverage"])
    assert stopped.value.code == 2 and sorted(item.name for item in tmp_path.iterdir()) == ["coverage", "lacking"]
