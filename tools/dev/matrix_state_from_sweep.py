#!/usr/bin/env python3
"""Map a suite sweep's case outcomes onto coverage-matrix cells.

Layer: Tooling/gates.
Responsibility: read a finished sweep dir's summary.json and per-case
coverage-result.json receipts, map each case's construct witness to matrix
cells, and report which (cell, profile) pairs now hold a passing round-trip
receipt — the acceptance input for compiler_coverage_matrix.

Run:
  ./.venv/bin/python tools/dev/matrix_state_from_sweep.py --sweep .cache/full16-b
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sweep", type=Path, required=True)
    parser.add_argument("--matrix", type=Path,
                        default=Path("examples/compiler_coverage/coverage-matrix.json"))
    args = parser.parse_args()

    matrix = json.loads(args.matrix.read_text())
    cells = matrix["cells"]
    by_witness: dict[str, list[dict]] = defaultdict(list)
    for cell in cells:
        by_witness[cell.get("witness")].append(cell)

    summary = json.loads((args.sweep / "summary.json").read_text())
    outcomes: dict[str, str] = {}
    for case in summary.get("cases", []):
        outcomes[case["case"]] = case.get("outcome", "?")

    verdict_counts = Counter(outcomes.values())
    print("case outcomes:", dict(verdict_counts))

    passed_cells: list[tuple[str, str, str]] = []
    for case_dir in sorted(args.sweep.glob("case-*")):
        result_path = case_dir / "coverage-result.json"
        if not result_path.exists():
            continue
        result = json.loads(result_path.read_text())
        if result.get("outcome") != "passed":
            continue
        case = result.get("case", "")
        construct = case.split("@", 1)[0] if "@" in case else case
        profile = result.get("compiler_profile") or case.split("@", 1)[-1]
        for cell in by_witness.get(construct, []):
            if profile in (cell.get("profiles") or []):
                passed_cells.append((cell["id"], profile, str(result_path)))

    print("cells with passing round-trip receipts: %d" % len(passed_cells))
    for cell_id, profile, receipt in passed_cells:
        print("  PASS %-28s %-12s %s" % (cell_id, profile, receipt))

    unresolved = sorted(set(outcomes) - {
        "%s@%s" % (c.get("case", ""), "") for c in summary.get("cases", [])})
    if unresolved:
        print("unmapped case names (informational):", unresolved[:4])


if __name__ == "__main__":
    main()
