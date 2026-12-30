"""Layer: Developer diagnostics.
Responsibility: compare aligned native instruction and condition register censuses.

This reports changes in storage hypotheses only. No program is admitted here.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

from inertia.alias.register_reaching_source import RegisterReachingSourceVerdict8616

if TYPE_CHECKING:
    from tools.dev.repro_condition_registers import Batch, Report


def _read(path: Path) -> Batch:
    """Require a full native census with an explicit omission policy."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["scope"] != "native_full_write_hypothesis" or data["omit_writes"]:
        raise ValueError(f"expected unmodified native census in {path}")
    return data


def _aligned_ranges(
    before: Batch, after: Batch, incomplete: set[str],
) -> Iterator[tuple[str, Report, Report]]:
    """Match the ordered function inventories and authenticate input identity."""
    if not before["cells"] or before["cells"].keys() != after["cells"].keys():
        raise ValueError("missing or different census cells")
    for name, old in sorted(before["cells"].items()):
        new = after["cells"][name]
        if old["binary_sha256"] != new["binary_sha256"] or old["declared_sha256"] != new["declared_sha256"]:
            raise ValueError(f"different input for {name}")
        if not old["functions"]:
            incomplete.add(name)
        for left, right in zip(old["functions"], new["functions"], strict=True):
            if (left["start"], left["end"]) != (right["start"], right["end"]):
                raise ValueError(f"different ranges in {name}")
            yield name, left, right


def compare(before: Batch, after: Batch) -> dict[str, object]:
    """Report every changed effect and query, refusing misaligned observations."""
    effects: list[dict[str, object]] = []
    queries: list[dict[str, object]] = []
    counts: Counter[int] = Counter()
    lost = instructions = checked = 0
    incomplete = set(before["incomplete"]) | set(after["incomplete"])
    for name, left, right in _aligned_ranges(before, after, incomplete):
        if not left["complete"] or not right["complete"]:
            incomplete.add(name)
        site = {"cell": name, "function": left["start"]}
        for a, b in zip(left["instructions"], right["instructions"], strict=True):
            instructions += 1
            if (a["block"], a["address"], a["encoding"]) != (b["block"], b["address"], b["encoding"]):
                raise ValueError(f"different native instruction in {name} at {a['address']:#x}")
            if a != b:
                counts[b["opcode"]] += 1
                effects.append({**site, "address": a["address"], "before": a, "after": b})
        for x, y in zip(left["queries"], right["queries"], strict=True):
            checked += 1
            if (x["producer"], x["branch"], x["register"], x["size"]) != (
                y["producer"], y["branch"], y["register"], y["size"]
            ):
                raise ValueError(f"different condition query in {name} at {x['branch']:#x}")
            if x != y:
                proven = RegisterReachingSourceVerdict8616.PROVEN.value
                loss = (x["native_storage"] == proven and y["native_storage"] != proven) or (
                    x["replay_storage"] == proven and y["replay_storage"] != proven
                )
                lost += int(loss)
                queries.append({**site, "branch": x["branch"], "lost": loss, "before": x, "after": y})
    return {
        "instructions": instructions, "checked_queries": checked, "incomplete": sorted(incomplete),
        "changed_by_opcode": dict(counts), "effects": effects, "queries": queries, "lost_proofs": lost,
    }


def main(argv: list[str] | None = None) -> int:
    """Write the complete delta even on proof loss or incomplete coverage."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    delta = compare(_read(args.before), _read(args.after))
    args.out.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in delta.items() if key not in {"effects", "queries"}}))
    return int(bool(delta["incomplete"] or delta["lost_proofs"]))


if __name__ == "__main__":
    raise SystemExit(main())
