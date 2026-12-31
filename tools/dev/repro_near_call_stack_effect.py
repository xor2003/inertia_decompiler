"""Layer: Tooling.

Responsibility: reproduce one native near-call stack-effect proof under a short wall budget.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING

from inertia.cli.fork_timeout import run_with_timeout_in_fork

if TYPE_CHECKING:
    from inertia.semantics.callee_stack_effects import CalleeStackCallResult8616


def _call_report(effect: CalleeStackCallResult8616) -> dict[str, object]:
    """Project source-bound evidence and its deepest retained typed failure."""
    body = effect.body
    failures: list[dict[str, object]] = [
        {"stage": stage, "reason": reason.value}
        for stage, reason in (
            ("call_stack_effect", effect.failure),
            ("callee_stack_pointer", body.failure if body is not None else None),
            ("callee_coverage", body.coverage.failure if body is not None else None),
        )
        if reason is not None
    ]
    refusals = [row.to_dict() for row in effect.ir_refusals]
    if refusals and not effect.complete:
        failures.append({"stage": "callee_ir", "reason": refusals[0]["kind"], "refusals": refusals})
    return {
        "callsite": effect.callsite_addr,
        "continuation": effect.return_addr,
        "target": effect.target_addr,
        "complete": effect.complete,
        "return_sp_delta": effect.return_sp_delta,
        "failure_chain": failures,
        "cause": failures[-1] if failures else None,
        "facts": {
            "raw": effect.raw_fact_count,
            "normalized": effect.normalized_fact_count,
            "classified": effect.classified_fact_count,
            "materialized": effect.materialized_count,
            "failed": effect.failure_count,
        },
    }


def _diagnose_call(effect: CalleeStackCallResult8616, cs: int | None) -> dict[str, object]:
    """Keep byte observations separate from stack proof and failure provenance."""
    from inertia.frontend.x86_16.frontend_switch_inventory import mapped_switch_edges_8616
    from inertia.semantics.callee_stack_effects import CalleeStackCallFailure8616
    from inertia.semantics.compiler_helpers import identify_x86_16_compiler_helper_at_8616

    report = _call_report(effect)
    target = effect.target_addr
    if effect.failure is not CalleeStackCallFailure8616.BOUNDARY_MISSING or target is None:
        return report
    helper = identify_x86_16_compiler_helper_at_8616(effect.project, target)
    edges = mapped_switch_edges_8616(effect.project, target, cs)
    report["boundary_observations"] = {
        "helper": None if helper is None else {
            "pattern": helper.pattern_name,
            "matched_bytes": helper.matched_bytes,
            "kind": helper.kind.name,
        },
        "cs_hypothesis": cs,
        "conditional_edges": [
            {"block": edge.block_addr, "instruction": edge.instruction_addr, "target": edge.target_addr}
            for edge in edges
        ],
    }
    return report


def _probe(
    binary: Path, declared: Path | None, calls: list[list[int]], linear_base: int | None, cs: int | None = None,
) -> list[dict[str, object]]:
    """Use the production project and proof owners without running the decompiler."""
    from inertia.cli import project_loading
    from inertia.semantics.call_stack_coordinates import CallsiteMachineFrameKind8616
    from inertia.semantics.callee_stack_effects import prove_direct_callee_stack_effect_8616
    from tools.dosunit.catalog.real16_declared_input import read_declared_real16_input_8616

    if declared is None:
        if linear_base is None:
            raise ValueError("The original image requires a linear load base")
        project = project_loading._build_project(
            binary, force_blob=False, base_addr=linear_base, entry_point=0, base_addr_is_linear=True,
        )
    else:
        boot = read_declared_real16_input_8616(declared, binary.read_bytes()).boot
        project = project_loading._build_project(
            binary, real16_declared_input=declared, force_blob=False, base_addr=boot.image.load_segment,
            entry_point=boot.entry.linear(),
        )
    return [
        _diagnose_call(prove_direct_callee_stack_effect_8616(
            project, site, continuation, target, CallsiteMachineFrameKind8616.NEAR,
        ), cs)
        for site, continuation, target in calls
    ]


def _coordinate(value: str) -> int:
    """Decode one explicit linear coordinate in decimal or hexadecimal."""
    return int(value, 0)


def main(argv: list[str] | None = None) -> int:
    """Run a concise proof diagnostic and retain a JSON receipt."""
    started = monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--declared", type=Path)
    source.add_argument("--linear-base", type=_coordinate, help="Load the original image without a declared entry")
    parser.add_argument("--call", action="append", nargs=3, type=_coordinate, required=True,
                        metavar=("SITE", "CONTINUATION", "TARGET"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, choices=range(1, 46), default=45, metavar="SECONDS")
    parser.add_argument("--cs-hypothesis", type=_coordinate, help="Inspect conditional switch edges only")
    args = parser.parse_args(argv)
    if args.cs_hypothesis is not None and not 0 <= args.cs_hypothesis <= 0xFFFF:
        parser.error("--cs-hypothesis requires a 16-bit selector")
    receipt: dict[str, object] = {
        "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
        "declared_sha256": hashlib.sha256(args.declared.read_bytes()).hexdigest() if args.declared else None,
        "linear_base": args.linear_base,
        "cs_hypothesis": args.cs_hypothesis,
        "budget_seconds": args.timeout,
        "requested_calls": args.call,
    }
    try:
        calls = run_with_timeout_in_fork(
            lambda: _probe(args.binary, args.declared, args.call, args.linear_base, args.cs_hypothesis),
            timeout=args.timeout,
        )
    except TimeoutError as error:
        receipt.update(status="timeout", detail=str(error))
        summary = "timeout"
        exit_code = 124
    else:
        refused = next((call for call in calls if not call["complete"]), None)
        summary = "refused" if refused else "proved"
        receipt.update(status=summary, calls=calls)
        if refused is not None:
            site, cause = refused["callsite"], refused["cause"]
            receipt.update(first_refusal={"callsite": site, "cause": cause})
            if isinstance(site, int) and isinstance(cause, dict):
                summary = f"refused at {site:#06x} ({cause['stage']}/{cause['reason']})"
        exit_code = 4 if refused else 0
    receipt["elapsed_seconds"] = round(monotonic() - started, 3)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"{summary} in {receipt['elapsed_seconds']}s, receipt {args.out}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
