"""Layer: developer diagnostics.

Responsibility: time native boundary consumption for one declared function.
This isolates replay cost without changing proof budgets or accepting a cell.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from time import perf_counter
from types import SimpleNamespace
from typing import cast

from inertia.cli.real16_declared_project import build_declared_project_8616
from inertia.ir.declared_entry_pipeline import (
    DeclaredEntryPipeline8616,
    UnprovedDeclaredEntry8616,
    prepare_declared_entry_pipeline_8616,
)
from inertia.ir.declared_selector_invariant import Obligation
from inertia.ir.entry_projection_mode import EntryProjectionMode8616, entry_projection_mode_for_scope_8616
from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageFailure8616, consume_scoped_ir_boundary_projection_8616
from inertia.ir.native_import_surface_cache import native_import_request_8616
from inertia.ir.real16_invocation_domain import observe_invocation_censuses_8616
from inertia.pipeline.errors import PipelineHardError
from tools.dosunit.catalog.real16_declared_input import read_declared_real16_input_8616


@dataclass(frozen=True)
class Observation:
    """Elapsed wall time and first typed refusal for a single mode."""

    iteration: int
    mode: EntryProjectionMode8616
    elapsed_s: float
    failure: IRBoundaryCoverageFailure8616 | None


def replay(project: object, entry: DeclaredEntryPipeline8616, mode: EntryProjectionMode8616) -> list[Observation]:
    """Compare first and repeated consumption inside one fresh native import request."""
    view = entry.view
    rows: list[Observation] = []
    modes = tuple(dict.fromkeys((mode, EntryProjectionMode8616.CONTROL_ONLY)))
    with native_import_request_8616():
        for iteration in (1, 2):
            for current in modes:
                start = perf_counter()
                result = consume_scoped_ir_boundary_projection_8616(
                    project, view.boundary, view.source_artifact, view, entry.scope, projection_mode=current,
                )
                failure = result.coverage.failure
                rows.append(Observation(iteration, current, perf_counter() - start, failure))
                if failure is not None:
                    return rows
                if result.projection is None:
                    raise RuntimeError("Accepted boundary has no projection")
    return rows


def unproved_details(entry: UnprovedDeclaredEntry8616) -> dict[str, object]:
    """Keep the selector's typed reasons even when no invocation scope was issued."""
    details: dict[str, object] = {"view_failure": entry.view.failure}
    selector = entry.selector_scope
    if selector is not None:
        details.update(
            selector_status=selector.status.value,
            work_units=selector.work_units,
            shared_work_units=selector.shared_work_units,
            obligations=[
                {"kind": item.kind.value, "function_addr": item.function_addr,
                 "instruction_addr": item.instruction_addr, "detail": item.detail}
                for item in cast(tuple[Obligation, ...], selector.obligations)
            ],
        )
    return details


def main() -> int:
    """Load an authenticated executable and declaration and emit one JSON diagnostic."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("declaration", type=Path)
    parser.add_argument("address", type=lambda value: int(value, 0))
    args = parser.parse_args()
    started = perf_counter()
    boot = read_declared_real16_input_8616(args.declaration, args.binary.read_bytes()).boot
    project = build_declared_project_8616(
        args.binary, args.declaration, force_blob=False, base_addr=boot.image.load_segment << 4,
        entry_point=boot.entry.linear(),
    )
    context = {"binary": str(args.binary), "declaration": str(args.declaration), "address": args.address}
    rows: list[Observation] = []
    details: dict[str, object] = {}
    try:
        with observe_invocation_censuses_8616() as censuses:
            entry = prepare_declared_entry_pipeline_8616(project, SimpleNamespace(), args.address)
        setup = perf_counter() - started
        if isinstance(entry, DeclaredEntryPipeline8616):
            rows = replay(project, entry, entry_projection_mode_for_scope_8616(entry.scope))
        elif isinstance(entry, UnprovedDeclaredEntry8616):
            details = unproved_details(entry)
    except PipelineHardError as error:
        print(json.dumps({
            **context, "setup_censuses": [asdict(row) for row in censuses],
            "elapsed_s": perf_counter() - started, "layer": error.layer,
            "function_addr": error.function_addr, "details": error.details, "error": str(error),
        }, default=str), flush=True)
        raise
    print(json.dumps({
        **context, "setup_censuses": [asdict(row) for row in censuses],
        "details": details, "setup_s": setup, "entry_type": type(entry).__name__, "observations": [asdict(row) for row in rows],
    }, sort_keys=True))
    return int(not rows or rows[-1].failure is not None)


if __name__ == "__main__":
    raise SystemExit(main())
