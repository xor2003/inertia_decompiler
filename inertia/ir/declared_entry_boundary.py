# cython: language_level=3, infer_types=True
"""Layer: IR.
Responsibility: close a declared function extent for its consumers. The
premise-free census stays authoritative; when an indirect terminal keeps it open,
the entry's own declared seed supplies one conditional inventory edge. Nothing
here publishes a body or grants universal coverage.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import operator
from collections.abc import Callable
from dataclasses import dataclass

from inertia.frontend.x86_16.declared_function_entry import DeclaredFunctionEntryAdmission8616
from inertia.frontend.x86_16.frontend_function_boundary import (
    ExactFunctionRangeBoundary8616,
    exact_function_range_boundary_8616,
)
from inertia.frontend.x86_16.frontend_instruction_reachability import ConditionalIndirectEdge8616

from .invocation_indirect_target import (
    DeclaredEntryIndirectTarget8616,
    discover_declared_entry_indirect_target_8616,
)

__all__ = ["DeclaredEntryBoundary8616", "declared_entry_boundary_8616"]


@dataclass(frozen=True)
class DeclaredEntryBoundary8616:
    """A closed declared extent and, when one was needed, its conditional edge.

    ``indirect_target`` is ``None`` for a premise-free boundary. Otherwise the
    boundary's single conditional edge is exactly this receipt's transfer, and
    the raw import keeps the terminal's pending marker for the consuming census.
    """

    boundary: ExactFunctionRangeBoundary8616
    indirect_target: DeclaredEntryIndirectTarget8616 | None


def declared_entry_boundary_8616(
    project: object,
    admission: DeclaredFunctionEntryAdmission8616,
    *,
    boot: object,
    boot_recompute: Callable[[object], object] | None,
) -> DeclaredEntryBoundary8616 | None:
    """Close the declared extent, falling back to the entry's own conditional edge.

    The premise-free census runs first and is returned whenever it closes.
    Otherwise the entry head must be the extent start, and the declared seed
    must evaluate the pending indirect terminal to one in-range target; the
    census then closes with that single conditional edge. An entry whose
    dispatch never executes under its premise, or whose table bytes or index
    stay unknown, keeps its honest ``None``.
    """
    specification = admission.spec
    boundary = exact_function_range_boundary_8616(
        project, specification.range_start, specification.range_end,
    )
    if boundary is not None:
        return DeclaredEntryBoundary8616(boundary, None)
    head = (specification.entry_segment << 4) + specification.entry_offset
    if operator.ne(head, specification.range_start):
        return None
    target = discover_declared_entry_indirect_target_8616(project, admission, boot, boot_recompute)
    if target is None or operator.ne(target.function_addr, head):
        return None
    boundary = exact_function_range_boundary_8616(
        project, specification.range_start, specification.range_end,
        conditional_edges=(ConditionalIndirectEdge8616(
            target.block_addr, target.instruction_addr, target.target,
        ),),
    )
    if boundary is None:
        return None
    return DeclaredEntryBoundary8616(boundary, target)
