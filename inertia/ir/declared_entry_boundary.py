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
from collections.abc import Callable, Mapping
from dataclasses import dataclass

import cython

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

__all__ = [
    "DeclaredEntryBoundary8616",
    "DeclaredExtentSurface8616",
    "declared_conditional_boundary_8616",
    "declared_entry_boundary_8616",
    "declared_extent_surface_8616",
]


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


@dataclass(frozen=True)
class DeclaredExtentSurface8616:
    """The exact extent one declared entry proves for its own function.

    ``extent`` is the closed ``[start, end)`` address range of the declared
    extent. ``conditional_targets`` maps ``(block address, indirect jump
    address)`` to the single target the entry's declared seed proved for that
    dispatch. No artifact is imported to describe it.
    """

    function_addr: cython.longlong
    extent: tuple[cython.longlong, cython.longlong]
    conditional_targets: Mapping[tuple[cython.longlong, cython.longlong], cython.longlong]
    #: A declared extent is described by its range; it names no block set.
    block_addrs: frozenset[cython.longlong] = frozenset()


def declared_conditional_boundary_8616(
    project: object,
    function_addr: cython.longlong,
) -> ExactFunctionRangeBoundary8616 | None:
    """Return the conditional boundary a declared entry proves for the extent at ``function_addr``.

    Only a declared head whose own extent closes under a conditional indirect
    edge has one. Any other function, a missing invocation premise or an
    extent that did not close yields ``None``: a consumer then keeps whatever
    the universal lookup proved. The lookup reads the boundary the owner
    already retains for the head and imports no artifact.
    """
    from .entry_domain_call_preservation import _exact_boundary_for_8616, _invocation_premise_source_8616

    if _invocation_premise_source_8616(project) is None:
        return None
    boundary = _exact_boundary_for_8616(project, function_addr)
    if (
        boundary is None
        or not boundary.conditional_edges
        or operator.ne(boundary.addr, function_addr)
    ):
        return None
    return boundary


def declared_extent_surface_8616(
    project: object,
    function_addr: cython.longlong,
) -> DeclaredExtentSurface8616 | None:
    """Return the proven extent surface of the declared entry at ``function_addr``.

    Only a declared head whose own extent closes under a conditional indirect
    edge has such a surface. Any other address yields ``None``: a consumer
    then keeps its own refusal instead of borrowing an unproved dispatch.
    """
    boundary = declared_conditional_boundary_8616(project, function_addr)
    if boundary is None:
        return None
    return DeclaredExtentSurface8616(
        function_addr,
        (boundary.addr, boundary.addr + boundary.size),
        {
            (edge.block_addr, edge.instruction_addr): edge.target_addr
            for edge in boundary.conditional_edges
        },
    )
