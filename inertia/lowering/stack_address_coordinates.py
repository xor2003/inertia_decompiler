# cython: language_level=3, infer_types=True
"""Resolve stack-address anchors across angr and machine coordinates.

Layer: Types/Lowering.
Responsibility: consume the proven BP-to-entry-SP frame coordinate when an
unprojected angr stack variable is used specifically as an address anchor. The
native anchor reference is also the only proof that its variable lives in angr's
entry-SP coordinate, so a frame-translated anchor publishes that origin for the
variable-keyed coordinate owner.
This does not reinterpret ordinary stack variables or infer storage identity.
Consumes IR frame evidence and existing coordinate projections.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations
import typing
import cython

from collections.abc import Callable
from typing import Protocol, cast

from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimStackVariable

from inertia.ir.analysis.stack_frame_ir import FrameAccessArtifact, FrameCoordinateStatus8616
from inertia.ir.native_stack_anchor import native_stack_anchor_8616

from .stack_variable_coordinates import (
    record_native_stack_anchor_variable_8616,
    stack_variable_coordinate_registry_8616,
)
import builtins


class _CodegenBoundary8616(Protocol):
    """Dynamic codegen boundary carrying the typed frame artifact."""

    _inertia_vex_ir_frame: object


@cython.ccall
def native_entry_sp_offset_for_anchor_8616(node: object) -> int | None:
    """Read a published entry-SP origin without inventing a machine-BP relation."""
    anchor: object
    if not isinstance(node, structured_c.CUnaryOp) or node.op != "Reference":
        return None
    anchor = native_stack_anchor_8616(node.tags)
    return anchor.entry_sp_offset if anchor is not None else None


@cython.ccall
def _complete_frame_delta_8616(codegen: object) -> int | None:
    """Return the BP-to-entry-SP delta of one complete frame proof, else ``None``."""
    try:
        frame = cast(_CodegenBoundary8616, codegen)._inertia_vex_ir_frame
    except AttributeError:
        return None
    if (
        not isinstance(frame, FrameAccessArtifact)
        or not frame.bp_coordinate.complete
        or frame.bp_coordinate.status is not FrameCoordinateStatus8616.PROVEN
        or type(frame.bp_coordinate.bp_entry_sp_delta) is not int
    ):
        return None
    return frame.bp_coordinate.bp_entry_sp_delta


@cython.ccall
def machine_bp_offset_for_native_anchor_8616(codegen: object, node: object) -> int | None:
    """Translate an explicitly published source anchor using complete frame proof.

    The translation is what proves the anchor variable's coordinate domain, so it
    also records that variable for ``stack_variable_coordinates``: a later
    variable-keyed lookup resolves through the same frame instead of reading the
    entry-SP offset as a machine-BP displacement.
    """
    anchor: object
    delta: int | None
    if not isinstance(node, structured_c.CUnaryOp) or node.op != "Reference":
        return None
    anchor = native_stack_anchor_8616(node.tags)
    if anchor is None:
        return None
    delta = _complete_frame_delta_8616(codegen)
    if delta is None:
        return None
    operand = node.operand
    if isinstance(operand, structured_c.CVariable):
        record_native_stack_anchor_variable_8616(codegen, operand.variable, anchor.entry_sp_offset)
    return anchor.entry_sp_offset - delta


@cython.ccall
def record_native_stack_anchor_reference_8616(codegen: object, node: object) -> cython.bint:
    """Record the variable of one tagged anchor reference under a complete frame proof.

    Anchors that no address match translated (a refused dereference, a pure address
    value) still fix their variable's coordinate domain when a tree walk meets
    them. ``False`` reports an untagged, unproven, or foreign reference.
    """
    anchor: object
    if not isinstance(node, structured_c.CUnaryOp) or node.op != "Reference":
        return False
    anchor = native_stack_anchor_8616(node.tags)
    operand = node.operand
    if anchor is None or not isinstance(operand, structured_c.CVariable):
        return False
    if _complete_frame_delta_8616(codegen) is None:
        return False
    return record_native_stack_anchor_variable_8616(codegen, operand.variable, anchor.entry_sp_offset)


@cython.ccall
def machine_bp_offset_for_entry_sp_anchor_8616(
    codegen: object,
    node: object,
) -> int | None:
    """Project one unbound ``&stack_var`` address anchor to machine BP.

    Already-projected variables are refused here because their authoritative
    machine coordinate is owned by ``stack_variable_coordinates``. The frame
    delta is used only for an otherwise-unbound address anchor, never as a
    global reinterpretation of legacy angr stack variables.
    """
    if not isinstance(node, structured_c.CUnaryOp) or node.op != "Reference":
        return None
    operand = node.operand
    if not isinstance(operand, structured_c.CVariable):
        return None
    variable = operand.variable
    if (
        not isinstance(variable, SimStackVariable)
        or variable.base != "bp"
        or not isinstance(variable.offset, int)
        or not isinstance(variable.size, int)
    ):
        return None
    registry = stack_variable_coordinate_registry_8616(codegen)
    if (
        registry.for_variable(variable) is not None
        or registry.for_entry_sp_range(variable.offset, variable.size) is not None
        or registry.containing_entry_sp_range(variable.offset, variable.size) is not None
    ):
        return None
    boundary = cast(_CodegenBoundary8616, codegen)
    try:
        frame = boundary._inertia_vex_ir_frame
    except AttributeError:
        return None
    if (
        not isinstance(frame, FrameAccessArtifact)
        or not frame.bp_coordinate.complete
        or frame.bp_coordinate.status is not FrameCoordinateStatus8616.PROVEN
        or not isinstance(frame.bp_coordinate.bp_entry_sp_delta, int)
    ):
        return None
    return variable.offset - frame.bp_coordinate.bp_entry_sp_delta


@cython.ccall
def absolute_machine_bp_offset_from_wrapped_anchor_8616(
    node: object,
    encoded_offset: cython.longlong,
    known_bp_offsets: object,
) -> int | None:
    """Return a wrapped direct BP displacement carried beside a frame anchor."""
    if not isinstance(node, structured_c.CUnaryOp) or node.op != "Reference":
        return None
    operand = node.operand
    variable = operand.variable if isinstance(operand, structured_c.CVariable) else None
    if not isinstance(variable, SimStackVariable) or variable.base != "bp":
        return None
    if not 0x8000 <= encoded_offset <= 0xFFFF:
        return None
    displacement = encoded_offset - 0x10000
    return displacement if displacement in known_bp_offsets else None


def consume_indexed_stack_frame_terms_8616(
    codegen: object,
    terms: object,
    *,
    segment_name: Callable[[object], str | None],
) -> object:
    """Remove one proven SS/BP-zero frame from an indexed linear address.

    A local C pointer already embodies its frame. Preserve index/lane terms,
    but refuse foreign segments and ambiguous or unproven frame anchors.
    Offset-only input remains owned by the caller's existing indexed proof.
    """
    projection: object
    index: object
    sign: object
    term: object
    segments = [(index, sign, segment_name(term)) for index, (sign, term) in builtins.iter(enumerate(terms))]
    segments = [entry for entry in iter(segments) if entry[2] is not None]
    if not segments:
        return terms
    if len(segments) != 1 or segments[0][1:] != (1, "ss"):
        return None
    anchors: list[cython.longlong] = []
    registry = stack_variable_coordinate_registry_8616(codegen)
    for index, (sign, term) in enumerate(terms):
        if not isinstance(term, structured_c.CUnaryOp) or term.op != "Reference":
            continue
        operand = term.operand
        if not isinstance(operand, structured_c.CVariable) or not isinstance(operand.variable, SimStackVariable):
            continue
        projection = registry.for_variable(operand.variable)
        offset = (
            projection.bp_offset if projection is not None
            else machine_bp_offset_for_entry_sp_anchor_8616(codegen, term)
        )
        if sign != 1 or offset != 0:
            return None
        anchors.append(index)
    if len(anchors) != 1:
        return None
    consumed = {segments[0][0], anchors[0]}
    return tuple(term for index, term in builtins.iter(enumerate(terms)) if index not in consumed)


__all__ = [
    "absolute_machine_bp_offset_from_wrapped_anchor_8616",
    "consume_indexed_stack_frame_terms_8616",
    "machine_bp_offset_for_entry_sp_anchor_8616",
    "machine_bp_offset_for_native_anchor_8616",
    "native_entry_sp_offset_for_anchor_8616",
    "record_native_stack_anchor_reference_8616",
]
