# cython: language_level=3, infer_types=True
"""Give a call-addressed frame object the byte extent its callees reach.

Layer: Types/Lowering.
Responsibility: join each direct call's proven BP-address argument with the
callee's Semantics-owned pointer-argument access spans, and make every caller
frame slot inside the reached extent one packed struct object: the addressed
slot's variable takes the object type and the interior slots become its fields.
An address whose reached extent is not proven leaves the frame unchanged and
records a typed refusal. Object identity and field offsets are decided here
from machine-BP coordinates; no callee is identified by name, source text, or
rendered C, and this module does not infer bounds or render C.

The materialized objects are published as the callee's input, never as a
call-output definition: a store into the object before its call is live.
``frame_object_fact_for_range_8616`` and ``stack_range_inside_frame_object_8616``
let scalar-only consumers recognize the member ranges they must not resolve or
create scalars for, and ``call_addressed_frame_objects_materialized_8616``
tells a consumer whether the function carries such an object at all.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import builtins
import dataclasses
import functools
import logging
import os
import typing
from enum import StrEnum
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimStackVariable

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616, _replace_c_children_8616
from inertia.lowering.call_output_stack_objects import (
    CallOutputStackObjectFact8616,
    _nonoverlapping_fields_8616,
    _prepare_object_type_8616,
    _replace_stack_fields_8616,
    _struct_type_for_fact_8616,
    prune_stack_object_carriers_8616,
)
from inertia.lowering.stack_variable_coordinates import (
    drop_stack_coordinate_projections_8616,
    machine_bp_offset_for_stack_variable_8616,
)
from inertia.semantics.callsite_summary import CallsitePushSourceKind8616
from inertia.semantics.pointer_parameter_access_spans import (
    PointerParameterAccessSpanEvidence8616,
    PointerParameterAccessSpanFailure8616,
    PointerParameterStoreEvidence8616,
    collect_pointer_parameter_access_spans_8616,
    collect_pointer_parameter_stores_8616,
    pointer_parameter_access_spans_by_offset_8616,
    pointer_parameter_store_slots_8616,
)

__all__ = [
    "CallAddressedFrameObjectFailure8616",
    "CallAddressedFrameObjectRefusal8616",
    "CallAddressedFrameObjectStats8616",
    "CalleeWrittenFrameRange8616",
    "call_addressed_frame_objects_materialized_8616",
    "callee_pointer_access_spans_8616",
    "callee_pointer_stores_8616",
    "frame_object_fact_for_range_8616",
    "lower_call_addressed_frame_objects_8616",
    "stack_range_inside_frame_object_8616",
]

#: The callee's BP displacement of the first near-call argument word.
_FIRST_ARGUMENT_OFFSET_8616: cython.longlong = 4
#: The machine-BP offset where the saved frame pointer begins; a conservative
#: callee-written extent stops before it.
_FRAME_BOUNDARY_OFFSET_8616: cython.longlong = 0
_WORD_BYTES_8616: cython.longlong = 2

#: One caller frame slot: machine-BP offset, byte size, its variable and its node.
_Member8616 = typing.TypeAliasType(  # noqa: UP040 - PEP 695 `type` is not compilable by Cython
    "_Member8616", tuple[int, int, SimStackVariable, object]
)


class CallAddressedFrameObjectFailure8616(StrEnum):
    """Stable reasons an addressed frame keeps its separate slots."""

    CALL_TARGET_UNPROVEN = "call_target_unproven"
    ARGUMENT_SOURCES_INCOMPLETE = "argument_sources_incomplete"
    CALLEE_EXTENT_UNPROVEN = "callee_extent_unproven"
    ARGUMENT_OBJECT = "argument_object"
    OBJECT_BELOW_ADDRESS = "object_below_address"
    BASE_SLOT_UNAVAILABLE = "base_slot_unavailable"
    BASE_SLOT_AMBIGUOUS = "base_slot_ambiguous"
    SLOT_STRADDLES_OBJECT = "slot_straddles_object"


@dataclasses.dataclass(frozen=True, )
class CalleeWrittenFrameRange8616:
    """One caller frame byte range a call may write through a BP-address argument.

    ``base_offset`` is the machine-BP offset of the addressed byte and
    ``boundary_offset`` its exclusive end: the callee's proven extent, or the
    frame pointer (``0``) when the callee stores through that argument word at
    no bounded extent. A range is what a call may define, never what it kills:
    it answers "may the callee have written this byte", nothing more.
    """

    callsite_addr: cython.longlong
    callee_addr: cython.longlong
    base_offset: cython.longlong
    boundary_offset: cython.longlong
    extent_proven: cython.bint


@dataclasses.dataclass(frozen=True, )
class CallAddressedFrameObjectRefusal8616:
    """One typed refusal to merge an addressed frame's slots."""

    callsite_addr: cython.longlong
    callee_addr: cython.longlong | None
    base_offset: cython.longlong | None
    failure: CallAddressedFrameObjectFailure8616
    cause: PointerParameterAccessSpanFailure8616 | None = None


@dataclasses.dataclass(frozen=True, )
class CallAddressedFrameObjectStats8616:
    """Closed evidence accounting for one caller's addressed frame objects."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0

    def merged(self, other: CallAddressedFrameObjectStats8616) -> CallAddressedFrameObjectStats8616:
        """Return component-wise accumulated evidence counts."""
        return CallAddressedFrameObjectStats8616(
            raw_fact_count=self.raw_fact_count + other.raw_fact_count,
            normalized_fact_count=self.normalized_fact_count + other.normalized_fact_count,
            classified_fact_count=self.classified_fact_count + other.classified_fact_count,
            materialized_count=self.materialized_count + other.materialized_count,
            failure_count=self.failure_count + other.failure_count,
        )


class _FrameObjectCodegen8616(Protocol):
    """Dynamic codegen fields consumed and produced by this lowering pass."""

    cfunc: object
    project: object
    _inertia_callsite_summaries: object
    _inertia_call_addressed_frame_object_facts_8616: object
    _inertia_call_addressed_frame_object_stats_8616: CallAddressedFrameObjectStats8616
    _inertia_call_addressed_frame_object_refusals_8616: tuple[CallAddressedFrameObjectRefusal8616, ...]
    _inertia_callee_written_frame_ranges_8616: tuple[CalleeWrittenFrameRange8616, ...]
    _inertia_callee_written_frame_range_stats_8616: CallAddressedFrameObjectStats8616


class _SpanRegistryProject8616(Protocol):
    """Project-level registries of callee extents and callee stores, keyed by callee address."""

    _inertia_pointer_parameter_access_spans_8616: dict
    _inertia_pointer_parameter_stores_8616: dict


def callee_pointer_access_spans_8616(
    project: object, callee_addr: cython.longlong,
) -> PointerParameterAccessSpanEvidence8616:
    """Return one callee's pointer-argument access spans, computed once per project."""
    boundary = cast(_SpanRegistryProject8616, project)
    try:
        registry = boundary._inertia_pointer_parameter_access_spans_8616
    except AttributeError:
        registry = {}
        boundary._inertia_pointer_parameter_access_spans_8616 = registry
    if not isinstance(registry, dict):
        raise TypeError("pointer-parameter access span registry must be a dict")
    evidence = registry.get(callee_addr)
    if evidence is None:
        evidence = collect_pointer_parameter_access_spans_8616(project, callee_addr)
        registry[callee_addr] = evidence
    return evidence


def callee_pointer_stores_8616(
    project: object, callee_addr: cython.longlong,
) -> PointerParameterStoreEvidence8616:
    """Return one callee's pointer-argument store evidence, computed once per project."""
    boundary = cast(_SpanRegistryProject8616, project)
    try:
        registry = boundary._inertia_pointer_parameter_stores_8616
    except AttributeError:
        registry = {}
        boundary._inertia_pointer_parameter_stores_8616 = registry
    if not isinstance(registry, dict):
        raise TypeError("pointer-parameter store registry must be a dict")
    evidence = registry.get(callee_addr)
    if evidence is None:
        evidence = collect_pointer_parameter_stores_8616(project, callee_addr)
        registry[callee_addr] = evidence
    return evidence


def _written_range_argument_8616(
    summary: object, index: int, offset: cython.longlong, target: cython.longlong,
    spans: PointerParameterAccessSpanEvidence8616, stores: PointerParameterStoreEvidence8616,
) -> CalleeWrittenFrameRange8616 | None:
    """Return the frame range one BP-address argument lets its callee write, or ``None``.

    ``None`` means the callee's store evidence is unproven or it stores through
    neither this argument's word — named exactly — nor, unnamed, any word. An
    extent is bounded only by a complete span with a store; otherwise the range
    runs from the addressed byte to the frame pointer.
    """
    store_slots = pointer_parameter_store_slots_8616(stores)
    if store_slots is None:
        return None
    slot = _FIRST_ARGUMENT_OFFSET_8616 + _WORD_BYTES_8616 * (summary.arg_count - 1 - index)
    if slot not in store_slots and None not in store_slots:
        return None
    by_offset = pointer_parameter_access_spans_by_offset_8616(spans)
    span = None if by_offset is None else by_offset.get(slot)
    if span is not None and span.stores > 0:
        return CalleeWrittenFrameRange8616(
            summary.callsite_addr, target, offset + span.start, offset + span.end, True,
        )
    return CalleeWrittenFrameRange8616(summary.callsite_addr, target, offset, 0, False)


def _callee_written_ranges_8616(
    codegen: object, project: object, summary_map: object,
) -> tuple[tuple[CalleeWrittenFrameRange8616, ...], int, int, int, int]:
    """Return the frame ranges calls may write through BP-address arguments and the fact counts.

    ``raw`` counts BP-address arguments, ``normalized`` those whose callee's store
    evidence closed (a callee that stores through no word closes too),
    ``materialized`` the ranges kept, ``failure`` the arguments with unproven evidence.
    """
    ranges: dict[tuple, CalleeWrittenFrameRange8616] = {}
    raw = 0
    normalized = 0
    failure = 0
    written: object
    for node in _iter_c_nodes_deep_8616(codegen.cfunc.statements):
        if not isinstance(node, structured_c.CFunctionCall):
            continue
        summary = summary_map.get(id(node))
        if summary is None:
            continue
        target = summary.target_addr
        sources = summary.push_arg_sources
        if (
            not isinstance(target, int) or isinstance(target, bool)
            or not isinstance(sources, (tuple, list))
            or not isinstance(summary.arg_count, int) or len(sources) != summary.arg_count
        ):
            continue
        spans = callee_pointer_access_spans_8616(project, target)
        stores = callee_pointer_stores_8616(project, target)
        for index, source in enumerate(sources):
            offset = _address_argument_offset_8616(source)
            if offset is None or offset >= 0:
                continue
            raw += 1
            if pointer_parameter_store_slots_8616(stores) is None:
                failure += 1
                continue
            normalized += 1
            written = _written_range_argument_8616(summary, index, offset, target, spans, stores)
            if written is not None:
                ranges[(written.callsite_addr, written.base_offset, written.boundary_offset)] = written
    kept = tuple(ranges[key] for key in sorted(ranges))
    return kept, raw, normalized, len(kept), failure


@cython.ccall
def _address_argument_offset_8616(source: object) -> cython.longlong | None:
    """Return the machine-BP offset of one pushed BP-address argument source."""
    if (
        isinstance(source, tuple)
        and len(source) == 2
        and source[0] == CallsitePushSourceKind8616.BP_ADDRESS.value
        and isinstance(source[1], int)
        and not isinstance(source[1], bool)
    ):
        return source[1]
    return None


@cython.ccall
def _replaced_node_8616(codegen: object, field_map: object, kept: object, node: object) -> object:
    """Replace stack variables inside one node with fields of their object, except kept nodes."""
    if id(node) in kept:
        return node
    return _replace_stack_fields_8616(node, codegen, field_map)[0]


def _object_address_nodes_8616(codegen: object, fact: CallOutputStackObjectFact8616) -> object:
    """Return the nodes that hand the object's own address to a callee.

    An argument that passes the frame range a callee reaches is the address of
    the whole object, not of its first member slot: the callee's parameter has
    the object's pointer type.
    """
    summary_map: object
    ids: set[cython.longlong] = set()
    boundary = cast(_FrameObjectCodegen8616, codegen)
    try:
        summary_map = boundary._inertia_callsite_summaries
    except AttributeError:
        return frozenset()
    for node in _iter_c_nodes_deep_8616(boundary.cfunc.statements):
        if not isinstance(node, structured_c.CFunctionCall):
            continue
        summary = summary_map.get(id(node))
        if summary is None:
            continue
        sources = summary.push_arg_sources
        if not isinstance(sources, (tuple, list)) or not any(
            _address_argument_offset_8616(source) == fact.base_offset
            for source in builtins.iter(sources)
        ):
            continue
        for argument in builtins.iter(node.args):
            if (
                isinstance(argument, structured_c.CUnaryOp)
                and argument.op in {"Reference", "AddressOf"}
                and isinstance(argument.operand, structured_c.CVariable)
                and argument.operand.variable is fact.base_variable
            ):
                ids.add(id(argument))
                ids.add(id(argument.operand))
    return frozenset(ids)


@cython.ccall
def _descends_into_fields_8616(parent: object, attribute: object) -> cython.bint:
    """Return whether a replacement descends into one node's children.

    A field expression's base is the object variable itself. Descending into
    it would wrap the base in a fresh field again and again.
    """
    del attribute
    return not isinstance(parent, (structured_c.CVariableField, structured_c.CStructField))


def _member_slots_8616(
    codegen: object, base_offset: cython.longlong, boundary_offset: cython.longlong,
) -> object:
    """Return the maximal frame slots inside ``[base_offset, boundary_offset)`` or a refusal.

    A slot contained in another slot's range is a narrower view of the same
    storage and is dropped. A slot that only partly overlaps the extent is not
    the object's alone and refuses it.
    """
    cfunc = codegen.cfunc
    members: dict[tuple[cython.longlong, cython.longlong], _Member8616] = {}
    for variable, cvar in cfunc.variables_in_use.items():
        if (
            not isinstance(variable, SimStackVariable)
            or variable.base != "bp"
            or not isinstance(variable.size, int)
            or not isinstance(cvar, structured_c.CVariable)
        ):
            continue
        machine = machine_bp_offset_for_stack_variable_8616(codegen, variable)
        if not isinstance(machine, int):
            continue
        end = machine + variable.size
        if machine >= boundary_offset or end <= base_offset:
            continue
        if machine < base_offset or end > boundary_offset:
            return CallAddressedFrameObjectFailure8616.SLOT_STRADDLES_OBJECT
        members.setdefault((machine, variable.size), (machine, variable.size, variable, cvar))
    ordered = tuple(members[key] for key in sorted(members))
    return tuple(
        member
        for member in ordered
        if not any(
            other[0] <= member[0]
            and member[0] + member[1] <= other[0] + other[1]
            and (other[0] < member[0] or other[1] > member[1])
            for other in ordered
        )
    )


def _frame_object_fact_8616(
    codegen: object,
    *,
    callsite_addr: cython.longlong,
    base_offset: cython.longlong,
    boundary_offset: cython.longlong,
) -> object:
    """Return the object fact for one addressed extent, ``None`` when nothing changes, or a refusal."""
    members = _member_slots_8616(codegen, base_offset, boundary_offset)
    if isinstance(members, CallAddressedFrameObjectFailure8616):
        return members
    bases = tuple(member for member in members if member[0] == base_offset)
    if not bases:
        return CallAddressedFrameObjectFailure8616.BASE_SLOT_UNAVAILABLE
    widest = max(member[1] for member in bases)
    candidates = tuple(member for member in bases if member[1] == widest)
    if len(candidates) != 1:
        return CallAddressedFrameObjectFailure8616.BASE_SLOT_AMBIGUOUS
    extent = boundary_offset - base_offset
    if len(members) == 1 and widest == extent:
        return None
    fields = _nonoverlapping_fields_8616(
        tuple((member[0], member[1]) for member in members), base_offset,
    )
    if not fields:
        return CallAddressedFrameObjectFailure8616.SLOT_STRADDLES_OBJECT
    base = candidates[0]
    return CallOutputStackObjectFact8616(
        callsite_addr=callsite_addr,
        base_offset=base_offset,
        boundary_offset=boundary_offset,
        base_variable=base[2],
        base_cvar=base[3],
        fields=fields,
    )


@cython.ccall
def call_addressed_frame_objects_materialized_8616(codegen: object) -> cython.bint:
    """Return whether Lowering materialized a call-addressed frame object on this codegen.

    Consumers that model stack slots as scalars alone, such as the legacy CLI
    rewrite loop, must not run over such a function: they would declare its
    member slots as scalars again.
    """
    try:
        stats = cast(_FrameObjectCodegen8616, codegen)._inertia_call_addressed_frame_object_stats_8616
    except AttributeError:
        return False
    return isinstance(stats, CallAddressedFrameObjectStats8616) and stats.materialized_count > 0


@cython.ccall
def stack_range_inside_frame_object_8616(
    codegen: object, offset: cython.longlong, width: cython.longlong,
) -> cython.bint:
    """Return whether a machine-BP byte range lies inside a materialized call-addressed frame object.

    The object's member ranges are reached through its fields: a consumer that
    models stack slots as scalars resolves, and creates, nothing for them.
    """
    return frame_object_fact_for_range_8616(codegen, offset, width) is not None


def _log_frame_object_state_8616(
    project: object, extents: object, refusals: object, raw: cython.longlong, normalized: cython.longlong,
    ranges: object, range_raw: cython.longlong, range_normalized: cython.longlong,
    range_failure: cython.longlong,
) -> None:
    """Print the pass's typed state when the debug flag is set."""
    evidence: list = []
    # Dynamic third-party angr boundary: the span registry is optional.
    registry = getattr(project, "_inertia_pointer_parameter_access_spans_8616", None)
    if isinstance(registry, dict):
        for addr in sorted(registry):
            value = registry[addr]
            evidence.append(
                (hex(addr), value.complete, tuple(value.spans or ())[:3], str(value.failure)[:90])
            )
    logging.getLogger(__name__).warning(
        "[frame-objects] extents=%d refusals=%r raw=%d normalized=%d | ranges=%r range_raw=%d range_norm=%d range_fail=%d spans=%r",
        len(extents), refusals, raw, normalized, ranges, range_raw, range_normalized, range_failure,
        evidence[:6],
    )



@cython.ccall
def frame_object_fact_for_range_8616(
    codegen: object, offset: cython.longlong, width: cython.longlong,
) -> CallOutputStackObjectFact8616 | None:
    """Return the materialized call-addressed frame object that holds a machine-BP byte range.

    The object's member ranges are reached through its fields: a consumer that
    models stack slots as scalars resolves, and creates, nothing for them.
    """
    fact: object
    if width <= 0:
        return None
    try:
        facts = cast(_FrameObjectCodegen8616, codegen)._inertia_call_addressed_frame_object_facts_8616
    except AttributeError:
        return None
    for fact in builtins.iter(facts):
        if fact.base_offset <= offset and offset + width <= fact.boundary_offset:
            return fact
    return None


def _fact_key_8616(fact: CallOutputStackObjectFact8616) -> tuple:
    """Return the identity two runs of this pass agree on."""
    return (fact.callsite_addr, fact.base_offset, fact.boundary_offset, fact.fields)


def _release_member_projections_8616(codegen: object, fact: CallOutputStackObjectFact8616) -> cython.longlong:
    """Drop the scalar projections of the member ranges the object now owns; return how many.

    A member's storage is the object's, the base slot's included: a scalar
    projection of one member range would keep answering for those bytes with
    a variable the C no longer declares, and would make the range look owned
    by two variables. The object's own projection spans the whole extent, so
    it is never a member range.
    """
    released: cython.longlong = 0
    for field in builtins.iter(fact.fields):
        released += drop_stack_coordinate_projections_8616(
            codegen, bp_offset=field.absolute_offset, size=field.width,
        )
    return released


def _materialize_frame_object_8616(codegen: object, fact: CallOutputStackObjectFact8616) -> cython.bint:
    """Type the base as the packed object and turn every member slot use into a field."""
    boundary = cast(_FrameObjectCodegen8616, codegen)
    struct_type = _struct_type_for_fact_8616(fact)
    _prepare_object_type_8616(codegen, fact, struct_type)
    _release_member_projections_8616(codegen, fact)
    base_variable = fact.base_variable
    extent = fact.boundary_offset - fact.base_offset
    if isinstance(base_variable.size, int) and base_variable.size < extent:
        base_variable.size = extent
    field_map = {field.absolute_offset: (fact, field, struct_type) for field in fact.fields}
    kept = _object_address_nodes_8616(codegen, fact)
    changed = _replace_c_children_8616(
        boundary.cfunc.statements, functools.partial(_replaced_node_8616, codegen, field_map, kept),
        should_process_child=_descends_into_fields_8616,
    )
    # Kept apart from the call-output facts: a frame object is an input to its
    # callee, and validation treats every call-output fact as the call defining
    # the object's bytes, which would make the stores before the call dead.
    try:
        previous = tuple(boundary._inertia_call_addressed_frame_object_facts_8616 or ())
    except AttributeError:
        previous = ()
    retained = tuple(item for item in previous if _fact_key_8616(item) != _fact_key_8616(fact))
    boundary._inertia_call_addressed_frame_object_facts_8616 = (*retained, fact)
    return changed


def _refused_extent_8616(
    refusals: list[CallAddressedFrameObjectRefusal8616], summary: object, target: object, offset: object,
    failure: CallAddressedFrameObjectFailure8616, cause: object = None,
) -> None:
    """Record one typed refusal for a callsite."""
    refusals.append(CallAddressedFrameObjectRefusal8616(summary.callsite_addr, target, offset, failure, cause))



def _next_addressed_base_8616(offset: cython.longlong, addressed_bases: tuple) -> cython.longlong:
    """Return the nearest addressed base strictly above one offset, else the frame boundary."""
    base: cython.longlong
    for base in addressed_bases:
        if base > offset:
            return base
    return _FRAME_BOUNDARY_OFFSET_8616


def _extent_argument_8616(
    refusals: list[CallAddressedFrameObjectRefusal8616], summary: object, index: int, source: object,
    evidence: PointerParameterAccessSpanEvidence8616, stores: PointerParameterStoreEvidence8616,
    addressed_bases: tuple,
) -> tuple[cython.longlong, cython.longlong] | None:
    """Return ``(base offset, end)`` for one pushed BP-address argument, or ``None`` when nothing is reached.

    When the callee's span walk failed but its store evidence closed and names
    this argument's word, the extent falls back conservatively: the callee may
    write from the addressed byte up to the next addressed base above it, or
    the frame pointer when none is above — never swallowing a slot another
    pushed address names as its own object base.
    """
    offset = _address_argument_offset_8616(source)
    if offset is None:
        return None
    target = summary.target_addr
    count = summary.arg_count
    slot = _FIRST_ARGUMENT_OFFSET_8616 + _WORD_BYTES_8616 * (count - 1 - index)
    by_offset = pointer_parameter_access_spans_by_offset_8616(evidence)
    if by_offset is None:
        store_slots = pointer_parameter_store_slots_8616(stores)
        if store_slots is not None and (slot in store_slots or None in store_slots):
            return offset, _next_addressed_base_8616(offset, addressed_bases)
        _refused_extent_8616(
            refusals, summary, target, offset, CallAddressedFrameObjectFailure8616.CALLEE_EXTENT_UNPROVEN,
            evidence.failure,
        )
        return None
    span = by_offset.get(slot)
    if span is None:
        return None
    if offset >= 0:
        _refused_extent_8616(refusals, summary, target, offset, CallAddressedFrameObjectFailure8616.ARGUMENT_OBJECT)
        return None
    if span.start != 0:
        _refused_extent_8616(refusals, summary, target, offset, CallAddressedFrameObjectFailure8616.OBJECT_BELOW_ADDRESS)
        return None
    return offset, offset + span.end



def _all_addressed_bases_8616(summary_map: object) -> tuple:
    """Return every negative machine-BP base any callsite pushes an address of, ascending."""
    bases: set = set()
    source: object
    for summary in builtins.iter(summary_map.values()):
        sources = getattr(summary, "push_arg_sources", None)
        if not isinstance(sources, (tuple, list)):
            continue
        for source in builtins.iter(sources):
            offset = _address_argument_offset_8616(source)
            if isinstance(offset, int) and offset < 0:
                bases.add(offset)
    return tuple(sorted(bases))


def _addressed_extents_8616(
    codegen: object, project: object, summary_map: object,
) -> tuple[dict[cython.longlong, list], list[CallAddressedFrameObjectRefusal8616], int, int]:
    """Return the reached extent per addressed base slot, the refusals, and the fact counts."""
    extents: dict[cython.longlong, list] = {}
    refusals: list[CallAddressedFrameObjectRefusal8616] = []
    raw = 0
    normalized = 0
    addressed_bases = _all_addressed_bases_8616(summary_map)
    for node in _iter_c_nodes_deep_8616(codegen.cfunc.statements):
        if not isinstance(node, structured_c.CFunctionCall):
            continue
        summary = summary_map.get(id(node))
        if summary is None:
            continue
        raw += 1
        target = summary.target_addr
        sources = summary.push_arg_sources
        if not isinstance(target, int) or isinstance(target, bool):
            _refused_extent_8616(refusals, summary, None, None, CallAddressedFrameObjectFailure8616.CALL_TARGET_UNPROVEN)
            continue
        if not isinstance(sources, (tuple, list)) or not isinstance(summary.arg_count, int) or len(sources) != summary.arg_count:
            _refused_extent_8616(
                refusals, summary, target, None, CallAddressedFrameObjectFailure8616.ARGUMENT_SOURCES_INCOMPLETE,
            )
            continue
        evidence = callee_pointer_access_spans_8616(project, target)
        stores = callee_pointer_stores_8616(project, target)
        for index, source in enumerate(sources):
            if _address_argument_offset_8616(source) is None:
                continue
            normalized += 1
            reached = _extent_argument_8616(
                refusals, summary, index, source, evidence, stores, addressed_bases,
            )
            if reached is None:
                continue
            offset, end = reached
            previous = extents.get(offset)
            if previous is None or end > previous[0]:
                extents[offset] = [end, summary.callsite_addr, target]
    return extents, refusals, raw, normalized


def _materialize_extents_8616(
    codegen: object, extents: dict[cython.longlong, list], refusals: list[CallAddressedFrameObjectRefusal8616],
) -> tuple[cython.bint, int]:
    """Turn every reached extent into one object; return whether the function changed and how many."""
    materialized = 0
    changed = False
    for base_offset in sorted(extents):
        end, callsite_addr, target = extents[base_offset]
        fact = _frame_object_fact_8616(
            codegen, callsite_addr=callsite_addr, base_offset=base_offset, boundary_offset=end,
        )
        if fact is None:
            continue
        if isinstance(fact, CallAddressedFrameObjectFailure8616):
            refusals.append(CallAddressedFrameObjectRefusal8616(callsite_addr, target, base_offset, fact))
            continue
        changed = _materialize_frame_object_8616(codegen, fact) or changed
        materialized += 1
    if materialized:
        facts = cast(_FrameObjectCodegen8616, codegen)._inertia_call_addressed_frame_object_facts_8616
        changed = bool(prune_stack_object_carriers_8616(codegen, facts)) or changed
    return changed, materialized


def _publish_stats_8616(
    codegen: object, extents: dict[cython.longlong, list], refusals: list[CallAddressedFrameObjectRefusal8616],
    raw: int, normalized: int, materialized: int,
) -> None:
    """Accumulate this pass's evidence and refusals on the codegen."""
    boundary = cast(_FrameObjectCodegen8616, codegen)
    stats = CallAddressedFrameObjectStats8616(
        raw_fact_count=raw,
        normalized_fact_count=normalized,
        classified_fact_count=len(extents),
        materialized_count=materialized,
        failure_count=len(refusals),
    )
    try:
        previous_stats = boundary._inertia_call_addressed_frame_object_stats_8616
    except AttributeError:
        previous_stats = CallAddressedFrameObjectStats8616()
    boundary._inertia_call_addressed_frame_object_stats_8616 = previous_stats.merged(stats)
    try:
        previous_refusals = boundary._inertia_call_addressed_frame_object_refusals_8616
    except AttributeError:
        previous_refusals = ()
    boundary._inertia_call_addressed_frame_object_refusals_8616 = tuple(
        dict.fromkeys(tuple(previous_refusals) + tuple(refusals))
    )


def lower_call_addressed_frame_objects_8616(codegen: object) -> cython.bint:
    """Merge the frame slots each direct callee reaches through a BP-address argument.

    Return whether the function changed. A refusal is recorded on the codegen
    with its typed cause and the frame keeps its separate slots.
    """
    boundary = cast(_FrameObjectCodegen8616, codegen)
    cfunc = boundary.cfunc
    project = boundary.project
    if cfunc is None or project is None:
        return False
    try:
        summary_map = boundary._inertia_callsite_summaries
    except AttributeError:
        summary_map = {}
    if not summary_map:
        return False
    extents, refusals, raw, normalized = _addressed_extents_8616(codegen, project, summary_map)
    changed, materialized = _materialize_extents_8616(codegen, extents, refusals)
    _publish_stats_8616(codegen, extents, refusals, raw, normalized, materialized)
    ranges, range_raw, range_normalized, range_materialized, range_failure = _callee_written_ranges_8616(
        codegen, project, summary_map)
    boundary._inertia_callee_written_frame_ranges_8616 = ranges
    boundary._inertia_callee_written_frame_range_stats_8616 = CallAddressedFrameObjectStats8616(
        raw_fact_count=range_raw,
        normalized_fact_count=range_normalized,
        classified_fact_count=range_normalized,
        materialized_count=range_materialized,
        failure_count=range_failure,
    )
    if os.environ.get("INERTIA_DEBUG_FRAME_OBJECTS"):
        _log_frame_object_state_8616(project, extents, refusals, raw, normalized, ranges, range_raw, range_normalized, range_failure)
    return changed
