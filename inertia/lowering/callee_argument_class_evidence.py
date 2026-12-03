# cython: language_level=3, infer_types=True
"""Aggregate caller-proven pointer classes for one callee's arguments.

Layer: Types/Lowering.
Responsibility: join the address-of-frame evidence of every direct caller's
PUSH for one callee argument slot and publish typed pointer classes keyed by
the callee's BP argument offsets. A slot is a pointer only when every
summarized call site pushes one address into it; this module infers no pointee
type, does not read the callee body and does not mutate codegen.
Consumes typed callsite summaries of the closed callee callsite census.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
from dataclasses import field
from enum import StrEnum

import cython

from inertia.semantics.callsite_summary import CallsitePushSourceKind8616, CallsiteSummary8616

from .argument_frame_base import proven_first_argument_machine_bp_offset_at_8616
from .callee_argument_count_evidence import (
    CalleeArgumentCountEvidence8616,
    collect_callee_argument_count_evidence_8616,
)

__all__ = [
    "CalleeArgumentClassEvidence8616",
    "CalleeArgumentClassVerdict8616",
    "collect_callee_argument_class_evidence_8616",
]

_ADDRESS_SOURCE_KINDS_8616 = frozenset(
    {
        CallsitePushSourceKind8616.BP_ADDRESS.value,
        CallsitePushSourceKind8616.BP_INDEX_ADDRESS.value,
    }
)


class CalleeArgumentClassVerdict8616(StrEnum):
    """Typed outcome of joining every caller's address evidence."""

    UNKNOWN = "unknown"
    CONSISTENT = "consistent"
    CONFLICT = "conflict"


@dataclasses.dataclass(frozen=True, )
class CalleeArgumentClassEvidence8616:
    """Caller-proven pointer classes of one callee's arguments, by BP offset.

    ``raw_fact_count`` counts every (call site, argument) pair the closed
    census examined, ``normalized_fact_count`` the slots that receive an
    address at least once, and ``classified_fact_count`` the slots that
    receive one at every site; the difference is ``failure_count``. A slot
    that never receives an address makes no claim: a pushed register or
    immediate may still carry a pointer.
    """

    target_addr: cython.longlong
    verdict: CalleeArgumentClassVerdict8616
    argument_count: int | None = None
    pointer_stack_offsets: tuple[cython.longlong, ...] = ()
    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    count_evidence: CalleeArgumentCountEvidence8616 | None = field(default=None, compare=False)

    def validate(self) -> None:
        """Reject malformed counters or non-canonical pointer coordinates."""
        counters = (
            self.raw_fact_count,
            self.normalized_fact_count,
            self.classified_fact_count,
            self.materialized_count,
            self.failure_count,
        )
        if self.target_addr < 0 or any(count < 0 for count in iter(counters)):
            raise ValueError("callee argument class evidence has negative coordinates")
        if not (
            self.raw_fact_count >= self.normalized_fact_count >= self.classified_fact_count
        ):
            raise ValueError("callee argument class evidence counters are not monotonic")
        if operator.ne(self.normalized_fact_count, self.classified_fact_count + self.failure_count):
            raise ValueError("callee argument class evidence slots do not close")
        if (
            operator.ne(self.classified_fact_count, len(self.pointer_stack_offsets))
            or operator.ne(self.materialized_count, self.classified_fact_count)
        ):
            raise ValueError("callee argument class evidence pointer slots are not materialized")
        if operator.ne(
            self.pointer_stack_offsets,
            tuple(sorted(set(self.pointer_stack_offsets))),
        ):
            raise ValueError("callee argument class pointer offsets are not canonical")
        if any(offset < 4 for offset in iter(self.pointer_stack_offsets)):
            raise ValueError("callee argument class pointer offset precedes the first argument")

    @property
    def closes_census(self) -> cython.bint:
        """Return whether every caller proved one class for every examined slot."""
        try:
            self.validate()
        except ValueError:
            return False
        return bool(
            self.verdict is CalleeArgumentClassVerdict8616.CONSISTENT
            and self.raw_fact_count > 0
        )


@cython.ccall
def _is_address_source_8616(source: object) -> cython.bint:
    """Return whether one PUSH source is the address of a caller frame slot."""
    return bool(
        isinstance(source, tuple)
        and source
        and source[0] in _ADDRESS_SOURCE_KINDS_8616
    )


@cython.ccall
def _site_sources_in_source_order_8616(summary: CallsiteSummary8616, argument_count: cython.longlong) -> object:
    """Return one site's PUSH sources in argument order, or ``None`` when incomplete.

    PUSH order is opposite to argument order. A site whose source list does
    not cover its arguments exactly proves nothing for any slot.
    """
    sources = summary.push_arg_sources
    if not sources or operator.ne(len(sources), argument_count):
        return None
    return tuple(reversed(sources))


@cython.ccall
def _site_facts_in_source_order_8616(
    summary: CallsiteSummary8616,
    argument_count: cython.longlong,
) -> object:
    """Return one site's (PUSH sources, widths) in argument order, or ``None``.

    PUSH order is opposite to argument order. A site whose source or width
    list does not cover its arguments exactly proves nothing for any slot.
    """
    sources = summary.push_arg_sources
    widths = summary.arg_widths
    if (
        not sources
        or not widths
        or operator.ne(len(sources), argument_count)
        or operator.ne(len(widths), argument_count)
    ):
        return None
    return tuple(reversed(sources)), tuple(reversed(widths))


@cython.ccall
def _unknown_8616(
    target_addr: cython.longlong,
    argument_count: object,
    count_evidence: CalleeArgumentCountEvidence8616,
) -> CalleeArgumentClassEvidence8616:
    """Return the no-claim verdict over one retained caller census."""
    return CalleeArgumentClassEvidence8616(
        target_addr=target_addr,
        verdict=CalleeArgumentClassVerdict8616.UNKNOWN,
        argument_count=argument_count if isinstance(argument_count, int) else None,
        count_evidence=count_evidence,
    )


@cython.ccall
def _argument_slot_offsets_8616(
    project: object,
    target_addr: cython.longlong,
    widths_in_source_order: object,
) -> object:
    """Return each argument's BP offset from the proven frame base and site widths."""
    first_argument_offset = proven_first_argument_machine_bp_offset_at_8616(project, target_addr)
    offsets: list[cython.longlong] = []
    offset = first_argument_offset
    for width in builtins.iter(widths_in_source_order):
        offsets.append(offset)
        offset += width
    return tuple(offsets)


def collect_callee_argument_class_evidence_8616(
    project: object,
    target_addr: cython.longlong,
) -> CalleeArgumentClassEvidence8616:
    """Join every direct caller's address-of evidence into pointer classes by BP offset."""
    count_evidence = collect_callee_argument_count_evidence_8616(project, target_addr)
    argument_count = count_evidence.argument_count
    if not count_evidence.closes_census or not isinstance(argument_count, int):
        return _unknown_8616(target_addr, argument_count, count_evidence)
    summaries = tuple(count_evidence.callsite_summaries)
    facts_by_site = tuple(
        _site_facts_in_source_order_8616(summary, argument_count)
        for summary in builtins.iter(summaries)
    )
    if not summaries or any(facts is None for facts in builtins.iter(facts_by_site)):
        return _unknown_8616(target_addr, argument_count, count_evidence)
    widths = facts_by_site[0][1]
    if any(operator.ne(facts[1], widths) for facts in builtins.iter(facts_by_site)):
        return _unknown_8616(target_addr, argument_count, count_evidence)
    sources_by_site = tuple(facts[0] for facts in builtins.iter(facts_by_site))
    address_sites_by_slot = tuple(
        sum(1 for sources in builtins.iter(sources_by_site) if _is_address_source_8616(sources[index]))
        for index in builtins.range(argument_count)
    )
    pointer_slots = tuple(
        index
        for index, address_sites in builtins.enumerate(address_sites_by_slot)
        if operator.eq(address_sites, len(summaries))
    )
    partial_slots = tuple(
        address_sites
        for address_sites in builtins.iter(address_sites_by_slot)
        if 0 < address_sites < len(summaries)
    )
    slot_offsets = _argument_slot_offsets_8616(project, target_addr, widths)
    result = CalleeArgumentClassEvidence8616(
        target_addr=target_addr,
        verdict=(
            CalleeArgumentClassVerdict8616.CONFLICT
            if partial_slots
            else CalleeArgumentClassVerdict8616.CONSISTENT
        ),
        argument_count=argument_count,
        pointer_stack_offsets=tuple(
            slot_offsets[index] for index in builtins.iter(pointer_slots)
        ),
        raw_fact_count=len(summaries) * argument_count,
        normalized_fact_count=len(pointer_slots) + len(partial_slots),
        classified_fact_count=len(pointer_slots),
        materialized_count=len(pointer_slots),
        failure_count=len(partial_slots),
        count_evidence=count_evidence,
    )
    result.validate()
    return result
