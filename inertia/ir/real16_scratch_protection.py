# cython: language_level=3, infer_types=True
"""Layer: IR.
Responsibility: select equivalent temporary caller intervals at a protection query.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""
from __future__ import annotations

import dataclasses
import operator
import time
import typing
from collections.abc import Callable, Iterable, Iterator, Mapping, Set
from enum import Enum
from itertools import chain
from typing import Protocol

import cython

from .real16_persistent_bytes8616 import PersistentBytes8616, canonical_known_root_8616

Budget = typing.TypeVar("Budget", bound="ScratchProtectionBudget8616")


@dataclasses.dataclass(frozen=True, )
class ScratchCallerRange8616:
    """Already-authenticated complete caller range, never fresh proof authority."""

    start: cython.longlong
    end: cython.longlong


class ScratchProtectionBudget8616(Protocol):
    """Existing scratch work/deadline owner; no independent budget or cache."""

    work_units: cython.longlong
    deadline: cython.double


class CallerIntervalSelectionStatus8616(Enum):
    """Separate exact selection, unknown metadata fallback and resource refusal."""

    ORIGINAL = "original"
    SELECTED = "selected"
    REFUSED = "refused"


@dataclasses.dataclass(frozen=True, )
class CallerIntervalSelection8616:
    """One temporary union input, with no lifetime beyond the current query.

    ``envelope`` is the half-open ``(low, high)`` bound over exactly the
    returned ``intervals``, accumulated during the already-charged selection
    walk. It is conservative evidence only: a byte range disjoint from it
    cannot overlap any selected interval, while an intersecting range still
    requires the ordinary exact union check. ``None`` whenever selection did
    not run to a complete exact result.
    """

    status: CallerIntervalSelectionStatus8616
    intervals: object = None
    envelope: object = None


@cython.ccall
def select_caller_intervals_8616(
    budget: Budget, spans: object, caller_range: ScratchCallerRange8616,
    charge: Callable[[Budget], cython.bint],
) -> CallerIntervalSelection8616:
    """Use the existing charged input walk to omit exact contained intervals.

    The complete range must itself be offered. Unknown metadata requires the
    original charged union walk; resource refusal never authorizes fallback.
    """
    envelope_low: object
    span: object
    budget.work_units += 1
    if time.monotonic() > budget.deadline or charge(budget):
        return CallerIntervalSelection8616(CallerIntervalSelectionStatus8616.REFUSED)
    if not _exact_range_8616(caller_range, spans):
        return CallerIntervalSelection8616(CallerIntervalSelectionStatus8616.ORIGINAL)
    start, end = caller_range.start, caller_range.end
    intervals: set[tuple[cython.longlong, cython.longlong]] = set()
    complete_present = False
    envelope_low = None
    envelope_high = 0
    for span in typing.cast(Iterable[tuple[int, int]], spans):
        budget.work_units += 1
        if time.monotonic() > budget.deadline or charge(budget):
            return CallerIntervalSelection8616(CallerIntervalSelectionStatus8616.REFUSED)
        if not _exact_span_8616(span):
            return CallerIntervalSelection8616(CallerIntervalSelectionStatus8616.ORIGINAL)
        base, size = span
        complete = base == start and operator.eq(size, end - start)
        complete_present = complete_present or complete
        if complete or not start <= base <= base + size <= end:
            intervals.add((base, base + size))
            envelope_low = base if envelope_low is None else min(envelope_low, base)
            envelope_high = max(envelope_high, base + size)
    if not complete_present:
        return CallerIntervalSelection8616(CallerIntervalSelectionStatus8616.ORIGINAL)
    return CallerIntervalSelection8616(
        CallerIntervalSelectionStatus8616.SELECTED, intervals,
        None if envelope_low is None else (envelope_low, envelope_high),
    )


@cython.ccall
def _exact_span_8616(span: object) -> cython.bint:
    """Read coordinates only from an exact owned tuple with positive size."""
    if type(span) is not tuple or len(span) != 2:
        return False
    return (type(span[0]) is int and type(span[1]) is int
            and span[0] >= 0 and span[1] > 0)


@cython.ccall
def _exact_range_8616(caller_range: ScratchCallerRange8616, spans: object) -> cython.bint:
    """Only exact coordinates and an owned set authorize interval selection."""
    if type(caller_range) is not ScratchCallerRange8616 or type(spans) not in (set, FetchedCodeSpans8616):
        return False
    return (type(caller_range.start) is int and type(caller_range.end) is int
            and 0 <= caller_range.start < caller_range.end)


@cython.ccall
def _written_key_envelope_8616(
    budget: Budget, keys: Iterable[cython.longlong], initial: tuple[int, int] | None,
    charge: Callable[[Budget], cython.bint],
) -> tuple[int, int] | None:
    """Extend bounds by charged exact-key inspection; unknown input yields no bound."""
    low: int | None
    address: object
    low, high = (None, 0) if initial is None else initial
    for address in keys:
        budget.work_units += 1
        if time.monotonic() > budget.deadline or charge(budget):
            return None
        if type(address) is not int:
            return None
        low = address if low is None else min(low, address)
        high = max(high, address + 1)
    return None if low is None else (low, high)


def written_address_envelope_8616(
    budget: Budget, known: Mapping[cython.longlong, cython.longlong], unknown: object, manifest_size: cython.longlong,
    charge: Callable[[Budget], cython.bint],
) -> tuple[int, int] | None:
    """Bound current writes without scanning a large canonical known-byte map.

    Small ordinary ledgers use a charged scan. Large canonical facades use
    their maintained root-bound envelope and scan only unknown bytes. Foreign
    iterators never authorize exclusion. None means no usable bound; the
    caller must check its original resource owner before taking a fallback.
    """
    if type(unknown) is not set or type(known) not in (dict, PersistentBytes8616):
        return None
    if type(known) is PersistentBytes8616 and not canonical_known_root_8616(known):
        return None
    count = len(known) + len(unknown)
    if count == 0:
        return None
    if count * 2 < manifest_size:
        return _written_key_envelope_8616(
            budget, chain(known, typing.cast(set[int], unknown)), None, charge,
        )
    if not isinstance(known, PersistentBytes8616) or (len(unknown) + 1) * 2 >= manifest_size:
        return None
    budget.work_units += 1
    if time.monotonic() > budget.deadline or charge(budget):
        return None
    envelope = known.address_envelope_8616()
    # A joined native root can lack cached bounds. Scan its exact keys
    # only when that costs less than one pass over the fetched spans.
    if envelope is None and count < manifest_size:
        return _written_key_envelope_8616(
            budget, chain(known, typing.cast(set[int], unknown)), None, charge,
        )
    if type(envelope) is not tuple or len(envelope) != 2:
        return None
    low, high = envelope
    if type(low) is not int or type(high) is not int:
        return None
    return _written_key_envelope_8616(budget, typing.cast(set[int], unknown), (low, high), charge)


class FetchedCodeSpans8616(Set[tuple[int, int]]):
    """Grow a private code manifest and its conservative bounds in one pass."""

    def __init__(self, spans: Iterable[tuple[int, int]] = ()) -> None:
        """Index the caller spans supplied at census entry."""
        self._spans: set[tuple[int, int]] = set()
        self._bounds: tuple[int, int] | None = None
        self._exact = True
        self.update(spans)

    def __len__(self) -> int:
        """Count distinct code spans."""
        return len(self._spans)

    def __iter__(self) -> Iterator[tuple[int, int]]:
        """Visit the original spans for exact checks."""
        return iter(self._spans)

    def __contains__(self, span: object) -> bool:
        """Check span membership without coercing extents."""
        return span in self._spans

    def update(self, spans: Iterable[tuple[int, int]]) -> None:
        """Admit every fetched span, including spans inherited by scratch paths."""
        for span in spans:
            self.add(span)

    def add(self, span: tuple[int, int]) -> None:
        """Widen on insertion and permanently decline advice for foreign values."""
        self._spans.add(span)
        if type(span) is not tuple or len(span) != 2:
            self._exact = False
            return
        start, extent = span
        if type(start) is not int or type(extent) is not int or extent <= 0:
            self._exact = False
            return
        end = start + extent
        bounds = self._bounds
        if bounds is None:
            self._bounds = (start, end)
        elif start < bounds[0] or end > bounds[1]:
            self._bounds = (min(start, bounds[0]), max(end, bounds[1]))

    def covered_by(self, span: tuple[int, int]) -> bool:
        """Prove every fetched byte lies inside one independently supplied span."""
        bounds = self._bounds
        return (self._exact and bounds is not None and _exact_span_8616(span)
                and span[0] <= bounds[0] and bounds[1] <= span[0] + span[1])

    def disjoint(self, writes: tuple[int, int]) -> bool:
        """Prove separation of half-open ranges or require exact membership."""
        bounds = self._bounds
        return (self._exact and bounds is not None
                and type(writes[0]) is int and type(writes[1]) is int
                and writes[0] < writes[1]
                and (writes[1] <= bounds[0] or bounds[1] <= writes[0]))
