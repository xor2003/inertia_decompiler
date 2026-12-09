"""Layer: IR.
Responsibility: derive bounded REP comparison effects from authoritative path bytes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from time import monotonic

from inertia.frontend.x86_16.frontend_repeated_compare8616 import RepeatedComparison8616

from .real16_initial_memory8616 import InvocationInitialMemory8616
from .real16_path_memory8616 import PathMemory8616, _path_byte_8616

# CF, PF, AF, ZF, SF and OF are the only FLAGS bits written by CMP.
COMPARISON_FLAGS_8616: int = 0x8d5


@dataclass(frozen=True, slots=True)
class RepeatedComparisonEffect8616:
    """Normal continuation after all consumed comparisons, with exact arithmetic flags."""

    count: int
    destination: int | None
    source: int | None
    flags: int | None
    iterations: int


class ComparisonFailure8616(Enum):
    """First reason the repeated comparison could not reach its continuation."""

    OPERAND_UNKNOWN = "operand_unknown"
    DESTINATION_INDEX_UNKNOWN = "destination_index_unknown"
    WORK_EXCEEDED = "work_exceeded"
    DEADLINE_EXCEEDED = "deadline_exceeded"


@dataclass(frozen=True, slots=True)
class RepeatedComparisonRefusal8616:
    """Consumed work before an unknown operand or an exhausted resource limit."""

    iterations: int
    failure: ComparisonFailure8616


def _read_operand(
    segment: int | None, offset: int, width: int, memory: PathMemory8616,
    initial: InvocationInitialMemory8616,
) -> int | None:
    """Read a little-endian operand only when its entire segment span is known."""
    if segment is None or not 0 <= segment <= 0xffff or not 0 <= offset <= 0x10000 - width:
        return None
    address = segment * 16 + offset
    if not 0 <= address <= 0x100000 - width:
        return None
    value = 0
    for index in range(width):
        byte = _path_byte_8616(address + index, memory, initial)
        if byte is None:
            return None
        value |= byte << (index * 8)
    return value


def _subtraction_flags(left: int, right: int, width: int) -> int:
    """Compute the six arithmetic flags for subtraction at the operand width."""
    mask = (1 << (8 * width)) - 1
    sign = (mask + 1) >> 1
    result = (left - right) & mask
    return (int(left < right) | (int((result & 0xff).bit_count() % 2 == 0) << 2)
            | ((left ^ right ^ result) & 0x10) | (int(result == 0) << 6)
            | (int(bool(result & sign)) << 7)
            | (int(bool((left ^ right) & (left ^ result) & sign)) << 11))


def repeated_comparison_effect_8616(
    instruction: RepeatedComparison8616, registers: Mapping[str, int],
    direction: bool | None, memory: PathMemory8616, initial: InvocationInitialMemory8616 | None,
    limit: int, deadline: float,
) -> RepeatedComparisonEffect8616 | RepeatedComparisonRefusal8616 | None:
    """Read only executed operands and retain incomplete work for resource accounting."""
    count = registers.get("cx")
    if count is None or not 0 <= count <= 0xffff:
        return None
    if count == 0:
        return RepeatedComparisonEffect8616(0, None, None, None, 0)
    di, si = registers.get("di"), registers.get("si") if instruction.uses_source else None
    if di is None:
        return RepeatedComparisonRefusal8616(0, ComparisonFailure8616.DESTINATION_INDEX_UNKNOWN)
    if direction is None or memory.tainted or initial is None:
        return None
    width = instruction.width
    if width not in (1, 2) or (instruction.uses_source and si is None):
        return None
    return _compare_operands(instruction, registers, memory, initial, direction, count, di, si, limit, deadline)


def _compare_operands(
    instruction: RepeatedComparison8616, registers: Mapping[str, int], memory: PathMemory8616,
    initial: InvocationInitialMemory8616, direction: bool, count: int, di: int,
    si: int | None, limit: int, deadline: float,
) -> RepeatedComparisonEffect8616 | RepeatedComparisonRefusal8616:
    """Compare one pair at a time and stop before reading past the native termination."""
    width = instruction.width
    step = -width if direction else width
    iterations = 0
    while count:
        if iterations >= limit:
            return RepeatedComparisonRefusal8616(iterations, ComparisonFailure8616.WORK_EXCEEDED)
        if iterations % 64 == 0 and monotonic() >= deadline:
            return RepeatedComparisonRefusal8616(iterations, ComparisonFailure8616.DEADLINE_EXCEEDED)
        right = _read_operand(registers.get("es"), di, width, memory, initial)
        left = (_read_operand(registers.get("ds"), si, width, memory, initial)
                if si is not None else registers.get("al" if width == 1 else "ax"))
        if left is None or right is None:
            return RepeatedComparisonRefusal8616(iterations + 1, ComparisonFailure8616.OPERAND_UNKNOWN)
        iterations += 1
        di = (di + step) & 0xffff
        if si is not None:
            si = (si + step) & 0xffff
        count -= 1
        if (left == right) != instruction.repeat_while_equal:
            break
    return RepeatedComparisonEffect8616(count, di, si, _subtraction_flags(left, right, width), iterations)
