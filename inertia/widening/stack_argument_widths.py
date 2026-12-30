# cython: language_level=3, infer_types=True
"""Prove logical wide stack arguments from typed word-operation facts.

Layer: Widening.
Responsibility: join adjacent BP word operands only when carry-linked arithmetic
or register-linked high-word comparison proves one logical parameter, in either
load order.
Consumes alias-proven storage identity and typed frontend instruction facts.
Do not join values from rendered text, cosmetic shape, postprocess, or CLI/reporting evidence.
"""

from __future__ import annotations

import builtins
import dataclasses
import itertools
import operator
from collections.abc import Iterable
from dataclasses import field, replace
from enum import Enum

import cython

__all__ = [
    "StackWordArithmeticFact8616",
    "StackWordRegisterRole8616",
    "WideStackArgumentWidthEvidence8616",
    "analyze_wide_stack_argument_widths_8616",
    "project_logical_stack_argument_widths_8616",
]


class StackWordRegisterRole8616(Enum):
    """Semantic ABI role of one instruction destination register."""

    OTHER = "other"
    AX_LOW_RETURN = "ax_low_return"
    DX_HIGH_RETURN = "dx_high_return"


@dataclasses.dataclass(frozen=True, )
class StackWordArithmeticFact8616:
    """Typed frontend fact for one instruction operating on a BP word."""

    mnemonic: str
    destination_register: int | None
    source_bp_offset: int | None
    compared_register: int | None = None
    destination_role: StackWordRegisterRole8616 = StackWordRegisterRole8616.OTHER


@dataclasses.dataclass(frozen=True, )
class WideStackArgumentWidthEvidence8616:
    """Closed evidence census for proven logical wide stack arguments."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_offsets: tuple[int, ...]
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    terminal_return_offsets: tuple[cython.longlong, ...] = ()

    @property
    def classified_fact_count(self) -> cython.longlong:
        """Return the number of distinct proven wide argument offsets."""
        return len(self.classified_offsets)

    @property
    def closes_classification(self) -> cython.bint:
        """Return whether every observed wide-value fact was classified."""
        return (
            self.raw_fact_count > 0
            and operator.eq(self.raw_fact_count, self.normalized_fact_count)
            and self.classified_fact_count > 0
            and self.failure_count == 0
        )

    def with_materialized_count(self, count: cython.longlong) -> WideStackArgumentWidthEvidence8616:
        """Return this evidence with its lowering materialization count."""
        return replace(self, materialized_count=count)


def project_logical_stack_argument_widths_8616(
    physical_push_widths: tuple[int, ...],
    wide_stack_offsets: tuple[int, ...],
) -> tuple[int, ...] | None:
    """Join physical pushes into source-order arguments at proven BP offsets.

    Physical widths arrive in execution push order. After reversing them, each
    slot maps contiguously from ``BP+4``. A Widening-owned four-byte offset may
    consume either one four-byte push or two adjacent word pushes. Any gap,
    overlap, unsupported width, or unconsumed proof is refused.
    """
    if not physical_push_widths or any(width not in {2, 4} for width in iter(physical_push_widths)):
        return None
    proven_offsets = tuple(sorted(set(wide_stack_offsets)))
    if (
        operator.ne(len(proven_offsets), len(wide_stack_offsets))
        or any(offset < 4 or offset % 2 for offset in iter(proven_offsets))
        or any(right < left + 4 for left, right in builtins.iter(itertools.pairwise(proven_offsets)))
    ):
        return None

    source_widths = tuple(reversed(physical_push_widths))
    logical_widths: list[cython.longlong] = []
    consumed_offsets: set[cython.longlong] = set()
    source_index = 0
    stack_offset = 4
    while source_index < len(source_widths):
        if stack_offset not in proven_offsets:
            width = source_widths[source_index]
            if any(stack_offset < wide_offset < stack_offset + width for wide_offset in iter(proven_offsets)):
                return None
            logical_widths.append(width)
            source_index += 1
            stack_offset += width
            continue

        grouped_width = 0
        while source_index < len(source_widths) and grouped_width < 4:
            grouped_width += source_widths[source_index]
            source_index += 1
        if grouped_width != 4:
            return None
        logical_widths.append(4)
        consumed_offsets.add(stack_offset)
        stack_offset += 4

    if operator.ne(consumed_offsets, set(proven_offsets)):
        return None
    return tuple(logical_widths)


@cython.dataclasses.dataclass
class _WidthEvidenceTally8616:
    """Accumulate the closed evidence counters for wide-argument widths."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    classified_offsets: set[int] = field(default_factory=set)
    terminal_return_offsets: set[int] = field(default_factory=set)


def _mov_return_pairs_8616(
    instructions: tuple[StackWordArithmeticFact8616, ...],
    tally: _WidthEvidenceTally8616,
    carry_mnemonic: dict[str, str],
) -> None:
    """Census adjacent mov pairs returning AX:DX from adjacent BP words in either load order."""
    high: object
    index: object
    low: object
    for index, (first, second) in enumerate(itertools.pairwise(instructions)):
        if first.mnemonic.lower() != "mov" or second.mnemonic.lower() != "mov":
            continue
        if (
            first.destination_role is StackWordRegisterRole8616.AX_LOW_RETURN
            and second.destination_role is StackWordRegisterRole8616.DX_HIGH_RETURN
        ):
            low, high = first, second
        elif (
            first.destination_role is StackWordRegisterRole8616.DX_HIGH_RETURN
            and second.destination_role is StackWordRegisterRole8616.AX_LOW_RETURN
        ):
            low, high = second, first
        else:
            continue
        # A complete four-instruction carry chain owns these movs as its seed,
        # not as a failed terminal AX:DX passthrough return.
        if _carry_chain_owns_pair_8616(instructions, index, low, high, carry_mnemonic):
            continue
        # A proven high-word compare owns the swapped loads of its two
        # operands (`mov ax,high; mov dx,low; cmp ax,…`): they are no return.
        if first.destination_role is StackWordRegisterRole8616.AX_LOW_RETURN and _high_compare_owns_pair_8616(
            instructions,
            index,
        ):
            continue
        tally.raw_fact_count += 1
        if low.source_bp_offset is None or high.source_bp_offset is None:
            tally.failure_count += 1
            continue
        tally.normalized_fact_count += 1
        later_return_write = any(
            fact.destination_role
            in {
                StackWordRegisterRole8616.AX_LOW_RETURN,
                StackWordRegisterRole8616.DX_HIGH_RETURN,
            }
            for fact in iter(instructions[index + 2 :])
        )
        if operator.ne(high.source_bp_offset, low.source_bp_offset + 2) or later_return_write:
            tally.failure_count += 1
            continue
        tally.classified_offsets.add(low.source_bp_offset)
        tally.terminal_return_offsets.add(low.source_bp_offset)


@cython.ccall
def _carry_chain_owns_pair_8616(
    instructions: tuple[StackWordArithmeticFact8616, ...],
    index: cython.longlong,
    low: StackWordArithmeticFact8616,
    high: StackWordArithmeticFact8616,
    carry_mnemonic: dict[str, str],
) -> cython.bint:
    """Identify only a fully matched mov/mov/add/adc or mov/mov/sub/sbb chain over the two movs."""
    if index + 4 > len(instructions):
        return False
    low_op, high_op = instructions[index + 2], instructions[index + 3]
    if (
        low.source_bp_offset is None
        or high.source_bp_offset is None
        or low_op.source_bp_offset is None
        or high_op.source_bp_offset is None
    ):
        return False
    if (
        operator.ne(carry_mnemonic.get(low_op.mnemonic.lower()), high_op.mnemonic.lower())
        or operator.ne(high.source_bp_offset, low.source_bp_offset + 2)
        or operator.ne(high_op.source_bp_offset, low_op.source_bp_offset + 2)
    ):
        return False
    return (
        low_op.destination_register is not None
        and high_op.destination_register is not None
        and operator.ne(low_op.destination_register, high_op.destination_register)
        and operator.eq(low.destination_register, low_op.destination_register)
        and operator.eq(high.destination_register, high_op.destination_register)
    )


@cython.ccall
def _carry_pairs_8616(
    instructions: tuple[StackWordArithmeticFact8616, ...],
    tally: _WidthEvidenceTally8616,
    carry_mnemonic: dict[str, str],
) -> None:
    """Census carry-linked arithmetic pairs and their seeding mov pair in either load order."""
    high: object
    index: object
    low: object
    ordered: tuple[StackWordArithmeticFact8616, StackWordArithmeticFact8616] | None
    for index, (low, high) in enumerate(itertools.pairwise(instructions)):
        if operator.ne(carry_mnemonic.get(low.mnemonic.lower()), high.mnemonic.lower()):
            continue
        tally.raw_fact_count += 1
        if low.source_bp_offset is None or high.source_bp_offset is None:
            tally.failure_count += 1
            continue
        tally.normalized_fact_count += 1
        if (
            operator.ne(high.source_bp_offset, low.source_bp_offset + 2)
            or low.destination_register is None
            or high.destination_register is None
            or operator.eq(low.destination_register, high.destination_register)
        ):
            tally.failure_count += 1
            continue
        tally.classified_offsets.add(low.source_bp_offset)
        if index < 2:
            continue
        seed_first, seed_second = tuple(instructions[index - 2 : index])
        if seed_first.mnemonic.lower() != "mov" or seed_second.mnemonic.lower() != "mov":
            continue
        tally.raw_fact_count += 1
        if seed_first.source_bp_offset is None or seed_second.source_bp_offset is None:
            tally.failure_count += 1
            continue
        tally.normalized_fact_count += 1
        ordered = _ordered_seed_pair_8616(seed_first, seed_second)
        if (
            ordered is None
            or operator.ne(ordered[0].destination_register, low.destination_register)
            or operator.ne(ordered[1].destination_register, high.destination_register)
        ):
            tally.failure_count += 1
            continue
        if isinstance(ordered[0].source_bp_offset, int):
            tally.classified_offsets.add(ordered[0].source_bp_offset)


@cython.ccall
def _seeded_high_compare_8616(
    seed_low: StackWordArithmeticFact8616,
    seed_high: StackWordArithmeticFact8616,
    high_compare: StackWordArithmeticFact8616,
    compared_low_offset: cython.longlong,
) -> cython.bint:
    """Prove a mov pair seeds a high-word compare on the adjacent word."""
    assert seed_low.source_bp_offset is not None
    return not (
        operator.ne(seed_high.source_bp_offset, seed_low.source_bp_offset + 2)
        or compared_low_offset < 4
        or seed_low.destination_register is None
        or seed_high.destination_register is None
        or operator.eq(seed_low.destination_register, seed_high.destination_register)
        or operator.ne(high_compare.compared_register, seed_high.destination_register)
    )


@cython.ccall
def _ordered_seed_pair_8616(
    first: StackWordArithmeticFact8616,
    second: StackWordArithmeticFact8616,
) -> tuple[StackWordArithmeticFact8616, StackWordArithmeticFact8616] | None:
    """Return the low and high movs over two adjacent BP words in either load order."""
    if first.source_bp_offset is None or second.source_bp_offset is None:
        return None
    if operator.eq(second.source_bp_offset, first.source_bp_offset + 2):
        return first, second
    if operator.eq(first.source_bp_offset, second.source_bp_offset + 2):
        return second, first
    return None


@cython.ccall
def _high_compare_owns_pair_8616(
    instructions: tuple[StackWordArithmeticFact8616, ...],
    index: cython.longlong,
) -> cython.bint:
    """Return whether a proven high-word compare starts with the two movs at ``index``."""
    high_compare: object
    ordered: object
    if index + 3 > len(instructions):
        return False
    high_compare = instructions[index + 2]
    if high_compare.source_bp_offset is None:
        return False
    ordered = _ordered_seed_pair_8616(instructions[index], instructions[index + 1])
    return ordered is not None and _seeded_high_compare_8616(
        ordered[0],
        ordered[1],
        high_compare,
        high_compare.source_bp_offset - 2,
    )


@cython.ccall
def _cmp_seed_triples_8616(
    instructions: tuple[StackWordArithmeticFact8616, ...],
    tally: _WidthEvidenceTally8616,
) -> None:
    """Census mov/mov/cmp triples proving a wide logical argument in either load order."""
    high_compare: object
    ordered: tuple[StackWordArithmeticFact8616, StackWordArithmeticFact8616] | None
    second: object
    first: object
    for first, second, high_compare in zip(
        instructions,
        instructions[1:],
        instructions[2:],
        strict=False,
    ):
        if (
            first.mnemonic.lower() != "mov"
            or second.mnemonic.lower() != "mov"
            or high_compare.mnemonic.lower() != "cmp"
        ):
            continue
        tally.raw_fact_count += 1
        if first.source_bp_offset is None or second.source_bp_offset is None or high_compare.source_bp_offset is None:
            tally.failure_count += 1
            continue
        tally.normalized_fact_count += 1
        compared_low_offset = high_compare.source_bp_offset - 2
        ordered = _ordered_seed_pair_8616(first, second)
        if ordered is None or not _seeded_high_compare_8616(
            ordered[0],
            ordered[1],
            high_compare,
            compared_low_offset,
        ):
            tally.failure_count += 1
            continue
        if isinstance(ordered[0].source_bp_offset, int):
            tally.classified_offsets.add(ordered[0].source_bp_offset)
        tally.classified_offsets.add(compared_low_offset)


@cython.ccall
def analyze_wide_stack_argument_widths_8616(
    instruction_groups: Iterable[Iterable[StackWordArithmeticFact8616]],
) -> WideStackArgumentWidthEvidence8616:
    """Classify adjacent BP words joined by carry or high-word comparison."""
    instruction_group: object
    tally = _WidthEvidenceTally8616()
    carry_mnemonic = {"add": "adc", "sub": "sbb"}
    for instruction_group in instruction_groups:
        instructions = tuple(instruction_group)
        _mov_return_pairs_8616(instructions, tally, carry_mnemonic)
        _carry_pairs_8616(instructions, tally, carry_mnemonic)
        _cmp_seed_triples_8616(instructions, tally)
    return WideStackArgumentWidthEvidence8616(
        raw_fact_count=tally.raw_fact_count,
        normalized_fact_count=tally.normalized_fact_count,
        classified_offsets=tuple(sorted(tally.classified_offsets)),
        failure_count=tally.failure_count,
        terminal_return_offsets=tuple(sorted(tally.terminal_return_offsets)),
    )
