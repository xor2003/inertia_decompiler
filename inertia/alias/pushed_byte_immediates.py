"""Check physical PUSH byte provenance against the calling block.

Layer: Alias.
Responsibility: bind partial-register definitions and their low-byte SS stores
to one exact sequence of word pushes. Never fill in a missing high byte.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from itertools import groupby

from inertia.ir.core import AddressStatus, IRAddress, IRBlock, IRInstr, IRValue, MemSpace, SegmentOrigin

from .call_stack_positions import CallStackPosition8616
from .domains import LOW8, register_view_for_name
from .partial_register_address_break import PartialRegisterAddressBreakEvidence8616


class PushedByteFailure8616(StrEnum):
    """First fact that prevents consuming the low-byte sequence."""

    POSITION = "position"
    PUSH_SEQUENCE = "push_sequence"
    REGISTER_VIEW = "register_view"
    DEFINITION = "definition"
    STACK_STORE = "stack_store"


@dataclass(frozen=True)
class PushedBytes8616:
    """One all-or-nothing projection, retaining the failed physical PUSH site."""

    position: CallStackPosition8616
    values: tuple[int, ...]
    failure: PushedByteFailure8616 | None
    failed_site: int | None
    raw_fact_count: int
    normalized_fact_count: int
    classified_fact_count: int
    materialized_count: int
    failure_count: int

    @property
    def complete(self) -> bool:
        """Require every word to have yielded one proved low byte."""
        return (
            self.failure is None and self.failed_site is None and self.failure_count == 0
            and 0 < self.raw_fact_count == self.normalized_fact_count == self.classified_fact_count
            == self.materialized_count == len(self.values)
        )


def _is_byte_definition(instructions: tuple[IRInstr, ...], fact: PartialRegisterAddressBreakEvidence8616) -> bool:
    """Bind the decoded MOV to the current block's exact byte immediate."""
    if len(instructions) != 1:
        return False
    move = instructions[0]
    if move.op != "MOV" or move.size != 1 or len(move.args) != 1:
        return False
    dst, src = move.dst, move.args[0]
    return (
        dst is not None and dst.space is MemSpace.REG and dst.name == fact.written_register and dst.size == 1
        and isinstance(src, IRValue) and src.space is MemSpace.CONST and src.size == 1
        and src.const == fact.immediate and 0 <= fact.immediate <= 255
    )


def _is_push_lane(address: object, offset: int) -> bool:
    """Require a stable caller SS byte addressed from the pre-PUSH SP."""
    return (
        isinstance(address, IRAddress) and address.space is MemSpace.SS and address.base == ("sp",)
        and address.status is AddressStatus.STABLE and address.segment_origin is SegmentOrigin.PROVEN
        and address.offset == offset and address.size == 1
    )


def _has_low_store(instructions: tuple[IRInstr, ...], fact: PartialRegisterAddressBreakEvidence8616) -> bool:
    """Check the low store of a word PUSH without consuming its other lane."""
    stores = tuple(ins for ins in instructions if ins.op == "STORE")
    if len(stores) != 2 or any(len(ins.args) != 2 or ins.size != 1 for ins in stores):
        return False
    low, high = stores
    if not _is_push_lane(low.args[0], -2) or not _is_push_lane(high.args[0], -1):
        return False
    value = low.args[1]
    return (
        isinstance(value, IRValue) and value.space is MemSpace.REG and value.size == 1
        and value.name == fact.carrier_register and value.expr == ("Iop_16to8",)
    )


def _lane_failure(
    fact: PartialRegisterAddressBreakEvidence8616 | None, site: int,
    definition: tuple[IRInstr, ...], push: tuple[IRInstr, ...],
) -> PushedByteFailure8616 | None:
    """Check one adjacent definition/PUSH pair against both owners."""
    if fact is None or not fact.complete or register_view_for_name(fact.written_register) != LOW8:
        return PushedByteFailure8616.REGISTER_VIEW
    if (site != push[0].addr or fact.push_instruction_addr != site
            or definition[0].addr != fact.definition_instruction_addr):
        return PushedByteFailure8616.PUSH_SEQUENCE
    if not _is_byte_definition(definition, fact):
        return PushedByteFailure8616.DEFINITION
    if not _has_low_store(push, fact):
        return PushedByteFailure8616.STACK_STORE
    return None


def prove_pushed_bytes_8616(
    block: IRBlock, position: CallStackPosition8616, sites: tuple[int, ...],
    facts: tuple[PartialRegisterAddressBreakEvidence8616 | None, ...],
) -> PushedBytes8616:
    """Return low bytes in callee order only for the entire contiguous suffix."""
    count = len(sites)
    index = position.instruction_index
    if block.refusals or block.addr != position.block_addr or not 0 <= index < len(block.instrs):
        return PushedBytes8616(position, (), PushedByteFailure8616.POSITION, None, count, 0, 0, 0, 1)
    call = block.instrs[index]
    if call.op != "CALL" or call.addr != position.callsite_addr:
        return PushedBytes8616(position, (), PushedByteFailure8616.POSITION, None, count, 0, 0, 0, 1)
    groups = [tuple(group) for _, group in groupby(block.instrs[:index], key=lambda ins: ins.addr)]
    if groups and groups[-1][0].addr == position.callsite_addr:
        groups.pop()  # The CALL's own return-address stores precede the control transfer.
    if not count or len(facts) != count or len(groups) < 2 * count or len(set(sites)) != count:
        return PushedBytes8616(position, (), PushedByteFailure8616.PUSH_SEQUENCE, None, count, 0, 0, 0, 1)
    values: list[int] = []
    for i, (site, fact) in enumerate(zip(sites, facts, strict=True)):
        start = 2 * (i - count)
        failure = _lane_failure(fact, site, groups[start], groups[start + 1])
        if failure is not None:
            return PushedBytes8616(position, (), failure, site, count, i, 0, 0, 1)
        assert fact is not None
        values.append(fact.immediate)
    return PushedBytes8616(position, tuple(reversed(values)), None, None, count, count, count, count, 0)
