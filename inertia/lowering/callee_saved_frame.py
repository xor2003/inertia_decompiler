# cython: language_level=3, infer_types=True
"""Classify exact paired callee-saved PUSH/POP instruction evidence.

Layer: Types/Lowering.
Responsibility: normalize decoded Capstone instruction facts into exact
callee-saved frame pairs consumed by structured stack-carrier lowering.
Forbidden: assembly-text matching, source/COD recovery, or cleanup guesses.
Consumes alias, widening, and typed facts from decoded instruction evidence.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

import dataclasses
import operator
from collections.abc import Iterable, Set
from enum import Enum
from typing import Protocol, cast

import cython
from capstone import CS_GRP_CALL, CS_GRP_INT, CS_GRP_JUMP, CS_GRP_RET, CsError
from capstone.x86_const import X86_INS_CALL, X86_INS_POP, X86_INS_PUSH, X86_INS_RET, X86_OP_REG


class _CapstoneOperand8616(Protocol):
    """Capstone operand fields consumed by frame-pair classification."""

    type: cython.longlong
    reg: cython.longlong


class _CapstoneInstruction8616(Protocol):
    """Capstone instruction fields consumed by frame-pair classification."""

    address: cython.longlong
    id: cython.longlong
    operands: object

    def reg_name(self, reg_id: cython.longlong) -> object:
        """Return the architecture register name for one Capstone id."""
        ...


@dataclasses.dataclass(frozen=True, )
class CalleeSavedFramePair8616:
    """Pair one exact frame PUSH with its epilogue POP."""

    register_name: object
    push_addr: cython.longlong
    pop_addr: cython.longlong

    @property
    def instruction_addresses(self) -> frozenset[cython.longlong]:
        """Return both machine instruction addresses in the pair."""
        return frozenset((self.push_addr, self.pop_addr))


class CalleeSavedFrameInstructionRole8616(Enum):
    """Machine instruction role for one pruned frame carrier."""

    PUSH = "push"
    POP = "pop"


class CalleeSavedFrameCarrierKind8616(Enum):
    """Observable storage class of one pruned frame carrier."""

    SEGMENTED_STACK_WRITE = "segmented_stack_write"
    STACK_SLOT_WRITE = "stack_slot_write"
    FRAME_BOOKKEEPING = "frame_bookkeeping"


class CalleeSavedFramePairSemantics8616(Enum):
    """Semantic role of an exact register PUSH/POP frame pair."""

    PRESERVED = "preserved"
    RESTORED_BEFORE_UPDATE = "restored_before_update"


@dataclasses.dataclass(frozen=True, )
class CalleeSavedFramePruneFact8616:
    """Describe one AST assignment pruned through an exact PUSH/POP pair."""

    function_addr: cython.longlong
    register_name: object
    push_addr: cython.longlong
    pop_addr: cython.longlong
    instruction_addr: cython.longlong
    carrier_ordinal: cython.longlong
    instruction_role: CalleeSavedFrameInstructionRole8616
    carrier_kind: CalleeSavedFrameCarrierKind8616
    stack_displacement: int | None
    access_width: int | None
    pair_semantics: CalleeSavedFramePairSemantics8616 = (
        CalleeSavedFramePairSemantics8616.PRESERVED
    )


@dataclasses.dataclass(frozen=True, )
class CalleeSavedFramePruneRecord8616:
    """Closed evidence census for callee-saved frame-carrier pruning."""

    evidence: object
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong

    @classmethod
    def closed(
        cls,
        evidence: Iterable[CalleeSavedFramePruneFact8616],
    ) -> CalleeSavedFramePruneRecord8616:
        """Build a deterministic closed record from materialized prune facts."""
        unique = tuple(dict.fromkeys(evidence))
        count = len(unique)
        return cls(
            evidence=unique,
            raw_fact_count=count,
            normalized_fact_count=count,
            classified_fact_count=count,
            materialized_count=count,
            failure_count=0,
        )

    @property
    def closes_evidence(self) -> cython.bint:
        """Return whether every classified fact was materialized without loss."""
        count = len(self.evidence)
        return bool(
            count > 0
            and operator.eq(self.raw_fact_count, count)
            and operator.eq(self.normalized_fact_count, count)
            and operator.eq(self.classified_fact_count, count)
            and operator.eq(self.materialized_count, count)
            and self.failure_count == 0
        )

    @property
    def segmented_stack_write_evidence(
        self,
    ) -> tuple[CalleeSavedFramePruneFact8616, ...]:
        """Return exact pruned carriers visible as segmented stack writes."""
        return tuple(
            fact
            for fact in iter(self.evidence)
            if fact.carrier_kind is CalleeSavedFrameCarrierKind8616.SEGMENTED_STACK_WRITE
        )

    @property
    def frame_stack_store_evidence(
        self,
    ) -> tuple[CalleeSavedFramePruneFact8616, ...]:
        """Return one preferred store fact for each exact frame PUSH pair."""
        previous: object
        fact: object
        stores: dict[tuple[cython.longlong, cython.longlong, cython.longlong, str], CalleeSavedFramePruneFact8616] = {}
        for fact in self.evidence:
            if fact.carrier_kind not in {
                CalleeSavedFrameCarrierKind8616.SEGMENTED_STACK_WRITE,
                CalleeSavedFrameCarrierKind8616.STACK_SLOT_WRITE,
            }:
                continue
            key = (
                fact.function_addr,
                fact.push_addr,
                fact.pop_addr,
                fact.register_name,
            )
            previous = stores.get(key)
            if (
                previous is None
                or fact.carrier_kind
                is CalleeSavedFrameCarrierKind8616.SEGMENTED_STACK_WRITE
            ):
                stores[key] = fact
        return tuple(stores.values())


@cython.ccall
def _decoded_register_name_8616(instruction: object, instruction_id: cython.longlong) -> object:
    """Return one decoded register operand at the Capstone boundary."""
    instruction_surface = cast(_CapstoneInstruction8616, instruction)
    try:
        if operator.ne(instruction_surface.id, instruction_id):
            return None
        operand = instruction_surface.operands[0]
        if operator.ne(operand.type, X86_OP_REG):
            return None
        register_name = instruction_surface.reg_name(operand.reg)
    except (AttributeError, IndexError, TypeError):
        return None
    return register_name.lower() if isinstance(register_name, str) else None


def callee_saved_frame_pairs_8616(
    instructions: Iterable[object],
    saved_registers: Set[str],
) -> tuple[CalleeSavedFramePair8616, ...]:
    """Pair save candidates with the POP that actually consumes their stack word."""
    normalized_saved = frozenset(name.lower() for name in iter(saved_registers))
    pending: list[tuple[int, str | None]] = []
    pairs: list[CalleeSavedFramePair8616] = []
    seen_addresses: set[tuple[cython.longlong, cython.longlong]] = set()
    for instruction in instructions:
        surface = cast(_CapstoneInstruction8616, instruction)
        try:
            address = surface.address
            instruction_id = surface.id
        except AttributeError:
            pending.clear()
            continue
        if not isinstance(address, int) or not isinstance(instruction_id, int):
            pending.clear()
            continue
        key = (address, instruction_id)
        if key in seen_addresses:
            continue
        seen_addresses.add(key)
        if instruction_id == X86_INS_RET:
            break
        if instruction_id not in {X86_INS_PUSH, X86_INS_POP}:
            if _frame_pair_stack_barrier_8616(surface):
                pending.clear()
            continue
        pair = _observe_word_stack_transfer_8616(surface, normalized_saved, pending)
        if pair is not None:
            pairs.append(pair)
    return tuple(sorted(pairs, key=lambda pair: (pair.push_addr, pair.pop_addr, pair.register_name)))


def _observe_word_stack_transfer_8616(
    instruction: _CapstoneInstruction8616,
    saved_registers: frozenset[str],
    pending: list[tuple[int, str | None]],
) -> CalleeSavedFramePair8616 | None:
    """Consume one word transfer and report its matched save when present."""
    register_name = _decoded_register_name_8616(instruction, instruction.id)
    # Dynamic third-party boundary: synthetic instructions may omit Capstone prefixes.
    prefix = getattr(instruction, "prefix", ())
    if 0x66 in prefix or (instruction.id == X86_INS_POP and register_name in {"sp", "esp"}):
        pending.clear()
        return None
    if instruction.id == X86_INS_PUSH:
        # An intervening duplicate occupies a word without an independent frame role.
        eligible = register_name in saved_registers and all(
            name != register_name for _, name in pending
        )
        pending.append((instruction.address, register_name if eligible else None))
    elif pending:
        push_addr, saved_name = pending.pop()
        if saved_name is not None and saved_name == register_name:
            return CalleeSavedFramePair8616(saved_name, push_addr, instruction.address)
    return None


def _frame_pair_stack_barrier_8616(instruction: _CapstoneInstruction8616) -> cython.bint:
    """Invalidate open pairs across a control edge or an unmodeled stack change."""
    if instruction.id == X86_INS_CALL:
        return True
    try:
        # Dynamic third-party boundary: external decoders can omit Capstone groups.
        groups = getattr(instruction, "groups", ())
        if any(group in {CS_GRP_CALL, CS_GRP_INT, CS_GRP_JUMP, CS_GRP_RET} for group in groups):
            return True
        # Dynamic third-party boundary: external decoders can omit register metadata.
        access = getattr(instruction, "regs_access", None)
        if access is None:
            return False
        _, written = access()
        return any(instruction.reg_name(reg) in {"sp", "esp"} for reg in written)
    except CsError:
        return True


__all__ = [
    "CalleeSavedFrameCarrierKind8616",
    "CalleeSavedFrameInstructionRole8616",
    "CalleeSavedFramePair8616",
    "CalleeSavedFramePairSemantics8616",
    "CalleeSavedFramePruneFact8616",
    "CalleeSavedFramePruneRecord8616",
    "callee_saved_frame_pairs_8616",
]
