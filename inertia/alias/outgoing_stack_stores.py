"""Prove call arguments and saved register bytes at their native stores.

Layer: Alias.
Responsibility: bind exact SS store origins to proven entry-SP positions.
Owns storage identity only. Do not infer C locals or types, widen adjacent
ranges, structure control flow, rewrite generated C, or inspect rendered text.
Do not perform lowering, structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import cast

from inertia.ir import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.core import IRAddress, MemSpace
from inertia.semantics.callsite_summary import CallsiteSummary8616

from .call_stack_positions import _position_solve_states_8616, prove_call_stack_position_8616
from .segment_stack_fragments import _stack_offset
from .segment_stack_restore import (
    SegmentStackRestoreArtifact8616,
    SegmentStackRestoreVerdict8616,
    _predecessor_map,
    _transfer_block,
)
from .stack_pointer_snapshots import StackPointerSnapshots8616
from .stack_restore_state import StackRestoreState8616, join_stack_restore_states_8616


class StackStoreRole8616(StrEnum):
    """Distinguish the proof authorizing each word on the native stack."""

    ARGUMENT = "argument"
    REGISTER_SAVE = "register_save"


@dataclass(frozen=True, slots=True)
class OutgoingStackStore8616:
    """One PUSH byte with independently agreeing stack coordinates."""

    function_addr: int
    block_addr: int
    statement_index: int
    instruction_addr: int
    entry_sp_offset: int
    bp_offset: int
    role: StackStoreRole8616 = StackStoreRole8616.ARGUMENT


@dataclass(frozen=True, slots=True)
class _WordSlot:
    """Expected low lane of a word, subject to native STORE verification."""

    offset: int
    role: StackStoreRole8616


def _saved_words(
    ir: IRFunctionArtifact, restores: SegmentStackRestoreArtifact8616 | None,
) -> dict[int, _WordSlot]:
    """Require one consistent word location per save on the current IR."""
    if restores is None or not restores.is_bound_to(ir):
        return {}
    result: dict[int, _WordSlot] = {}
    for fact in restores.facts:
        site = fact.saved_instruction_addr
        if site is None or fact.verdict is not SegmentStackRestoreVerdict8616.PROVEN:
            continue
        offsets = cast(tuple[int, ...], fact.stack_offsets)
        if fact.saved_register is None or len(offsets) != 2 or offsets[1] != offsets[0] + 1:
            continue
        slot = _WordSlot(offsets[0], StackStoreRole8616.REGISTER_SAVE)
        if result.setdefault(site, slot) != slot:
            return {}
    return result


def _locations(
    ir: IRFunctionArtifact, block: IRBlock, summaries: Mapping[int, CallsiteSummary8616],
    saves: Mapping[int, _WordSlot],
) -> dict[int, _WordSlot]:
    """Bind each distinct word push to its physical call-entry slot."""
    slots = {op.addr: saves[op.addr] for op in block.instrs if op.addr is not None and op.addr in saves}
    for index, op in enumerate(block.instrs):
        if op.op != "CALL" or op.addr is None or (summary := summaries.get(op.addr)) is None:
            continue
        pushes = cast(tuple[int, ...], summary.push_arg_instruction_addrs)
        if not pushes or summary.arg_count != len(pushes) or cast(tuple[int, ...], summary.arg_widths) != (2,) * len(pushes):
            continue
        proof = prove_call_stack_position_8616(ir, block.addr, index).proof
        if (proof is None or proof.callsite_addr != summary.callsite_addr or proof.target_addr != summary.target_addr
                or proof.return_addr != summary.return_addr):
            continue
        for i, site in enumerate(reversed(pushes)):
            if site in slots:
                return {}
            slots[site] = _WordSlot(proof.caller_before_offset + 2 * i, StackStoreRole8616.ARGUMENT)
    return slots


def outgoing_stack_stores_8616(
    ir: IRFunctionArtifact, summaries: Mapping[int, CallsiteSummary8616],
    *, frame_delta: int | None = None,
    restores: SegmentStackRestoreArtifact8616 | None = None,
) -> tuple[OutgoingStackStore8616, ...]:
    """Require a complete ordered pair of native byte stores and a known BP."""
    blocks = cast(tuple[IRBlock, ...], ir.blocks)
    if ir.refusals or any(
        op.dst is not None and op.dst.space is MemSpace.REG and op.dst.name == "ss"
        for block in blocks for op in block.instrs
    ):
        return ()
    saves = _saved_words(ir, restores)
    if not saves and not summaries:
        return ()
    states = cast(dict[int, StackRestoreState8616], _position_solve_states_8616(ir))
    predecessors = _predecessor_map(ir)
    result: list[OutgoingStackStore8616] = []
    for block in blocks:
        slots = _locations(ir, block, summaries, saves)
        if not slots or block.refusals:
            continue
        incoming = tuple(states[pred] for pred in predecessors[block.addr])
        if block.addr == ir.function_addr:
            incoming = (StackRestoreState8616(0), *incoming)
        if not incoming:
            continue
        observer = _Stores(ir.function_addr, block.addr, slots, frame_delta)
        _transfer_block(block.addr, block.instrs, join_stack_restore_states_8616(incoming), value_observer=observer.observe)
        result.extend(observer.complete_pairs())
    return tuple(result)


class _Stores:
    """Verify candidate slots against incoming SP without a block-local origin."""

    def __init__(self, function: int, block: int, slots: dict[int, _WordSlot], frame_delta: int | None) -> None:
        self.function = function
        self.frame_delta = frame_delta
        self.block = block
        self.slots = slots
        self.stores: dict[int, list[OutgoingStackStore8616]] = {}

    def observe(self, op: IRInstr, pointers: StackPointerSnapshots8616, sp: int | None, bp: int | None) -> None:
        """Recover each SS byte from its actual SP snapshot before the write."""
        site, origin = op.addr, op.origin
        if op.op != "STORE" or site is None or site not in self.slots:
            return
        args = cast(tuple[object, ...], op.args)
        if not args or not isinstance(address := args[0], IRAddress) or address.base != ("sp",) or address.size != 1:
            return
        if (origin is None or origin.block_addr != self.block or origin.is_block_next or origin.is_instruction_mark
                or sp != self.slots[site].offset):
            return
        # The frame origin is a coordinate, not a proof that BP survived a call.
        anchor = self.frame_delta if self.frame_delta is not None else bp
        if anchor is None or (bp is not None and bp != anchor):
            return
        offset = _stack_offset(address, pointers.address_base(address, sp, bp))
        if offset is None or not -32768 <= offset < anchor:
            return
        self.stores.setdefault(site, []).append(OutgoingStackStore8616(
            self.function, self.block, origin.statement_index, site, offset, offset - anchor, self.slots[site].role,
        ))

    def complete_pairs(self) -> list[OutgoingStackStore8616]:
        """Never infer the location of a missing lane from its neighbor."""
        result: list[OutgoingStackStore8616] = []
        for site, stores in self.stores.items():
            start = self.slots[site].offset
            if [s.entry_sp_offset for s in stores] == [start, start + 1] and stores[0].statement_index < stores[1].statement_index:
                result.extend(stores)
        return result
