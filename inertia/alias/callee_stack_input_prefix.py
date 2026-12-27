"""Prove the incoming stack bytes that a closed near callee reads.

Layer: Alias.
Responsibility: identify exact callee-entry stack storage from lifted effects.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from inertia.alias.callee_stack_pointer import CalleeStackPointerResult8616
from inertia.alias.segment_stack_fragments import _stack_offset
from inertia.alias.segment_stack_restore import _predecessor_map, _solve_stack_states, _transfer_block
from inertia.alias.stack_pointer_snapshots import StackPointerSnapshots8616
from inertia.alias.stack_restore_state import StackRestoreState8616, join_stack_restore_states_8616
from inertia.ir.core import IRAddress, IRInstr, MemSpace

_RETURN_BYTES = 2
_OFFSET_LIMIT = 0x8000


class CalleeStackInputPrefixFailure8616(StrEnum):
    """Why the expected byte set cannot bound this callee's stack inputs."""

    RETURN_EFFECT = "return_effect"
    BLOCK_ENTRY = "block_entry"
    UNSUPPORTED_EFFECT = "unsupported_effect"
    UNRESOLVED_ACCESS = "unresolved_access"
    CALLER_STORAGE_WRITE = "caller_storage_write"
    INPUT_PREFIX_MISMATCH = "input_prefix_mismatch"


@dataclass(frozen=True)
class CalleeStackInputPrefixEvidence8616:
    """Body-wide stack access evidence relative to the callee's entry SP."""

    incoming_reads: tuple[int, ...] = ()
    failure: CalleeStackInputPrefixFailure8616 | None = None
    raw_fact_count: int = 0
    normalized_fact_count: int = 0
    classified_fact_count: int = 0
    materialized_count: int = 0
    failure_count: int = 0

    @property
    def complete(self) -> bool:
        """Require every observed access to contribute to the closed proof."""
        return (
            self.failure is None and self.failure_count == 0 and self.raw_fact_count > 0
            and self.raw_fact_count == self.normalized_fact_count
            == self.classified_fact_count == self.materialized_count
        )


class _StackInputObserver:
    """Collect reads in callee-entry SP coordinates or record a refusal."""

    def __init__(self) -> None:
        self.incoming_reads: set[int] = set()
        self.failure: CalleeStackInputPrefixFailure8616 | None = None
        self.raw_fact_count: int = 0
        self.normalized_fact_count: int = 0
        self.classified_fact_count: int = 0

    def observe(
        self, instruction: IRInstr, captures: StackPointerSnapshots8616,
        sp_delta: int | None, bp_delta: int | None,
    ) -> None:
        """Account for exact stack effects without treating unknown storage as disjoint."""
        destination = instruction.dst
        if instruction.op == "CALL" or (
            destination is not None and destination.space is MemSpace.REG and destination.name == "ss"
        ):
            self.failure = self.failure or CalleeStackInputPrefixFailure8616.UNSUPPORTED_EFFECT
        if instruction.op not in {"LOAD", "STORE"}:
            return
        self.raw_fact_count += 1
        address = instruction.args[0] if instruction.args else None
        if not isinstance(address, IRAddress):
            self.failure = self.failure or CalleeStackInputPrefixFailure8616.UNRESOLVED_ACCESS
            return
        base = captures.address_base(address, sp_delta, bp_delta)
        offset = _stack_offset(address, base)
        if offset is None or not -_OFFSET_LIMIT < offset < offset + address.size < _OFFSET_LIMIT:
            self.failure = self.failure or CalleeStackInputPrefixFailure8616.UNRESOLVED_ACCESS
            return
        self.normalized_fact_count += 1
        if instruction.op == "STORE" and offset + address.size > 0:
            self.failure = self.failure or CalleeStackInputPrefixFailure8616.CALLER_STORAGE_WRITE
            return
        if instruction.op == "LOAD":
            self.incoming_reads.update(range(max(offset, _RETURN_BYTES), offset + address.size))
        self.classified_fact_count += 1


def prove_callee_stack_input_prefix_8616(
    body: CalleeStackPointerResult8616, byte_count: int,
) -> CalleeStackInputPrefixEvidence8616:
    """Require a contiguous read-only prefix following the near return frame."""
    return prove_callee_stack_input_bytes_8616(body, tuple(range(_RETURN_BYTES, _RETURN_BYTES + byte_count)))


def prove_callee_stack_input_bytes_8616(
    body: CalleeStackPointerResult8616, expected_reads: tuple[int, ...],
) -> CalleeStackInputPrefixEvidence8616:
    """Match every callee-entry SP byte, including gaps, and reject caller writes."""
    if body.return_sp_delta != _RETURN_BYTES:
        return CalleeStackInputPrefixEvidence8616(
            failure=CalleeStackInputPrefixFailure8616.RETURN_EFFECT, failure_count=1,
        )
    artifact = body.coverage.artifact
    exits = _solve_stack_states(artifact)
    predecessors = _predecessor_map(artifact)
    observer = _StackInputObserver()
    for block in artifact.blocks:
        incoming = tuple(exits[pred] for pred in predecessors[block.addr])
        if block.addr == artifact.function_addr:
            incoming = (StackRestoreState8616(0), *incoming)
        if not incoming:
            observer.failure = observer.failure or CalleeStackInputPrefixFailure8616.BLOCK_ENTRY
            break
        _transfer_block(block.addr, block.instrs, join_stack_restore_states_8616(incoming),
                        value_observer=observer.observe)
    reads = tuple(sorted(observer.incoming_reads))
    failure = observer.failure
    if failure is None and reads != expected_reads:
        failure = CalleeStackInputPrefixFailure8616.INPUT_PREFIX_MISMATCH
    return CalleeStackInputPrefixEvidence8616(
        incoming_reads=reads,
        failure=failure,
        raw_fact_count=observer.raw_fact_count,
        normalized_fact_count=observer.normalized_fact_count,
        classified_fact_count=observer.classified_fact_count,
        materialized_count=observer.classified_fact_count if failure is None else 0,
        failure_count=int(failure is not None),
    )
