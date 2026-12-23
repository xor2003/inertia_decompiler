# cython: language_level=3, infer_types=True
"""Machine-uninitialized BP-relative stack reads of one IR function artifact.

Layer: IR.
Responsibility: derive from the owned raw IR and its block CFG which frame
bytes the machine program reads before any BP-relative store writes them on
every path from the function entry. Validation consumes the result as typed
evidence that a structured read of an undefined local reproduces the machine
program instead of introducing a read the machine never makes.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization.
Only negative machine-BP offsets of STABLE SS addresses take part. Stores
through other addresses (pointers, SP-relative pushes, callees) are not
credited here, exactly as the structured def-use walk cannot see them, so the
two sides compare the same view. A read is reported only when no BP-relative
store to the byte precedes it on any entry path (a forward must-analysis over
block bytes); an artifact without its entry block yields no evidence.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import typing
from dataclasses import field

import cython

from .core import AddressStatus, IRAddress, IRBlock, IRInstr, MemSpace
from .function_artifact import IRFunctionArtifact

__all__ = [
    "MachineUninitializedStackReads8616",
    "MachineUninitializedStackReadsStats8616",
    "collect_machine_uninitialized_stack_reads_8616",
    "empty_machine_uninitialized_stack_reads_8616",
]

#: One byte's span in a block: loaded unassigned at the first address, and
#: still unassigned until the second address (``None``: to the block end).
_Span8616 = typing.TypeAliasType(  # noqa: UP040 - PEP 695 `type` is not compilable by Cython
    "_Span8616", tuple[int, int | None]
)
#: One classified row of a block: instruction address, ``STORE`` flag, byte mask.
_Row8616 = typing.TypeAliasType(  # noqa: UP040 - PEP 695 `type` is not compilable by Cython
    "_Row8616", tuple[int, bool, int]
)


@dataclasses.dataclass(frozen=True, )
class MachineUninitializedStackReadsStats8616:
    """Closed evidence counters for one artifact's BP-relative load and store rows."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0


@dataclasses.dataclass(frozen=True, )
class _BlockLayout8616:
    """Reachable blocks of one artifact in address order with their predecessors."""

    ordered: tuple[cython.longlong, ...]
    blocks: dict[cython.longlong, IRBlock]
    predecessors: dict[cython.longlong, list[cython.longlong]]


@dataclasses.dataclass(frozen=True, )
class _ClassifiedRows8616:
    """Per-block ordered BP-relative rows, the byte index and the closed counters."""

    events: dict[cython.longlong, list[_Row8616]]
    byte_index: dict[cython.longlong, cython.longlong]
    stats: MachineUninitializedStackReadsStats8616


@cython.ccall
def _span_reads_unassigned_8616(
    load_addr: cython.longlong, store_addr: object, instruction_addr: cython.longlong,
) -> cython.bint:
    """Return whether one open-load span reads the byte unassigned at the instruction.

    A read-modify-write instruction loads the byte before it stores it back, so
    a span that opens at the instruction is a machine read at that instruction
    even when the same instruction closes it. A pure store closes a span
    without reading: the instruction of such a store is no machine read.
    """
    if load_addr > instruction_addr:
        return False
    if load_addr == instruction_addr:
        return True
    return store_addr is None or instruction_addr < store_addr


@dataclasses.dataclass(frozen=True, )
class MachineUninitializedStackReads8616:
    """Per-block spans in which frame bytes are read with no prior BP-relative store.

    ``spans`` maps a reachable block address to ``byte offset -> spans``. A
    byte's span opens at the load that reads it unassigned and closes at the
    first BP-relative store to it in that block. The block's entry state is a
    must-analysis result: it holds only bytes every reachable predecessor
    stored on its own paths, so a predecessor's store never hides a read.
    """

    function_addr: cython.longlong
    block_addrs: tuple[cython.longlong, ...] = ()
    spans: object = field(default_factory=dict, compare=False, repr=False)
    stats: MachineUninitializedStackReadsStats8616 = MachineUninitializedStackReadsStats8616()
    complete: cython.bint = False

    def reads_uninitialized_before_8616(
        self,
        block_addr: cython.longlong,
        instruction_addr: cython.longlong,
        byte_offsets: object,
    ) -> cython.bint:
        """Return whether every byte is read unassigned in ``block_addr`` at or before the instruction."""
        block_spans = self.spans.get(block_addr)
        if block_spans is None:
            return False
        byte: object
        for byte in builtins.iter(byte_offsets):
            intervals = block_spans.get(byte)
            if not intervals:
                return False
            if not any(
                _span_reads_unassigned_8616(load_addr, store_addr, instruction_addr)
                for load_addr, store_addr in builtins.iter(intervals)
            ):
                return False
        return True

    def unread_bytes_before_8616(
        self,
        block_addr: cython.longlong,
        instruction_addr: cython.longlong,
        byte_offsets: object,
    ) -> tuple[cython.longlong, ...]:
        """Return the bytes read unassigned in ``block_addr`` at or before the instruction.

        A straddling read mixes callee-written and caller-provided bytes: the
        walker asks which bytes of one structured read the machine reads
        unassigned, instead of demanding that every byte does.
        """
        block_spans = self.spans.get(block_addr)
        if block_spans is None:
            return ()
        unread: list[cython.longlong] = []
        byte: object
        for byte in builtins.iter(byte_offsets):
            intervals = block_spans.get(byte)
            if intervals and any(
                _span_reads_unassigned_8616(load_addr, store_addr, instruction_addr)
                for load_addr, store_addr in builtins.iter(intervals)
            ):
                unread.append(byte)
        return tuple(unread)

    def block_containing_8616(self, instruction_addr: cython.longlong) -> cython.longlong | None:
        """Return the latest reachable block starting at or before the instruction address."""
        candidate: cython.longlong | None = None
        for block_addr in builtins.iter(self.block_addrs):
            if block_addr > instruction_addr:
                break
            candidate = block_addr
        return candidate


@cython.ccall
def empty_machine_uninitialized_stack_reads_8616(
    function_addr: cython.longlong,
    failure_count: cython.longlong = 0,
) -> MachineUninitializedStackReads8616:
    """Return the typed non-result for an artifact that yields no evidence."""
    return MachineUninitializedStackReads8616(
        function_addr=function_addr,
        stats=MachineUninitializedStackReadsStats8616(failure_count=failure_count),
        complete=False,
    )


def _bit_8616(index: int) -> int:
    """Return the mask of one byte index as an exact Python integer.

    The compiled owner infers a C integer for a shift count and evaluates a
    shifted literal as a machine ``int``: from bit 31 on that overflows, so a
    function with many frame bytes lost the assigned bytes of its block
    entries. The operand stays a Python object in the compiled owner (an
    annotation does not type it), so the shift is a Python operation.
    """
    return 1 << index


@cython.ccall
def _frame_address_bytes_8616(address: object) -> tuple[cython.longlong, cython.longlong] | None:
    """Return ``(first offset, size)`` of a STABLE SS frame address.

    Every machine-BP byte is machine-defined at a ``bp``-relative read: negative
    offsets are the callee's own frame, BP+0..1 the saved BP the callee's own
    ``push bp`` wrote (the only way to address them is through the frame the
    push establishes), BP+2..3 the caller's return address, and BP+4 and above
    the caller-provided argument region. A read with no preceding BP-relative
    callee store reproduces the machine instead of inventing one.
    """
    if not isinstance(address, IRAddress) or address.space is not MemSpace.SS:
        return None
    if address.status is not AddressStatus.STABLE or tuple(builtins.iter(address.base)) != ("bp",):
        return None
    if not isinstance(address.offset, int):
        return None
    if not isinstance(address.size, int) or address.size <= 0:
        return None
    return address.offset, address.size


@cython.ccall
def _block_layout_8616(
    blocks: dict[cython.longlong, IRBlock], function_addr: cython.longlong,
) -> _BlockLayout8616:
    """Return the entry-reachable blocks in address order with reachable predecessors."""
    reachable: set[cython.longlong] = {function_addr}
    pending: list[cython.longlong] = [function_addr]
    while pending:
        current = pending.pop()
        for target in builtins.iter(blocks[current].successor_addrs):
            if isinstance(target, int) and target in blocks and target not in reachable:
                reachable.add(target)
                pending.append(target)
    ordered = tuple(sorted(reachable))
    # An edge leaving the reachable set ends there; only reachable edges join states.
    predecessors: dict[cython.longlong, list[cython.longlong]] = {addr: [] for addr in builtins.iter(ordered)}
    for source in builtins.iter(ordered):
        for target in builtins.iter(blocks[source].successor_addrs):
            if target in reachable:
                predecessors[target].append(source)
    return _BlockLayout8616(ordered=ordered, blocks=blocks, predecessors=predecessors)


@cython.ccall
def _classify_rows_8616(layout: _BlockLayout8616) -> _ClassifiedRows8616:
    """Classify every reachable block's BP-relative LOAD/STORE rows in block order."""
    byte_index: dict[cython.longlong, cython.longlong] = {}
    events: dict[cython.longlong, list[_Row8616]] = {}
    raw_count = normalized_count = classified_count = materialized_count = failure_count = 0
    for addr in builtins.iter(layout.ordered):
        rows: list[_Row8616] = []
        for instr in builtins.iter(layout.blocks[addr].instrs):
            if not isinstance(instr, IRInstr) or instr.op not in ("LOAD", "STORE"):
                continue
            raw_count += 1
            span = _frame_address_bytes_8616(instr.args[0] if instr.args else None)
            if span is None or not isinstance(instr.addr, int):
                failure_count += 1
                continue
            offset, size = span
            normalized_count += 1
            mask = 0
            for current in range(offset, offset + size):
                index = byte_index.get(current)
                if index is None:
                    index = len(byte_index)
                    byte_index[current] = index
                mask |= _bit_8616(index)
            classified_count += 1
            materialized_count += 1
            rows.append((instr.addr, instr.op == "STORE", mask))
        events[addr] = rows
    return _ClassifiedRows8616(
        events=events,
        byte_index=byte_index,
        stats=MachineUninitializedStackReadsStats8616(
            raw_fact_count=raw_count,
            normalized_fact_count=normalized_count,
            classified_fact_count=classified_count,
            materialized_count=materialized_count,
            failure_count=failure_count,
        ),
    )


@cython.ccall
def _assigned_at_exits_8616(
    layout: _BlockLayout8616, events: object, total: cython.longlong,
) -> dict[cython.longlong, int]:
    """Return, per block, the bytes assigned on every path at the block's exit.

    A forward must-analysis: a byte is assigned at a block entry only when
    every reachable predecessor assigned it at that predecessor's exit.
    """
    full = _bit_8616(total) - 1
    entry = layout.ordered[0]
    stores_all: dict[cython.longlong, int] = dict.fromkeys(builtins.iter(layout.ordered), 0)
    for addr in builtins.iter(layout.ordered):
        for _instruction_addr, is_store, mask in builtins.iter(events[addr]):
            if is_store:
                stores_all[addr] |= mask
    out_state: dict[cython.longlong, int] = dict.fromkeys(builtins.iter(layout.ordered), full)
    out_state[entry] = stores_all[entry]
    changed = True
    while changed:
        changed = False
        for addr in builtins.iter(layout.ordered):
            if addr == entry:
                continue
            in_state = full
            for predecessor in builtins.iter(layout.predecessors[addr]):
                in_state &= out_state[predecessor]
            new_state = in_state | stores_all[addr]
            if new_state != out_state[addr]:
                out_state[addr] = new_state
                changed = True
    return out_state


@cython.ccall
def _block_spans_8616(
    rows: object,
    entry_assigned: int,
    reverse_index: dict[cython.longlong, cython.longlong],
    total: cython.longlong,
) -> dict[cython.longlong, list[_Span8616]]:
    """Return the spans in which one block reads frame bytes before storing them."""
    block_spans: dict[cython.longlong, list[_Span8616]] = {}
    assigned = entry_assigned
    open_loads: dict[cython.longlong, cython.longlong] = {}
    for instruction_addr, is_store, mask in builtins.iter(rows):
        for index in range(total):
            bit = _bit_8616(index)
            if not mask & bit:
                continue
            offset = reverse_index[index]
            if is_store:
                load_addr = open_loads.pop(offset, None)
                if load_addr is not None:
                    block_spans.setdefault(offset, []).append((load_addr, instruction_addr))
                assigned |= bit
            elif not assigned & bit and offset not in open_loads:
                open_loads[offset] = instruction_addr
    for offset, load_addr in builtins.iter(open_loads.items()):
        block_spans.setdefault(offset, []).append((load_addr, None))
    return block_spans


@cython.ccall
def collect_machine_uninitialized_stack_reads_8616(
    artifact: IRFunctionArtifact,
) -> MachineUninitializedStackReads8616:
    """Collect the machine-uninitialized BP-relative reads of one IR function artifact."""
    if not isinstance(artifact, IRFunctionArtifact):
        return empty_machine_uninitialized_stack_reads_8616(-1, failure_count=1)
    function_addr = artifact.function_addr
    blocks: dict[cython.longlong, IRBlock] = {}
    for block in builtins.iter(artifact.blocks):
        if isinstance(block, IRBlock) and isinstance(block.addr, int):
            blocks[block.addr] = block
    if function_addr not in blocks:
        return empty_machine_uninitialized_stack_reads_8616(function_addr, failure_count=1)

    layout = _block_layout_8616(blocks, function_addr)
    classified = _classify_rows_8616(layout)
    total = len(classified.byte_index)
    out_state = _assigned_at_exits_8616(layout, classified.events, total)
    full = _bit_8616(total) - 1
    reverse_index = {index: offset for offset, index in builtins.iter(classified.byte_index.items())}
    spans: dict[cython.longlong, dict[cython.longlong, list[_Span8616]]] = {}
    for addr in builtins.iter(layout.ordered):
        assigned = 0 if addr == function_addr else full
        if addr != function_addr:
            for predecessor in builtins.iter(layout.predecessors[addr]):
                assigned &= out_state[predecessor]
        spans[addr] = _block_spans_8616(classified.events[addr], assigned, reverse_index, total)

    return MachineUninitializedStackReads8616(
        function_addr=function_addr,
        block_addrs=layout.ordered,
        spans=spans,
        stats=classified.stats,
        complete=True,
    )
