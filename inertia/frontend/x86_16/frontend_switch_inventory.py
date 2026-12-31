"""Collect conditional word-table targets for real-mode code inventories.

Layer: Frontend.
Responsibility: enumerate an unsigned dispatch under an explicit CS hypothesis.
This cannot prove the selector, incoming paths, table immutability or edge
feasibility. Those remain IR obligations even when decoding closes.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, cast

from .frontend_capstone_block import DirectCapstoneBlock8616, DirectCapstoneInstruction8616
from .frontend_instruction_reachability import (
    ConditionalIndirectEdge8616,
    InstructionReachabilityEvidence8616,
    collect_instruction_reachability_8616,
)

_SEGMENT_BYTES = 1 << 16
_WORD_BYTES = 2
# Word-form near JMP through CS:[BX + disp16] with no address-size override.
_CS_BX_JUMP = bytes.fromhex("2e ff a7")


class _Memory(Protocol):
    def load(self, addr: int, size: int) -> bytes:
        """Read mapped bytes from the loader."""
        ...


class _Loader(Protocol):
    memory: _Memory


class _Project(Protocol):
    loader: _Loader


class SwitchInventoryFailure8616(StrEnum):
    """First missing premise for the conditional decoding inventory."""

    SELECTOR = "selector_window_unavailable"
    DISPATCH = "unique_indexed_dispatch_unavailable"
    GUARD = "unsigned_range_guard_unavailable"
    SOURCE = "dispatch_or_guard_changed"
    TABLE = "table_bytes_unavailable"
    TARGET = "target_outside_code"
    INCOMPLETE = "conditional_inventory_incomplete"


class SwitchIndex8616(StrEnum):
    """Word register compared before the table offset is scaled."""

    AX = "ax"
    BX = "bx"


@dataclass(frozen=True)
class SwitchGuard8616:
    """Bind the comparison and indexed transfer to the final decoded partition."""

    guard_addr: int
    dispatch_addr: int
    instruction_addr: int
    index: SwitchIndex8616


@dataclass(frozen=True)
class SwitchInventory8616:
    """Keep ordered table contents and the unresolved source of any refusal."""

    inventory: InstructionReachabilityEvidence8616
    selector: int
    failure: SwitchInventoryFailure8616 | None
    table_addr: int | None = None
    words: tuple[int, ...] = ()
    guard: SwitchGuard8616 | None = None


def _rows(block: DirectCapstoneBlock8616) -> tuple[DirectCapstoneInstruction8616, ...]:
    """Read instruction boundaries exclusively from the direct frontend decoder."""
    return tuple(cast(tuple[DirectCapstoneInstruction8616, ...], block.instructions))


def _compared_register(block: DirectCapstoneBlock8616) -> SwitchIndex8616 | None:
    """Identify the word index before doubling and optional register exchange."""
    rows = _rows(block)
    if not rows or len(rows[-1].bytes) != 5 or not rows[-1].bytes.startswith(_CS_BX_JUMP):
        return None
    scale = tuple(row.bytes for row in rows[:-1])
    if scale == (b"\xd1\xe3",):  # SHL BX,1
        return SwitchIndex8616.BX
    if scale == (b"\x03\xc0", b"\x93"):  # ADD AX,AX then XCHG AX,BX
        return SwitchIndex8616.AX
    return None


def _count(guard: DirectCapstoneBlock8616, destination: int, register: SwitchIndex8616) -> int | None:
    """Require the unsigned in-range arm to feed exactly this index computation."""
    rows = _rows(guard)
    if len(rows) < 2:
        return None
    compare, edge = rows[-2].bytes, rows[-1].bytes
    if len(edge) != 2 or edge[0] not in (0x77, 0x76):
        return None
    fallthrough = guard.addr + guard.size
    taken = fallthrough + int.from_bytes(edge[1:], "little", signed=True)
    inside = fallthrough if edge[0] == 0x77 else taken
    if inside != destination or taken == fallthrough:
        return None
    if register is SwitchIndex8616.AX and compare[:1] == b"\x3d" and len(compare) == 3:
        return int.from_bytes(compare[1:], "little") + 1
    modrm = {SwitchIndex8616.AX: 0xf8, SwitchIndex8616.BX: 0xfb}
    if len(compare) == 3 and compare[:2] == bytes((0x83, modrm[register])):
        return int.from_bytes(compare[2:], "little", signed=True) + 1
    return None


def _read(memory: _Memory, address: int, size: int) -> bytes | None:
    """Refuse absent or short CLE memory slices."""
    try:
        data = bytes(memory.load(address, size))
    except KeyError:
        return None
    return data if len(data) == size else None


def _closed_guard(
    inventory: InstructionReachabilityEvidence8616, dispatch: DirectCapstoneBlock8616,
    register: SwitchIndex8616, count: int,
) -> SwitchGuard8616 | None:
    """Reject new bypasses or splits introduced by the recovered table arms."""
    incoming = {source for source, target in inventory.successor_edges if target == dispatch.addr}
    if len(incoming) != 1:
        return None
    blocks = {block.addr: block for block in inventory.blocks if isinstance(block, DirectCapstoneBlock8616)}
    guard = blocks.get(incoming.pop())
    transfer = blocks.get(dispatch.addr)
    if (guard is None or transfer is None or transfer.bytes != dispatch.bytes
            or _count(guard, dispatch.addr, register) != count):
        return None
    return SwitchGuard8616(guard.addr, dispatch.addr, _rows(transfer)[-1].address, register)


def collect_switch_inventory_8616(
    project: object, *, entry: int, region_start: int, region_end: int, selector: int,
) -> SwitchInventory8616:
    """Retry a single unresolved near dispatch under a caller-supplied CS hypothesis."""
    raw = collect_instruction_reachability_8616(
        project, entry=entry, region_start=region_start, region_end=region_end,
    )
    base = selector << 4
    if not 0 <= selector <= 0xffff or not base <= region_start < region_end <= base + _SEGMENT_BYTES:
        return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.SELECTOR)
    blocks = tuple(block for block in raw.blocks if isinstance(block, DirectCapstoneBlock8616))
    candidates = [block for block in blocks if block.addr in raw.unresolved_block_addrs]
    if len(candidates) != 1 or len(raw.unresolved_block_addrs) != 1:
        return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.DISPATCH)
    dispatch = candidates[0]
    register = _compared_register(dispatch)
    if register is None:
        return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.DISPATCH)
    guards = [block for block in blocks if (block.addr, dispatch.addr) in raw.successor_edges]
    if len(guards) != 1:
        return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.GUARD)
    guard = guards[0]
    count = _count(guard, dispatch.addr, register)
    if count is None or count < 2:
        return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.GUARD)
    memory = cast(_Project, project).loader.memory
    for block in (guard, dispatch):
        if _read(memory, block.addr, block.size) != block.bytes:
            return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.SOURCE)
    terminal = _rows(dispatch)[-1]
    table = base + int.from_bytes(terminal.bytes[-2:], "little")
    size = count * _WORD_BYTES
    data = _read(memory, table, size) if table + size <= base + _SEGMENT_BYTES else None
    if data is None:
        return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.TABLE, table)
    words = tuple(int.from_bytes(data[i:i+2], "little") for i in range(0, size, _WORD_BYTES))
    targets = tuple(base + word for word in words)
    if any(not region_start <= addr < region_end or table <= addr < table + size for addr in targets):
        return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.TARGET, table, words)
    edges = tuple(ConditionalIndirectEdge8616(dispatch.addr, terminal.address, addr) for addr in targets)
    inventory = collect_instruction_reachability_8616(
        project, entry=entry, region_start=region_start, region_end=region_end, conditional_edges=edges,
    )
    return _finish_inventory(raw, inventory, selector, table, words, dispatch, register)


def _finish_inventory(
    raw: InstructionReachabilityEvidence8616, inventory: InstructionReachabilityEvidence8616,
    selector: int, table: int, words: tuple[int, ...],
    dispatch: DirectCapstoneBlock8616, register: SwitchIndex8616,
) -> SwitchInventory8616:
    """Publish the conditional edges only under a guard that survives partitioning."""
    if not inventory.inventory_complete:
        return SwitchInventory8616(inventory, selector, SwitchInventoryFailure8616.INCOMPLETE, table, words)
    closed = _closed_guard(inventory, dispatch, register, len(words))
    if closed is None:
        return SwitchInventory8616(raw, selector, SwitchInventoryFailure8616.GUARD, table, words)
    return SwitchInventory8616(inventory, selector, None, table, words, closed)


def mapped_switch_edges_8616(
    project: object, entry: int, selector: int | None,
) -> tuple[ConditionalIndirectEdge8616, ...]:
    """Offer only a closed conditional inventory within this loaded CS window."""
    from .frontend_function_boundary import _MappedImage8616, _MappedProject8616

    if type(selector) is not int:
        return ()
    loader = cast(_MappedProject8616, project).loader
    image = cast(_MappedImage8616 | None, loader.find_object_containing(entry))
    if image is None:
        return ()
    base = selector << 4
    start = max(base, image.min_addr)
    end = min(base + _SEGMENT_BYTES, image.max_addr + 1)
    if not start <= entry < end:
        return ()
    result = collect_switch_inventory_8616(
        project, entry=entry, region_start=start, region_end=end, selector=selector,
    )
    return result.inventory.conditional_edges if result.failure is None else ()
