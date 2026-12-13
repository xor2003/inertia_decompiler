# cython: language_level=3, infer_types=True
"""Normalize shared decoded suffixes without erasing uncertain evidence.

Layer: Frontend.
Responsibility: assign contiguous instruction-boundary suffixes to their exact
decoded owner and retarget proven prefixes before publishing a bounded CFG.
Conflicting bytes, decode boundaries, edges or extents remain typed refusals;
their original blocks and edges are preserved for diagnostics.
"""

from __future__ import annotations

import dataclasses
import operator
from bisect import bisect_right
from collections.abc import Collection, Iterable, Sequence
from enum import StrEnum
from typing import Protocol, cast

import cython

from .frontend_capstone_block import DirectCapstoneBlock8616


class _InstructionBoundary8616(Protocol):
    """Address and extent supplied by the third-party decoder."""

    address: cython.longlong
    size: cython.longlong


class _CapstoneBoundary8616(Protocol):
    """Instruction inventory supplied by a decoded block."""

    insns: Sequence[object]


class _BlockBoundary8616(Protocol):
    """Read-only decoded block surface used at the backend boundary."""

    addr: cython.longlong
    size: cython.longlong
    bytes: object
    capstone: _CapstoneBoundary8616


class FrontendBlockPartitionFailure8616(StrEnum):
    """Reason an exact instruction partition could not be proven."""

    BLOCK_OUTSIDE_REGION = "block_outside_region"
    DECODE_NOT_CONTIGUOUS = "decode_not_contiguous"
    MID_INSTRUCTION_ENTRY = "mid_instruction_entry"
    SUFFIX_EXTENT_CONFLICT = "suffix_extent_conflict"
    SUFFIX_DECODE_CONFLICT = "suffix_decode_conflict"
    BYTE_EVIDENCE_MISSING = "byte_evidence_missing"
    SUFFIX_BYTES_CONFLICT = "suffix_bytes_conflict"
    SUCCESSOR_CONFLICT = "successor_conflict"


@dataclasses.dataclass(frozen=True, )
class FrontendBlockPartitionFact8616:
    """One retained, partitioned or refused decoded block identity."""

    block_addr: cython.longlong
    suffix_addr: int | None = None
    failure: FrontendBlockPartitionFailure8616 | None = None
    alternate_entry_addr: int | None = None


@dataclasses.dataclass(frozen=True, )
class FrontendBlockPartitionArtifact8616:
    """Immutable partition result with closed per-block evidence accounting."""

    blocks: tuple[object, ...]
    successor_edges: tuple[tuple[int, int], ...]
    facts: tuple[FrontendBlockPartitionFact8616, ...]
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong

    @property
    def complete(self) -> cython.bint:
        """Return whether every collected decoded block has a proven owner."""
        return (
            self.raw_fact_count > 0
            and self.raw_fact_count == self.normalized_fact_count == self.classified_fact_count
            and operator.eq(self.classified_fact_count, self.materialized_count + self.failure_count)
            and self.failure_count == 0
        )


@dataclasses.dataclass(frozen=True, )
class _DecodedBlockView8616:
    """Request-local view over immutable decoder evidence."""

    block: object
    addr: cython.longlong
    end: cython.longlong
    instructions: tuple[object, ...]
    instruction_extents: tuple[tuple[int, int], ...]


def _decoded_view_8616(block: object) -> _DecodedBlockView8616:
    """Read the narrow third-party block surface once per partition pass."""
    boundary = cast(_BlockBoundary8616, block)
    instructions = tuple(boundary.capstone.insns)
    return _DecodedBlockView8616(
        block, boundary.addr, boundary.addr + boundary.size, instructions,
        tuple((cast(_InstructionBoundary8616, item).address,
               cast(_InstructionBoundary8616, item).size) for item in iter(instructions)),
    )


@cython.ccall
def _extent_failure_8616(
    view: _DecodedBlockView8616, region_start: cython.longlong, region_end: cython.longlong,
) -> FrontendBlockPartitionFailure8616 | None:
    """Refuse region spill and missing or noncontiguous instruction extents."""
    address: object
    size: object
    if not region_start <= view.addr < view.end <= region_end:
        return FrontendBlockPartitionFailure8616.BLOCK_OUTSIDE_REGION
    position = view.addr
    for address, size in view.instruction_extents:
        if address != position or size <= 0:
            return FrontendBlockPartitionFailure8616.DECODE_NOT_CONTIGUOUS
        position += size
    if operator.ne(position, view.end):
        return FrontendBlockPartitionFailure8616.DECODE_NOT_CONTIGUOUS
    return None


@cython.ccall
def _block_bytes_8616(view: _DecodedBlockView8616) -> bytes | None:
    """Read exact bytes only when a partition actually requires byte proof."""
    try:
        code = cast(_BlockBoundary8616, view.block).bytes
    except AttributeError:
        return None
    return code if isinstance(code, bytes) and operator.eq(len(code), view.end - view.addr) else None


@cython.ccall
def _suffix_failure_8616(
    source: _DecodedBlockView8616,
    suffix: _DecodedBlockView8616,
    split_index: cython.longlong,
    outgoing: dict[int, tuple[int, ...]],
) -> FrontendBlockPartitionFailure8616 | None:
    """Require the same decoded tail, bytes and terminal edge census."""
    source_code: bytes | None
    suffix_code: bytes | None
    if operator.ne(source.end, suffix.end):
        return FrontendBlockPartitionFailure8616.SUFFIX_EXTENT_CONFLICT
    if operator.ne(source.instruction_extents[split_index:], suffix.instruction_extents):
        return FrontendBlockPartitionFailure8616.SUFFIX_DECODE_CONFLICT
    source_code = _block_bytes_8616(source)
    suffix_code = _block_bytes_8616(suffix)
    if source_code is None or suffix_code is None:
        return FrontendBlockPartitionFailure8616.BYTE_EVIDENCE_MISSING
    if operator.ne(source_code[suffix.addr - source.addr:], suffix_code):
        return FrontendBlockPartitionFailure8616.SUFFIX_BYTES_CONFLICT
    if operator.ne(outgoing[source.addr], outgoing[suffix.addr]):
        return FrontendBlockPartitionFailure8616.SUCCESSOR_CONFLICT
    return None


def _partition_one_8616(
    source: _DecodedBlockView8616,
    suffix: _DecodedBlockView8616 | None,
    outgoing: dict[int, tuple[int, ...]],
    region_start: cython.longlong,
    region_end: cython.longlong,
) -> tuple[object, tuple[cython.longlong, ...], FrontendBlockPartitionFact8616]:
    """Retain one block or partition its prefix using a byte-proven suffix."""
    code: bytes | None
    failure: FrontendBlockPartitionFailure8616 | None
    failure = _extent_failure_8616(source, region_start, region_end)
    if failure is not None:
        return source.block, outgoing[source.addr], FrontendBlockPartitionFact8616(source.addr, failure=failure)
    if suffix is None or suffix.addr >= source.end:
        return source.block, outgoing[source.addr], FrontendBlockPartitionFact8616(source.addr)
    instruction_addrs = tuple(address for address, _size in iter(source.instruction_extents))
    if suffix.addr not in instruction_addrs:
        return source.block, outgoing[source.addr], FrontendBlockPartitionFact8616(
            source.addr, suffix.addr, FrontendBlockPartitionFailure8616.MID_INSTRUCTION_ENTRY,
        )
    split_index = instruction_addrs.index(suffix.addr)
    failure = _suffix_failure_8616(source, suffix, split_index, outgoing)
    if failure is not None:
        return source.block, outgoing[source.addr], FrontendBlockPartitionFact8616(source.addr, suffix.addr, failure)
    code = _block_bytes_8616(source)
    assert code is not None, "proven suffix lost exact source bytes"
    prefix_size = suffix.addr - source.addr
    prefix = DirectCapstoneBlock8616(
        source.addr, prefix_size, code[:prefix_size], source.instructions[:split_index],
    )
    return prefix, (suffix.addr,), FrontendBlockPartitionFact8616(source.addr, suffix.addr)


def _independent_join_8616(
    source: _DecodedBlockView8616,
    alternate: _DecodedBlockView8616,
    join: _DecodedBlockView8616,
    outgoing: dict[int, tuple[int, ...]],
    region_start: int,
    region_end: int,
) -> bool:
    """Require two byte-consistent streams and an independently discovered common tail.

    Only the last instruction before the join may span the alternate entry.
    Neither prefix can fall through to the other's entry. Both must reprove
    the complete tail and its terminal edges at the same instruction head.
    """
    if not any(start < alternate.addr < start + size == join.addr for start, size in source.instruction_extents):
        return False
    if _extent_failure_8616(join, region_start, region_end) is not None:
        return False
    if _extent_failure_8616(alternate, region_start, region_end) is not None:
        return False
    left = _block_bytes_8616(source)
    right = _block_bytes_8616(alternate)
    if left is None or right is None or left[alternate.addr - source.addr:] != right:
        return False
    _, _, fact = _partition_one_8616(alternate, join, outgoing, region_start, region_end)
    return fact.failure is None and fact.suffix_addr == join.addr


def partition_decoded_blocks_8616(
    blocks: Iterable[object],
    successor_edges: Collection[tuple[int, int]],
    *,
    region_start: cython.longlong,
    region_end: cython.longlong,
) -> FrontendBlockPartitionArtifact8616:
    """Normalize aligned shared tails, retaining every unproven block and edge.

    Discovery may visit a prefix before discovering an entry into its tail.
    This publication pass uses the final entry census, not traversal order.
    It does not re-decode blocks or alter the request-local decode cache.
    """
    view: _DecodedBlockView8616
    views = tuple(sorted((_decoded_view_8616(block) for block in iter(blocks)), key=lambda view: view.addr))
    addresses = tuple(view.addr for view in iter(views))
    views_by_addr = {view.addr: view for view in iter(views)}
    if operator.ne(len(views_by_addr), len(views)):
        raise ValueError("decoded block partition requires unique block entries")
    outgoing = {
        address: tuple(sorted(target for source, target in iter(successor_edges) if source == address))
        for address in iter(addresses)
    }
    normalized_blocks: list[object] = []
    normalized_edges: set[tuple[cython.longlong, cython.longlong]] = set(successor_edges)
    facts: list[FrontendBlockPartitionFact8616] = []
    for view in views:
        next_index = bisect_right(addresses, view.addr)
        suffix = views[next_index] if next_index < len(views) else None
        block, targets, fact = _partition_one_8616(view, suffix, outgoing, region_start, region_end)
        if fact.failure is FrontendBlockPartitionFailure8616.MID_INSTRUCTION_ENTRY and next_index + 1 < len(views):
            join = views[next_index + 1]
            if _independent_join_8616(view, views[next_index], join, outgoing, region_start, region_end):
                block, targets, fact = _partition_one_8616(view, join, outgoing, region_start, region_end)
                if fact.failure is None:
                    fact = dataclasses.replace(fact, alternate_entry_addr=views[next_index].addr)
        normalized_blocks.append(block)
        facts.append(fact)
        if fact.suffix_addr is not None and fact.failure is None:
            normalized_edges.difference_update((view.addr, target) for target in iter(outgoing[view.addr]))
            normalized_edges.update((view.addr, target) for target in iter(targets))
    count = len(views)
    failures = sum(fact.failure is not None for fact in iter(facts))
    return FrontendBlockPartitionArtifact8616(
        tuple(normalized_blocks), tuple(sorted(normalized_edges)), tuple(facts),
        count, count, count, count - failures, failures,
    )


def reconvergent_terminal_paths_8616(
    blocks: dict[int, object],
    edges: set[tuple[int, int]],
    partition: FrontendBlockPartitionArtifact8616,
) -> tuple[int, ...]:
    """Retain distinct decodes only for an independent terminal census.

    An instruction may consume bytes that another path executes. Neither path
    can own the other as a suffix. They can still end in the identical decoded
    terminal with identical successors. Require that fact on every overlap.
    The caller must independently close the unpartitioned traversal first.
    """
    outgoing: dict[int, set[int]] = {}
    for parent, child in edges:
        outgoing.setdefault(parent, set()).add(child)
    for fact in partition.facts:
        if fact.failure is None:
            continue
        if fact.failure is not FrontendBlockPartitionFailure8616.MID_INSTRUCTION_ENTRY:
            return ()
        if fact.suffix_addr is None:
            return ()
        left = _decoded_view_8616(blocks[fact.block_addr])
        right = _decoded_view_8616(blocks[fact.suffix_addr])
        if not left.instruction_extents or not right.instruction_extents or left.end != right.end:
            return ()
        left_terminal = left.instruction_extents[len(left.instruction_extents) - 1]
        right_terminal = right.instruction_extents[len(right.instruction_extents) - 1]
        if left_terminal != right_terminal:
            return ()
        original = _block_bytes_8616(left)
        if original is None or original[right.addr - left.addr:] != _block_bytes_8616(right):
            return ()
        if outgoing.get(left.addr) != outgoing.get(right.addr):
            return ()
    return tuple(sorted(blocks))
