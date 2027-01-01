# cython: language_level=3, infer_types=True
"""Build exact function boundaries from bounded binary reachability.

Layer: Frontend.
Responsibility: turn a proven executable range and entry into one immutable
function boundary whose blocks and instructions come from the closed Frontend
reachability census. This module does not infer signatures, types, aliases, or
structured control flow.
"""

from __future__ import annotations

import dataclasses
import operator
from bisect import bisect_right
from dataclasses import field
from typing import Protocol, cast

import cython

from .frontend_capstone_block import DirectCapstoneBlock8616
from .frontend_instruction_reachability import (
    ConditionalIndirectEdge8616,
    collect_instruction_reachability_8616,
)
from .frontend_near_return_continuation import (
    NearCallFramePremise8616,
    NearReturnContinuationArtifact8616,
    prove_near_return_continuations_8616,
)

__all__ = [
    "ConditionalReturnEdge8616",
    "ExactFunctionRangeBoundary8616",
    "bounded_entry_function_boundary_8616",
    "exact_function_range_boundary_8616",
    "mapped_entry_function_boundary_8616",
    "partitioned_function_boundary_8616",
]


@dataclasses.dataclass(frozen=True)
class ConditionalReturnEdge8616(ConditionalIndirectEdge8616):
    """An invocation-specific exit assumption requiring independent IR replay."""

    callsite_addr: int
    data_offset: int


@dataclasses.dataclass(frozen=True, )
class ExactFunctionRangeBoundary8616:
    """One binary-framed inventory; conditional edges retain IR proof obligations.

    ``conditional_edges`` authorizes decoding only. Raw IR must retain their
    pending markers until an invocation-bound semantic owner discharges them.
    """

    project: object = field(compare=False, repr=False)
    addr: cython.longlong
    size: cython.longlong
    block_addrs_set: frozenset[int]
    reachable_instruction_addrs: frozenset[int]
    successor_edges: tuple[tuple[int, int], ...]
    blocks: tuple[object, ...] = field(default=(), compare=False, repr=False)
    info: dict[str, object] = field(default_factory=dict, compare=False, repr=False)
    near_return_continuations: NearReturnContinuationArtifact8616 | None = field(
        default=None, compare=False, repr=False
    )

    decode_lower_bound: int | None = None
    conditional_edges: tuple[ConditionalIndirectEdge8616, ...] = ()

    @property
    def decode_start(self) -> cython.longlong:
        """Return the independently supplied lower decoding bound."""
        return self.addr if self.decode_lower_bound is None else self.decode_lower_bound

    @property
    def decode_end(self) -> cython.longlong:
        """Return the exclusive upper decoding bound, independent of entry."""
        return self.addr + self.size

    @property
    def predecessors_by_block(self) -> dict[cython.longlong, frozenset[cython.longlong]]:
        """Project the closed Frontend edge census as predecessor identities."""
        return {
            block_addr: frozenset(
                source for source, target in iter(self.successor_edges) if target == block_addr
            )
            for block_addr in iter(self.block_addrs_set)
        }

    @property
    def successors_by_block(self) -> dict[int, tuple[int, ...]]:
        """Keep terminal blocks and the directed edges of the same closed census."""
        targets: dict[int, list[int]] = {address: [] for address in self.block_addrs_set}
        for source, target in self.successor_edges:
            targets[source].append(target)
        return {address: tuple(dict.fromkeys(values)) for address, values in targets.items()}


class _RecoveredBlock8616(Protocol):
    """Block bounds supplied by a recovered angr function."""

    addr: int
    size: int


class _RecoveredFunction8616(Protocol):
    """Recovered function membership before normalizing internal entries."""

    addr: int
    block_addrs_set: set[int]
    blocks: tuple[_RecoveredBlock8616, ...]


def partitioned_function_boundary_8616(
    project: object, function: object, entry: int,
) -> ExactFunctionRangeBoundary8616 | None:
    """Select a complete prefix/suffix partition for a recovered multi-entry block.

    Bound decoding by a declared range or verified recovered block bytes.
    Only the binary census establishes an interior entry. Never drop a retained block or combine conflicting
    bounds. Ordinary single-entry functions keep their original graph.
    """
    from .declared_function_entry import declared_function_extent_regions_8616

    if isinstance(function, ExactFunctionRangeBoundary8616):
        return function if function.addr == entry else None
    regions = set(declared_function_extent_regions_8616(project, entry))
    if len(regions) > 1:
        return None
    if regions:
        start, end = regions.pop()
        boundary = bounded_entry_function_boundary_8616(project, entry, start, end)
    else:
        from .frontend_boundary_transport import capture_function_boundary_8616, restore_function_boundary_8616

        witness = capture_function_boundary_8616(project, function)
        if witness is None or witness.entry != entry:
            return None
        boundary = restore_function_boundary_8616(project, witness)
    if boundary is None:
        return None
    return _verified_interior_partition_8616(function, boundary)


def _verified_interior_partition_8616(
    function: object, boundary: ExactFunctionRangeBoundary8616,
) -> ExactFunctionRangeBoundary8616 | None:
    """Preserve the recovered owner and all its existing nodes before splitting."""
    recovered = cast(_RecoveredFunction8616, function)
    addresses = sorted(boundary.block_addrs_set)
    try:
        if recovered.addr != boundary.addr:
            return None
        if not boundary.block_addrs_set.issuperset(recovered.block_addrs_set):
            return None
        for block in recovered.blocks:
            next_index = bisect_right(addresses, block.addr)
            if next_index < len(addresses) and addresses[next_index] < block.addr + block.size:
                return boundary
    except AttributeError:
        # A partial angr function may lack its block inventory.
        return None
    return None


@cython.ccall
def exact_function_range_boundary_8616(
    project: object,
    start: cython.longlong,
    end: cython.longlong,
    *,
    premise: NearCallFramePremise8616 | None = None,
    conditional_edges: tuple[ConditionalIndirectEdge8616, ...] = (),
) -> ExactFunctionRangeBoundary8616 | None:
    """Materialize a range only when every reachable block is classified.

    ``premise`` is the independently supplied source-bound entry-frame
    premise: a proven near-CALL row binds ``SS:[SP]`` to its return word
    for this exact head, so an indirect terminal that demonstrably
    transfers to that word is a closed return edge. The proof runs over
    the already-decoded census — never bytes, names, or helpers — and
    only a fully proven candidate discharges its unresolved terminal;
    every unproven terminal keeps reachability incomplete. The
    premise-derived artifact rides the returned boundary so IR import
    and the scoped continuation view can re-authenticate the identical
    provenance without re-deriving it.
    ``conditional_edges`` supplies the caller's independently
    authenticated indirect-edge assumptions; they complete the decoding
    inventory only and ride the boundary for pending raw IR import.
    """
    if not isinstance(start, int) or not isinstance(end, int) or end <= start:
        return None
    return _bounded_entry_function_boundary_8616(project, start, start, end, premise, conditional_edges)


@cython.ccall
def bounded_entry_function_boundary_8616(
    project: object,
    entry: cython.longlong,
    decode_start: cython.longlong,
    decode_end: cython.longlong,
) -> ExactFunctionRangeBoundary8616 | None:
    """Close an independent entry inside supplied executable decoding bounds.

    A caller supplies authority for the entry and bounds, such as verified
    block-byte witnesses. Only complete native reachability becomes a boundary;
    this route carries no invocation premise or conditional return authority.
    Consumers remain responsible for checking that decoded extents belong to
    their supplied witness rather than merely its enclosing interval.
    """
    if (
        type(entry) is not int
        or type(decode_start) is not int
        or type(decode_end) is not int
        or not 0 <= decode_start <= entry < decode_end
    ):
        return None
    return _bounded_entry_function_boundary_8616(
        project, entry, decode_start, decode_end, None
    )


def _pending_return_matches_8616(
    edge: ConditionalReturnEdge8616, premise: NearCallFramePremise8616 | None,
    entry: int, blocks: tuple[object, ...],
) -> bool:
    """Check the exact frame coordinates and native terminal before stopping inventory."""
    from .frontend_near_return_continuation import _block_facts_8616, _direct_data_offset_8616

    if (premise is None or premise.callee_addr != entry or premise.callsite_addr != edge.callsite_addr
            or premise.return_addr != edge.target_addr):
        return False
    for block in blocks:
        if type(block) is not DirectCapstoneBlock8616 or block.addr != edge.block_addr:
            continue
        rows = _block_facts_8616(block)
        if not rows:
            return False
        last = rows[-1]
        return (
            last.address == edge.instruction_addr and last.mnemonic == "jmp" and not last.decode_failed
            and len(last.operands) == 1 and _direct_data_offset_8616(last, last.operands[0], 2) == edge.data_offset
        )
    return False


def _pending_return_heads_8616(
    project: object, entry: int, lower: int, end: int, edge: ConditionalReturnEdge8616,
    premise: NearCallFramePremise8616 | None,
) -> frozenset[int]:
    """Map raw blocks to the one pending exit through proven shared suffixes.

    Reachability sees unpartitioned blocks first. An earlier head may
    include the very same indirect JMP as the canonical tail. Never
    discharge a distinct terminal or a failed partition.
    """
    raw = collect_instruction_reachability_8616(
        project, entry=entry, region_start=lower, region_end=end,
    )
    partition = raw.block_partition
    if partition is None or partition.failure_count or not _pending_return_matches_8616(edge, premise, entry, raw.blocks):
        return frozenset()
    heads = {edge.block_addr}
    for fact in sorted(partition.facts, key=operator.attrgetter("block_addr"), reverse=True):
        if fact.suffix_addr in heads:
            heads.add(fact.block_addr)
    return frozenset(heads.intersection(raw.unresolved_block_addrs))


@cython.ccall
def _bounded_entry_function_boundary_8616(
    project: object,
    entry: cython.longlong,
    lower: cython.longlong,
    end: cython.longlong,
    premise: NearCallFramePremise8616 | None,
    conditional_edges: tuple[ConditionalIndirectEdge8616, ...] = (),
) -> ExactFunctionRangeBoundary8616 | None:
    """Close the entry census within independently supplied decoding bounds.

    Entry identity remains distinct from the mapped image's decoding floor.
    Exact-range callers supply their start for both coordinates; mapped callers
    permit backward direct edges while retaining every unresolved obligation.
    """
    exits = [edge for edge in conditional_edges if isinstance(edge, ConditionalReturnEdge8616)]
    if exits and len(conditional_edges) != 1:
        return None
    heads = _pending_return_heads_8616(project, entry, lower, end, exits[0], premise) if exits else frozenset()
    reachability = collect_instruction_reachability_8616(
        project, entry=entry, region_start=lower, region_end=end,
        conditional_edges=() if exits else conditional_edges, proven_return_block_addrs=heads,
    )
    if exits and (not reachability.inventory_complete
                  or not _pending_return_matches_8616(exits[0], premise, entry, reachability.blocks)):
        return None
    continuations: NearReturnContinuationArtifact8616 | None = None
    if not reachability.inventory_complete and reachability.blocks:
        continuations = prove_near_return_continuations_8616(
            reachability.blocks,
            reachability.successor_edges,
            entry=entry,
            premise=premise,
        )
        if continuations.proven_block_addrs:
            reachability = collect_instruction_reachability_8616(
                project,
                entry=entry,
                region_start=lower,
                region_end=end,
                proven_return_block_addrs=continuations.proven_block_addrs,
                conditional_edges=conditional_edges,
            )
    if not reachability.inventory_complete or not reachability.reachable_block_addrs:
        return None
    return ExactFunctionRangeBoundary8616(
        project=project,
        addr=entry,
        size=end - entry,
        block_addrs_set=frozenset(reachability.reachable_block_addrs),
        reachable_instruction_addrs=frozenset(reachability.reachable_instruction_addrs),
        successor_edges=reachability.successor_edges,
        blocks=reachability.blocks,
        near_return_continuations=continuations,
        decode_lower_bound=lower,
        conditional_edges=conditional_edges,
    )


class _MappedImage8616(Protocol):
    """Third-party loaded-object bounds, inclusive at the upper endpoint."""

    min_addr: cython.longlong
    max_addr: cython.longlong


class _MappedMemory8616(Protocol):
    """Live loader bytes required to authenticate a native boundary census."""

    def load(self, address: cython.longlong, size: cython.longlong) -> bytes:
        """Read the requested mapped span or raise KeyError for a missing span."""
        ...


class _MappedLoader8616(Protocol):
    """Third-party object lookup for an independently proved entry address."""

    memory: _MappedMemory8616

    def find_object_containing(self, address: cython.longlong) -> object | None:
        """Return the loaded image owning this coordinate."""
        ...


class _MappedProject8616(Protocol):
    """Minimal loader boundary; reachability stays with its existing owner."""

    loader: _MappedLoader8616


@cython.ccall
def _mapped_native_bytes_current_8616(
    project: object, blocks: tuple[DirectCapstoneBlock8616, ...],
) -> cython.bint:
    """Reject stale decoded-block inventory entries using current loader bytes."""
    block: DirectCapstoneBlock8616
    memory = cast(_MappedProject8616, project).loader.memory
    for block in blocks:
        try:
            current = bytes(memory.load(block.addr, block.size))
        except KeyError:
            return False
        if operator.ne(len(current), block.size) or operator.ne(current, block.code):
            return False
    return True


@cython.ccall
def _mapped_native_blocks_8616(
    boundary: ExactFunctionRangeBoundary8616,
) -> tuple[DirectCapstoneBlock8616, ...] | None:
    """Select exact owned native blocks; foreign backend surfaces keep their range."""
    block: object
    blocks: list[DirectCapstoneBlock8616] = []
    for block in boundary.blocks:
        if type(block) is not DirectCapstoneBlock8616:
            return None
        blocks.append(block)
    return tuple(blocks) if blocks else None


def _tight_mapped_boundary_8616(
    project: object, boundary: ExactFunctionRangeBoundary8616, lower: cython.longlong,
    premise: NearCallFramePremise8616 | None,
    conditional_edges: tuple[ConditionalIndirectEdge8616, ...],
) -> ExactFunctionRangeBoundary8616 | None:
    """Reprove closure at the discovered instruction extent, retaining backward reach.

    Image padding only bounds discovery. A second native census must establish
    the tighter boundary independently; the first census is not trimmed or
    republished. Changed bytes, open paths and failed conditional premises may
    therefore refuse instead of inheriting the discovery's completeness.
    """
    blocks: tuple[DirectCapstoneBlock8616, ...] | None
    current_blocks: tuple[DirectCapstoneBlock8616, ...] | None
    refined: ExactFunctionRangeBoundary8616 | None
    blocks = _mapped_native_blocks_8616(boundary)
    if blocks is None:
        return boundary
    end = max(block.addr + block.size for block in iter(blocks))
    if not boundary.addr < end <= boundary.addr + boundary.size:
        return None
    refined = boundary
    if operator.ne(end, boundary.addr + boundary.size):
        refined = _bounded_entry_function_boundary_8616(
            project, boundary.addr, lower, end, premise, conditional_edges,
        )
    if refined is None:
        return None
    current_blocks = _mapped_native_blocks_8616(refined)
    if current_blocks is None or not _mapped_native_bytes_current_8616(project, current_blocks):
        return None
    return refined


@cython.ccall
def mapped_entry_function_boundary_8616(
    project: object,
    entry: cython.longlong,
    *,
    premise: NearCallFramePremise8616 | None = None,
    conditional_edges: tuple[ConditionalIndirectEdge8616, ...] = (),
) -> ExactFunctionRangeBoundary8616 | None:
    """Close reachable binary instructions without optional function catalogs.

    The caller must independently prove this entry, for example from a mapped
    direct CALL. The image's inclusive upper bound limits decoding; it does not
    declare the whole image to be the function. Only closed entry reachability
    becomes the boundary. Backward targets inside the mapped image are decoded;
    open paths and targets outside that image still refuse.
    ``premise`` is the caller's independently proven source-bound
    entry-frame premise; it is forwarded verbatim and never invented here.
    ``conditional_edges`` supplies decoding assumptions, never unconditional
    control evidence. They remain on the boundary for pending raw IR import.
    When discovery leaves an unused image suffix, independently reprove the
    boundary at the decoded block extent while retaining the image lower bound.
    """
    discovered: object
    image: object
    if type(entry) is not int or entry < 0:
        return None
    try:
        image = cast(_MappedProject8616, project).loader.find_object_containing(entry)
        if image is None:
            return None
        mapped = cast(_MappedImage8616, image)
        lower, upper = mapped.min_addr, mapped.max_addr
    except (AttributeError, KeyError):
        return None
    if type(lower) is not int or type(upper) is not int or not lower <= entry <= upper:
        return None
    discovered = _bounded_entry_function_boundary_8616(
        project, entry, lower, upper + 1, premise, conditional_edges
    )
    if discovered is None:
        return None
    return _tight_mapped_boundary_8616(project, discovered, lower, premise, conditional_edges)
