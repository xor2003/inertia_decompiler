# cython: language_level=3, infer_types=True
"""Prove incoming BP survives every return, including proven stack probes.

Layer: Alias.
Responsibility: consume binary-owned IR coverage and exact saved-stack-byte
lineage, then close BP effects over all supplied CFG paths. No compiler ABI,
pointer representation, call target or rendered-code inference is performed.
Owns storage identity.
Do not perform lowering, structuring, rewrite, postprocess, or CLI/reporting
work here.
"""

from __future__ import annotations

import dataclasses
import operator
from collections import Counter
from enum import StrEnum
from typing import cast

import cython

from inertia.ir.core import IRBlock, IRFunctionArtifact, MemSpace
from inertia.ir.frame_register_reaching_definition import frame_register_family_8616
from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageResult8616
from inertia.semantics.callsite_summary import CallsiteSummary8616, build_callsite_summary_inventory_8616

from .saved_stack_store_window import unproved_cross_selector_store_on_restore_path_8616
from .segment_stack_restore import (
    SegmentStackRestoreFact8616,
    SegmentStackRestoreVerdict8616,
    authenticated_call_evidence_delta_8616,
    build_x86_16_stack_register_restore_artifact_8616,
)


class BPPreservationFailure8616(StrEnum):
    """Explicit refusal reasons for whole-leaf BP preservation."""

    COVERAGE_INCOMPLETE = "coverage_incomplete"
    EXTERNAL_EFFECT = "external_effect"
    RETURN_UNPROVEN = "return_unproven"
    ENTRY_REENTERED = "entry_reentered"
    BP_CLOBBERED = "bp_clobbered"
    STORE_ALIAS_UNPROVEN = "store_alias_unproven"


@dataclasses.dataclass(frozen=True, )
class BPPreservationResult8616:
    """Exact retained body coverage and closed one-function proof accounting."""

    coverage: IRBoundaryCoverageResult8616
    failure: BPPreservationFailure8616 | None
    return_block_addrs: tuple[int, ...]
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong

    @property
    def complete(self) -> cython.bint:
        """Recheck retained evidence; counters alone never authorize an effect."""
        failure: object
        counts = (self.raw_fact_count, self.normalized_fact_count,
                  self.classified_fact_count, self.materialized_count, self.failure_count)
        if self.failure is not None or counts != (1, 1, 1, 1, 0):
            return False
        if any(type(count) is not int for count in iter(counts)):
            return False
        failure, returns = _preservation_evidence_8616(self.coverage)
        return failure is None and operator.eq(returns, self.return_block_addrs)


def _return_blocks_8616(artifact: IRFunctionArtifact) -> tuple[IRBlock, ...] | None:
    """Require every terminal block to end with exactly one final RET."""
    block: IRBlock
    exits = tuple(block for block in iter(artifact.blocks) if not block.successor_addrs)
    if not exits or any(not block.instrs or block.instrs[-1].op != "RET" for block in iter(exits)):
        return None
    for block in artifact.blocks:
        if any(item.op == "RET" for item in iter(block.instrs[:-1])):
            return None
        if block.successor_addrs and block.instrs and block.instrs[-1].op == "RET":
            return None
    return exits


@cython.ccall
def _block_preserves_8616(
    block: IRBlock, incoming: cython.bint, restores: frozenset[tuple[int, int]],
) -> cython.bint:
    """Transfer exact whole/partial BP writes, consuming proved entry restores."""
    destination: object
    instruction: object
    preserved = incoming
    family = frame_register_family_8616("bp")
    for instruction in block.instrs:
        destination = instruction.dst
        if destination is None or destination.space is not MemSpace.REG or destination.name not in family:
            continue
        preserved = bool(
            destination.name == "bp" and destination.size == instruction.size == 2
            and instruction.addr is not None
            and (block.addr, instruction.addr) in restores
        )
    return preserved


def _incoming_bp_save_sites_8616(artifact: IRFunctionArtifact) -> frozenset[cython.longlong]:
    """Keep entry-prefix sites strictly before any overlapping BP write."""
    destination: object
    entry: object
    instruction: object
    entry = next(block for block in iter(artifact.blocks) if operator.eq(block.addr, artifact.function_addr))
    sites: set[cython.longlong] = set()
    family = frame_register_family_8616("bp")
    for instruction in entry.instrs:
        destination = instruction.dst
        if destination is not None and destination.space is MemSpace.REG and destination.name in family:
            if instruction.addr is not None:
                sites.discard(instruction.addr)
            break
        if instruction.addr is not None:
            sites.add(instruction.addr)
    return frozenset(sites)


@cython.ccall
def _cross_segment_store_reaches_restore_8616(
    artifact: IRFunctionArtifact, fact: SegmentStackRestoreFact8616,
) -> cython.bint:
    """Consume the shared Alias lifetime guard for an incoming-BP restore."""
    if fact.saved_instruction_addr is None:
        return True
    return unproved_cross_selector_store_on_restore_path_8616(
        artifact, (artifact.function_addr, fact.saved_instruction_addr),
        (fact.block_addr, fact.restore_instruction_addr),
    )


def authenticated_stack_probe_body_8616(
    coverage: IRBoundaryCoverageResult8616,
    sites: frozenset[int],
) -> IRFunctionArtifact | None:
    """Rebind every requested probe to the current CALL and helper bytes.

    The detached projection is local to the solve. Only probe summaries can
    enter materialization, so proving BP cannot recurse into ordinary calls.
    Other sites still need their own callsite proofs in a scoped solve.
    """
    if not sites:
        return coverage.artifact
    boundary = coverage.boundary
    if boundary is None:
        return None
    summaries = cast(
        dict[int, CallsiteSummary8616],
        build_callsite_summary_inventory_8616(boundary, sorted(sites)),
    )
    if set(summaries) != sites or any(not summary.stack_probe_helper for summary in summaries.values()):
        return None
    # This producer also requests BP proofs for ordinary direct calls.
    from inertia.semantics.call_stack_effects import materialize_call_stack_effects_8616

    effects = materialize_call_stack_effects_8616(coverage.artifact, summaries, project=boundary.project)
    verified: set[int] = set()
    for block in effects.function.blocks:
        for instruction in block.instrs:
            if instruction.op != "CALL" or instruction.addr not in sites:
                continue
            effect = instruction.call_stack_effect
            if effect is None or not effect.complete or not effect.bp_preserved or effect.escaped_ranges:
                return None
            if authenticated_call_evidence_delta_8616(instruction, effect) is None:
                return None
            verified.add(instruction.addr)
    return effects.function if verified == sites else None


def _closed_bp_body_8616(coverage: IRBoundaryCoverageResult8616) -> IRFunctionArtifact | None:
    """Reject external effects other than uniquely addressed, authenticated probes."""
    sites: set[int] = set()
    for block in coverage.artifact.blocks:
        for row in block.instrs:
            if row.op in {"INT", "INTERRUPT", "SYSCALL", "IRET"}:
                return None
            if row.op == "CALL":
                if type(row.addr) is not int or row.addr in sites:
                    return None
                sites.add(row.addr)
    return authenticated_stack_probe_body_8616(coverage, frozenset(sites))


def _preservation_evidence_8616(
    coverage: IRBoundaryCoverageResult8616,
) -> tuple[BPPreservationFailure8616 | None, tuple[cython.longlong, ...]]:
    """Close all reachable leaf paths using Alias-owned restore identity."""
    exits: tuple[IRBlock, ...] | None
    block: IRBlock
    if not coverage.complete:
        return BPPreservationFailure8616.COVERAGE_INCOMPLETE, ()
    artifact = coverage.artifact
    if any(artifact.function_addr in block.successor_addrs for block in iter(artifact.blocks)):
        return BPPreservationFailure8616.ENTRY_REENTERED, ()
    artifact = _closed_bp_body_8616(coverage)
    if artifact is None:
        return BPPreservationFailure8616.EXTERNAL_EFFECT, ()
    exits = _return_blocks_8616(artifact)
    if exits is None:
        return BPPreservationFailure8616.RETURN_UNPROVEN, ()
    alias = build_x86_16_stack_register_restore_artifact_8616(artifact, tracked_registers=frozenset({"bp"}))
    assert alias.is_bound_to(artifact)
    incoming_save_sites = _incoming_bp_save_sites_8616(artifact)
    write_counts = Counter(
        (block.addr, item.addr) for block in iter(artifact.blocks) for item in iter(block.instrs)
        if item.dst is not None and item.dst.space is MemSpace.REG
        and item.dst.name in frame_register_family_8616("bp")
    )
    candidates = tuple(
        fact for fact in iter(alias.facts)
        if fact.verdict is SegmentStackRestoreVerdict8616.PROVEN
        and fact.restore_instruction_addr is not None
        and fact.saved_register == fact.restore_register == "bp"
        and fact.saved_instruction_addr in incoming_save_sites
        and fact.constant_value is None
        and write_counts[(fact.block_addr, fact.restore_instruction_addr)] == 1
    )
    refused = tuple(fact for fact in iter(candidates) if _cross_segment_store_reaches_restore_8616(artifact, fact))
    restores = frozenset(
        (fact.block_addr, fact.restore_instruction_addr) for fact in iter(candidates) if fact not in refused
    )
    predecessors = {block.addr: tuple(source.addr for source in iter(artifact.blocks)
                                     if block.addr in source.successor_addrs)
                    for block in iter(artifact.blocks)}
    # The complete coverage owner proves all blocks entry-reachable. Starting
    # from true gives a descending finite fixed point: each clobber propagates
    # through loops, while only an independently proved entry restore resets it.
    states = dict.fromkeys(predecessors, True)
    changed = True
    while changed:
        changed = False
        for block in artifact.blocks:
            incoming = all(states[address] for address in iter(predecessors[block.addr]))
            next_state = _block_preserves_8616(block, incoming, restores)
            if operator.ne(next_state, states[block.addr]):
                states[block.addr] = next_state
                changed = True
    returns = tuple(sorted(block.addr for block in iter(exits)))
    failure = None
    if not all(states[block.addr] for block in iter(exits)):
        failure = BPPreservationFailure8616.STORE_ALIAS_UNPROVEN if refused else BPPreservationFailure8616.BP_CLOBBERED
    return failure, returns


@cython.ccall
def prove_bp_preservation_8616(coverage: IRBoundaryCoverageResult8616) -> BPPreservationResult8616:
    """Return exact incoming-BP preservation or one atomic typed refusal."""
    failure: object
    failure, returns = _preservation_evidence_8616(coverage)
    accepted = int(failure is None)
    return BPPreservationResult8616(coverage, failure, returns, 1, 1, accepted, accepted, 1 - accepted)
