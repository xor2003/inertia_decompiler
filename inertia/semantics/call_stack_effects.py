# cython: language_level=3, infer_types=True
"""Materialize exact caller-frame effects before function memory SSA.

Layer: Semantics.
Responsibility: consume typed callsite summaries and exact IR CALL/storage facts
to prove which stable ``SS:BP`` ranges survive each call. Unknown interfaces,
pointer escape, cleanup disagreement, duplicate calls, and conflicting existing
effects are retained as typed refusals.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import dataclasses
import operator
from collections import Counter
from collections.abc import Mapping
from dataclasses import replace

import cython

from inertia.ir.core import (
    IRAddress,
    IRBlock,
    IRCallStackEffect8616,
    IRFunctionArtifact,
    IRInstr,
    IRValue,
    MemSpace,
)
from inertia.ir.frame_memory_accesses import stable_bp_memory_ranges_8616
from inertia.ir.stack_range_overlap import stack_ranges_may_overlap_8616
from inertia.semantics.callsite_summary import (
    CallsiteSummary8616,
    callsite_machine_frame_kind_8616,
)

from .bp_call_preservation import BPCallPreservationResult8616, prove_direct_bp_call_preservation_8616
from .call_register_effects import (
    SyntheticCallRegisterEffectVerdict8616,
    classify_synthetic_call_register_effect_8616,
)
from .call_return_segment import ReturnSegmentFrame8616
from .call_stack_allocation import (
    CallStackAllocationCandidate8616,
    proven_stack_probe_allocation_8616,
    resolve_call_stack_allocation_8616,
)
from .call_stack_coordinates import prove_call_stack_coordinates_8616
from .call_stack_effect_contracts import (
    CallStackEffectFact8616,
    CallStackEffectFailure8616,
    CallStackEffectStats8616,
    CallStackEffectVerdict8616,
)
from .call_stack_provenance import stack_address_offset_8616
from .compiler_helpers import (
    identify_x86_16_compiler_helper_at_8616,
    is_x86_16_stack_probe_evidence_kind_8616,
)
from .direct_near_call_target_binding import (
    DirectNearCallTargetBinding8616,
    prove_direct_near_call_target_binding_8616,
)
from .direct_ret_call_effect import prove_direct_near_ret_only_effect_8616


@dataclasses.dataclass(frozen=True, )
class CallStackEffectArtifact8616:
    """Semantics-enriched IR plus one outcome for every exact CALL."""

    function: IRFunctionArtifact
    facts: object
    stats: CallStackEffectStats8616

    @property
    def complete(self) -> cython.bint:
        """Return whether every CALL has a positive preservation proof."""
        return bool(self.stats.complete)

    def to_dict(self) -> dict[str, object]:
        """Return deterministic diagnostics without duplicating the full IR."""
        return {
            "function_addr": self.function.function_addr,
            "facts": [
                {
                    "block_addr": fact.block_addr,
                    "instr_index": fact.instr_index,
                    "callsite_addr": fact.callsite_addr,
                    "target_addr": fact.target_addr,
                    "verdict": fact.verdict.value,
                    "effect": fact.effect.to_dict(),
                    "failure": None if fact.failure is None else fact.failure.value,
                    "bp_preservation": None if fact.bp_preservation is None else {
                        "complete": fact.bp_preservation.complete,
                        "failure": None if fact.bp_preservation.failure is None else fact.bp_preservation.failure.value,
                        "body_failure": (
                            None if fact.bp_preservation.body is None or fact.bp_preservation.body.failure is None
                            else fact.bp_preservation.body.failure.value
                        ),
                        "raw_fact_count": fact.bp_preservation.raw_fact_count,
                        "normalized_fact_count": fact.bp_preservation.normalized_fact_count,
                        "classified_fact_count": fact.bp_preservation.classified_fact_count,
                        "materialized_count": fact.bp_preservation.materialized_count,
                        "failure_count": fact.bp_preservation.failure_count,
                    },
                    "target_binding": None if fact.target_binding is None else {
                        "verdict": fact.target_binding.verdict.value,
                        "failure": (
                            None if fact.target_binding.failure is None
                            else fact.target_binding.failure.value
                        ),
                    },
                }
                for fact in iter(self.facts)
            ],
            "stats": self.stats.to_dict(),
        }


@cython.ccall
def _stable_bp_ranges_8616(artifact: IRFunctionArtifact) -> object:
    """Consume both logical operands and exact execution cells from typed IR."""
    return stable_bp_memory_ranges_8616(artifact)


@cython.ccall
def _refused_effect_8616(
    ranges: object,
    failure: CallStackEffectFailure8616,
) -> tuple[IRCallStackEffect8616, CallStackEffectFailure8616]:
    """Create one explicit non-preserving call effect."""
    escaped = ranges if failure is CallStackEffectFailure8616.POINTER_ARGUMENT_MAY_ESCAPE else ()
    return IRCallStackEffect8616(escaped_ranges=escaped, complete=False), failure




@cython.ccall
def _stack_address_offsets_8616(
    summary: CallsiteSummary8616,
) -> tuple[tuple[cython.longlong, ...], CallStackEffectFailure8616 | None]:
    """Classify all exact caller-frame addresses passed by physical PUSH provenance."""
    address_break: object
    failure: object
    offset: object
    source: object
    index: object
    if operator.ne(len(summary.push_arg_sources), summary.arg_count):
        return (), CallStackEffectFailure8616.ARGUMENT_SOURCES_INCOMPLETE
    address_breaks = summary.push_arg_address_break_evidence
    if address_breaks and operator.ne(len(address_breaks), summary.arg_count):
        return (), CallStackEffectFailure8616.ARGUMENT_ADDRESS_PROVENANCE_CONFLICT
    offsets: list[cython.longlong] = []
    for index, source in enumerate(summary.push_arg_sources):
        address_break = address_breaks[index] if address_breaks else None
        if source is None and address_break is not None:
            if not address_break.complete or (
                operator.ne(len(summary.push_arg_instruction_addrs), summary.arg_count)
                or operator.ne(address_break.push_instruction_addr, summary.push_arg_instruction_addrs[index])
            ):
                return (), CallStackEffectFailure8616.ARGUMENT_ADDRESS_PROVENANCE_CONFLICT
            continue
        if address_break is not None:
            return (), CallStackEffectFailure8616.ARGUMENT_ADDRESS_PROVENANCE_CONFLICT
        offset, failure = stack_address_offset_8616(source)
        if failure is not None:
            return (), failure
        if offset is not None:
            offsets.append(offset)
    return tuple(dict.fromkeys(offsets)), None


@cython.ccall
def _range_contains_bp_offset_8616(address: IRAddress, offset: cython.longlong) -> cython.bint:
    """Compare a BP-derived argument against a range in the 16-bit coordinate."""
    pointed_byte = replace(address, offset=offset, size=1)
    return bool(stack_ranges_may_overlap_8616(address, pointed_byte))


def _allocation_effect_8616(
    summary: CallsiteSummary8616,
    ranges: tuple[IRAddress, ...],
    allocation: CallStackAllocationCandidate8616 | None = None,
    *,
    instruction: object = None,
    block: object = None,
    project: object = None,
) -> object:
    """Keep measured requests separate from instruction-bound stack effects."""
    allocation_size: int | None = summary.stack_probe_allocation_size
    if allocation_size is None and summary.stack_probe_helper:
        from .call_stack_coordinates import _measured_probe_allocation_8616

        measured = _measured_probe_allocation_8616(summary, instruction, block)
        allocation_size = measured if type(measured) is int else None
    if summary.stack_probe_helper:
        allocation_size = proven_stack_probe_allocation_8616(project, summary.target_addr, allocation_size)
    if instruction is not None and allocation_size is not None and summary.stack_probe_helper:
        from .call_stack_coordinates import _probe_body_site_8616

        if _probe_body_site_8616(project, summary, allocation_size) is None:
            return resolve_call_stack_allocation_8616(summary, allocation)
    if summary.stack_probe_helper and allocation_size is not None:
        # The registered near stack-probe pattern writes no memory: the whole
        # caller-visible effect is the measured allocation release and every
        # BP range is preserved. The coordinate proof for the same site is
        # attached by the owning pass below, re-verified against live bytes.
        return (
            IRCallStackEffect8616(
                net_stack_delta=-allocation_size,
                preserved_ranges=tuple(ranges),
                escaped_ranges=(),
                complete=True,
            ),
            None,
        )
    return resolve_call_stack_allocation_8616(summary, allocation)


def _effect_from_summary_8616(
    summary: CallsiteSummary8616,
    ranges: tuple[IRAddress, ...],
    allocation: CallStackAllocationCandidate8616 | None = None,
    *,
    instruction: object = None,
    block: object = None,
    project: object = None,
) -> object:
    """Classify caller-frame preservation from one authoritative summary."""
    allocation_effect: object
    source_failure: object
    stack_cleanup: object
    allocation_effect = _allocation_effect_8616(
        summary, ranges, allocation, instruction=instruction, block=block, project=project,
    )
    if allocation_effect is not None:
        return allocation_effect
    if summary.target_addr is None:
        return _refused_effect_8616(ranges, CallStackEffectFailure8616.TARGET_UNRESOLVED)
    if callsite_machine_frame_kind_8616(summary) is None:
        return _refused_effect_8616(ranges, CallStackEffectFailure8616.FRAME_KIND_UNKNOWN)
    if summary.return_addr is None:
        return _refused_effect_8616(ranges, CallStackEffectFailure8616.RETURN_ADDRESS_UNKNOWN)
    if summary.arg_count is None:
        return _refused_effect_8616(ranges, CallStackEffectFailure8616.ARGUMENT_COUNT_UNKNOWN)
    if operator.ne(len(summary.arg_widths), summary.arg_count) or any(width <= 0 for width in iter(summary.arg_widths)):
        return _refused_effect_8616(ranges, CallStackEffectFailure8616.ARGUMENT_WIDTHS_INCOMPLETE)
    argument_bytes = sum(summary.arg_widths)
    stack_cleanup = 0 if summary.arg_count == 0 and summary.stack_cleanup is None else summary.stack_cleanup
    if stack_cleanup is None:
        return _refused_effect_8616(ranges, CallStackEffectFailure8616.STACK_CLEANUP_UNKNOWN)
    if operator.ne(argument_bytes, stack_cleanup):
        return _refused_effect_8616(ranges, CallStackEffectFailure8616.STACK_CLEANUP_MISMATCH)
    stack_address_offsets, source_failure = _stack_address_offsets_8616(summary)
    if source_failure is not None:
        return _refused_effect_8616(ranges, source_failure)
    net_stack_delta = (
        stack_cleanup
        if stack_cleanup > 0 and summary.stack_cleanup_instruction_addr is None
        else 0
    )
    escaped_ranges = tuple(
        address
        for address in iter(ranges)
        if any(
            _range_contains_bp_offset_8616(address, offset)
            for offset in iter(stack_address_offsets)
        )
    )
    # A logical word may share independently executed byte ranges. Escape of
    # that operand forbids claiming preservation of any overlapping byte.
    escaped_ranges = tuple(address for address in iter(ranges)
                           if any(stack_ranges_may_overlap_8616(address, escaped) for escaped in iter(escaped_ranges)))
    escaped_identities = {
        (item.space, item.base, item.offset, item.size) for item in iter(escaped_ranges)
    }
    return (
        IRCallStackEffect8616(
            net_stack_delta=net_stack_delta,
            preserved_ranges=tuple(
                address
                for address in iter(ranges)
                if (address.space, address.base, address.offset, address.size)
                not in escaped_identities
            ),
            escaped_ranges=escaped_ranges,
            complete=True,
        ),
        None,
    )


@cython.ccall
def _bound_call_target_8616(
    project: object,
    block: IRBlock,
    summary: CallsiteSummary8616,
    instruction: IRInstr,
) -> tuple[cython.bint, DirectNearCallTargetBinding8616 | None]:
    """Prove the CALL control operand denotes the summary target.

    A constant operand binds by exact address equality. A symbolic operand
    binds only through the retained CS-relative continuation provenance:
    block-``next`` origin, exact operand DAG, embedded continuation constants,
    and matching mapped bytes. Anything else refuses without guessing.
    """
    target_addr: object
    target_addr = summary.target_addr
    target = instruction.args[0] if instruction.args else None
    if (
        target_addr is not None
        and isinstance(target, IRValue)
        and target.space is MemSpace.CONST
        and type(target.const) is int
        and operator.eq(target.const, target_addr)
    ):
        return True, None
    binding = prove_direct_near_call_target_binding_8616(
        project, block=block, instruction=instruction, summary=summary,
    )
    return binding.complete, binding


@cython.ccall
def _with_proven_bp_effect_8616(
    effect: IRCallStackEffect8616,
    project: object,
    summary: CallsiteSummary8616,
    instruction: IRInstr,
    block: IRBlock,
) -> tuple[
    IRCallStackEffect8616,
    BPCallPreservationResult8616 | None,
    DirectNearCallTargetBinding8616 | None,
]:
    """Join exact real-body or synthetic ABI proof with stack cleanup evidence."""
    callsite_addr: object
    callsite_addr = instruction.addr
    if callsite_addr is None or not effect.complete or project is None or operator.ne(summary.callsite_addr, callsite_addr):
        return effect, None, None
    if summary.target_addr is None:
        return effect, None, None
    if summary.stack_probe_helper:
        # The registered stack-probe patterns (both near and far) transfer only
        # sp/bx/cx (and dx on the far form) plus flags: the incoming BP word
        # provably survives. Re-verify the pattern on live bytes so a changed
        # helper body revokes the preservation instead of borrowing the label.
        evidence = identify_x86_16_compiler_helper_at_8616(project, summary.target_addr)
        if evidence is not None and is_x86_16_stack_probe_evidence_kind_8616(evidence.kind):
            return replace(effect, bp_preserved=True), None, None
    bound, binding = _bound_call_target_8616(project, block, summary, instruction)
    if not bound:
        return effect, None, binding
    real_body = prove_direct_near_ret_only_effect_8616(
        project, callsite_addr, summary.return_addr, summary.target_addr,
        callsite_machine_frame_kind_8616(summary),
    )
    if real_body.complete:
        return replace(effect, bp_preserved=True), None, binding
    proof = classify_synthetic_call_register_effect_8616(
        project, callsite_addr=callsite_addr, target_addr=summary.target_addr, register="bp",
    )
    proven = proof.closes_evidence and proof.verdict is SyntheticCallRegisterEffectVerdict8616.PRESERVED
    if proven:
        return replace(effect, bp_preserved=True), None, binding
    body = prove_direct_bp_call_preservation_8616(
        project, callsite_addr, summary.return_addr, summary.target_addr,
        callsite_machine_frame_kind_8616(summary),
    )
    return (replace(effect, bp_preserved=True) if body.complete else effect), body, binding


@cython.ccall
def _with_return_frame_and_coordinates_8616(
    effect: IRCallStackEffect8616,
    failure: object,
    summary: CallsiteSummary8616,
    instruction: IRInstr,
    block: IRBlock,
    *,
    project: object,
    frame: object,
) -> IRCallStackEffect8616:
    """Apply the linked-return adjustment and attach the coordinate proof.

    The coordinate decomposition is the independently evidenced source for the
    owned SP projection: a proven ``net_sp_delta`` derives ``net_stack_delta``
    instead of the summary's conflated cleanup hint, while partial contracts
    keep their per-field refusals attached to the effect. A refused
    project-bearing proof cannot leave the caller-cleanup-conflated guess in
    place: without proven callee evidence the post-call SP is unknown.
    """
    adjustment: object
    if failure is None and frame is not None and operator.eq(frame.callsite_addr, instruction.addr):
        adjustment = frame.additional_return_bytes
        if adjustment is not None and effect.net_stack_delta is not None:
            effect = replace(effect, net_stack_delta=effect.net_stack_delta + adjustment)
    if project is None:
        return effect
    coordinates = prove_call_stack_coordinates_8616(
        project, summary, instruction=instruction, block=block, return_frame=frame,
    )
    if coordinates.has_proven_sp_delta:
        effect = replace(effect, net_stack_delta=coordinates.net_sp_delta)
    elif coordinates.refusals:
        effect = replace(effect, net_stack_delta=None)
    return replace(effect, stack_coordinates=coordinates)


def materialize_call_stack_effects_8616(
    artifact: IRFunctionArtifact,
    summaries: Mapping[cython.longlong, CallsiteSummary8616],
    *,
    project: object | None = None,
    allocation_candidates: Mapping[int, CallStackAllocationCandidate8616] | None = None,
    return_segment_frames: Mapping[int, ReturnSegmentFrame8616] | None = None,
) -> CallStackEffectArtifact8616:
    """Attach one summary-derived stack effect to every exact IR CALL."""
    failure: object
    summary: object
    block: object
    instr_index: object
    instruction: object
    ranges = _stable_bp_ranges_8616(artifact)
    call_addresses = tuple(
        instruction.addr
        for block in iter(artifact.blocks)
        for instruction in iter(block.instrs)
        if instruction.op == "CALL"
    )
    address_counts = Counter(address for address in iter(call_addresses) if address is not None)
    facts: list[CallStackEffectFact8616] = []
    rewritten_blocks: list[IRBlock] = []
    for block in artifact.blocks:
        rewritten: list[IRInstr] = []
        for instr_index, instruction in enumerate(block.instrs):
            if instruction.op != "CALL":
                rewritten.append(instruction)
                continue
            summary = summaries.get(instruction.addr) if instruction.addr is not None else None
            target_addr = None if summary is None else summary.target_addr
            bp_preservation = None
            target_binding = None
            if instruction.addr is None:
                effect, failure = _refused_effect_8616(
                    ranges,
                    CallStackEffectFailure8616.CALL_ADDRESS_MISSING,
                )
            elif address_counts[instruction.addr] != 1:
                effect, failure = _refused_effect_8616(
                    ranges,
                    CallStackEffectFailure8616.DUPLICATE_CALL_ADDRESS,
                )
            elif summary is None:
                effect, failure = _refused_effect_8616(
                    ranges,
                    CallStackEffectFailure8616.SUMMARY_MISSING,
                )
            else:
                allocation = allocation_candidates.get(instruction.addr) if allocation_candidates is not None else None
                effect, failure = _effect_from_summary_8616(
                    summary, ranges, allocation, instruction=instruction, block=block, project=project,
                )
                effect, bp_preservation, target_binding = _with_proven_bp_effect_8616(
                    effect, project, summary, instruction, block,
                )
                frame = return_segment_frames.get(instruction.addr) if return_segment_frames is not None else None
                effect = _with_return_frame_and_coordinates_8616(
                    effect, failure, summary, instruction, block,
                    project=project, frame=frame,
                )
            if instruction.call_stack_effect is not None and operator.ne(instruction.call_stack_effect, effect):
                effect, failure = _refused_effect_8616(
                    ranges,
                    CallStackEffectFailure8616.EXISTING_EFFECT_CONFLICT,
                )
            verdict = (
                CallStackEffectVerdict8616.PROVEN
                if failure is None
                else CallStackEffectVerdict8616.UNKNOWN_REFUSE
            )
            facts.append(
                CallStackEffectFact8616(
                    block.addr,
                    instr_index,
                    instruction.addr,
                    target_addr,
                    verdict,
                    effect,
                    failure,
                    bp_preservation,
                    target_binding,
                )
            )
            rewritten.append(
                replace(instruction, call_stack_effect=effect)
            )
        rewritten_blocks.append(
            IRBlock(block.addr, tuple(rewritten), block.refusals, block.successor_addrs)
        )
    raw_count = len(call_addresses)
    failure_count = sum(fact.failure is not None for fact in iter(facts))
    stats = CallStackEffectStats8616(
        raw_fact_count=raw_count,
        normalized_fact_count=len(facts),
        classified_fact_count=len(facts),
        materialized_count=len(facts),
        failure_count=failure_count,
    )
    artifact_summary = {
        **artifact.summary,
        "call_stack_effect_raw_fact_count": stats.raw_fact_count,
        "call_stack_effect_normalized_fact_count": stats.normalized_fact_count,
        "call_stack_effect_classified_fact_count": stats.classified_fact_count,
        "call_stack_effect_materialized_count": stats.materialized_count,
        "call_stack_effect_failure_count": stats.failure_count,
    }
    return CallStackEffectArtifact8616(
        replace(artifact, blocks=tuple(rewritten_blocks), summary=artifact_summary),
        tuple(facts),
        stats,
    )


__all__ = ["CallStackEffectArtifact8616", "materialize_call_stack_effects_8616"]
