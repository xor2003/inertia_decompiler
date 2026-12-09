# cython: language_level=3, infer_types=True
"""Retain guarded allocation identity and requests without effect authority.

Layer: Semantics.
Responsibility: retain binary helper identity and reaching allocation operands,
refuse unproved guard continuations before Alias assigns storage identities, and
decide whether one stack-probe call carries a measured release; every consumer
projects that one release identically.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
Do not infer effects from names, requested sizes, rendered C, or source sidecars.
"""

from __future__ import annotations
import typing
import cython

from collections.abc import Mapping
from dataclasses import dataclass

from inertia.ir.core import IRCallStackEffect8616, IRFunctionArtifact, IRInstr, IRValue, MemSpace
from inertia.semantics.call_target_identity import (
    normalize_x86_16_call_target_addr_8616,
    x86_16_call_targets_equivalent_8616,
)
from inertia.semantics.callsite_summary import (
    CallsiteMachineFrameKind8616,
    CallsiteSummary8616,
)
from inertia.semantics.compiler_helpers import (
    CompilerHelperEvidenceKind8616,
    identify_x86_16_compiler_helper_at_8616,
    is_x86_16_stack_probe_evidence_kind_8616,
)

from .call_stack_effect_contracts import CallStackEffectFailure8616
from .register_value_preservation import register_value_family_8616
import dataclasses
import operator

_WORD_BYTES = 2
_WORD_LIMIT = 1 << 16
_STACK_ALLOCATION_SIGN_LIMIT = 1 << 15
_AX_FAMILY = register_value_family_8616("ax")


@dataclasses.dataclass(frozen=True, )
class CallStackAllocationCandidate8616:
    """A guarded probe call's known request provenance, frame and identity.

    STACK_PROBE pattern identity is labeling evidence only: the helper's carry
    and DS-limit guards are conditional failure exits that native executions
    reach, so identity alone never authorizes an unconditional allocation.
    Candidates exist so consumers refuse the call explicitly instead of
    falling through to the balanced zero-argument ABI. The request fields are
    None when no unclobbered constant AX write reaches the site.
    """

    callsite_addr: cython.longlong
    target_addr: cython.longlong
    value_instruction_addr: int | None
    allocation_size: int | None
    frame_kind: CallsiteMachineFrameKind8616


@cython.ccall
def resolve_call_stack_allocation_8616(
    summary: CallsiteSummary8616,
    candidate: object,
) -> object:
    """Refuse guarded allocation candidates; ordinary calls keep normal handling.

    No authenticated owner discharges the probe's failure guards, so every
    binary-backed candidate resolves as STACK_ALLOCATION_UNPROVEN.
    """
    allocation_expected = (
        candidate is not None or summary.stack_probe_helper
        or summary.stack_probe_allocation_size is not None
    )
    if allocation_expected:
        return IRCallStackEffect8616(complete=False), CallStackEffectFailure8616.STACK_ALLOCATION_UNPROVEN
    return None


@cython.ccall
def _constant_ax_write(instruction: IRInstr) -> int | None:
    """Accept a complete direct AX constant assignment, not partial arithmetic."""
    destination = instruction.dst
    source = instruction.args[0] if instruction.args else None
    exact_word = isinstance(destination, IRValue) and destination.name == "ax" and operator.eq(destination.size, _WORD_BYTES)
    if instruction.op != "MOV" or not exact_word or not isinstance(source, IRValue):
        return None
    if source.space is not MemSpace.CONST or source.offset != 0 or operator.ne(source.size, _WORD_BYTES):
        return None
    value = source.const
    return value if isinstance(value, int) and 0 <= value < _WORD_LIMIT else None


@cython.ccall
def measured_stack_allocation_8616(allocation_size: object) -> int | None:
    """Return the reaching request of one stack-probe call when it is measured.

    A measured request is one complete AX word below the sign range. A boolean,
    a negative count, a value in the sign range and every non-integer request
    measure nothing, so no release is proved for them.
    """
    if (
        isinstance(allocation_size, int) and not isinstance(allocation_size, bool)
        and 0 <= allocation_size < _STACK_ALLOCATION_SIGN_LIMIT
    ):
        return allocation_size
    return None


@cython.ccall
def proven_stack_probe_allocation_8616(
    project: object, target_addr: object, allocation_size: object,
) -> int | None:
    """Return the stack release one identified probe call proves, else None.

    A registered stack-probe trampoline releases exactly the request that
    reaches its call: the helper keeps the caller's return address and moves the
    stack pointer by the measured word. The request must reach the call as one
    AX constant word and the helper identity must hold under the registered byte
    pattern on the live project's bytes. Without a project the identity is the
    caller's own statement; only the measurement is checked there.
    """
    measured = measured_stack_allocation_8616(allocation_size)
    if measured is None:
        return None
    if project is None:
        return measured
    evidence = identify_x86_16_compiler_helper_at_8616(project, target_addr)
    if evidence is None or not is_x86_16_stack_probe_evidence_kind_8616(evidence.kind):
        return None
    return measured


@cython.ccall
def _binary_stack_allocation_target_frame_8616(
    project: object, instruction: IRInstr, summary: CallsiteSummary8616 | None = None,
) -> object:
    """Identify the target and near/far frame; this does not prove effects."""
    evidence: object
    target_addr: object
    target = instruction.args[0] if instruction.args else None
    if not isinstance(target, IRValue) or target.space is not MemSpace.CONST:
        return None
    if target.const is None or target.offset != 0:
        return None
    target_addr = (normalize_x86_16_call_target_addr_8616(project, target.const)
                   if summary is None else summary.target_addr)
    if target_addr is None:
        return None
    same_target = operator.eq(target.const, target_addr) or x86_16_call_targets_equivalent_8616(
        project, target.const, target_addr,
    )
    if not same_target:
        return None
    evidence = identify_x86_16_compiler_helper_at_8616(project, target_addr)
    if evidence is None:
        return None
    if evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE:
        return target_addr, CallsiteMachineFrameKind8616.NEAR
    if evidence.kind is CompilerHelperEvidenceKind8616.STACK_PROBE_FAR:
        return target_addr, CallsiteMachineFrameKind8616.FAR
    return None


@cython.ccall
def binary_stack_allocation_target_8616(
    project: object, instruction: IRInstr, summary: CallsiteSummary8616 | None = None,
) -> int | None:
    """Project the exact binary target for consumers that do not need its frame."""
    evidence: object
    evidence = _binary_stack_allocation_target_frame_8616(project, instruction, summary)
    return None if evidence is None else evidence[0]


@cython.ccall
def collect_call_stack_allocation_candidates_8616(
    project: object,
    artifact: IRFunctionArtifact,
    summaries: Mapping[int, CallsiteSummary8616] | None = None,
) -> object:
    """Collect guarded probe candidates; unknown paths retain normal refusal.

    The immediate is recovered from IR, never the summary's requested size.
    Any write to architectural AX storage or intervening CALL kills the value.
    Values are deliberately not propagated across unproven predecessor joins.
    Native pre-variable-recovery consumers can omit summaries: the binary and
    request provenance is retained when available, without relying on C metadata.
    Guarded identity candidates stay recorded even when the reaching request
    is unknown or the summary is unmarked, so the consumer refuses explicitly
    instead of falling through to the balanced zero-argument ABI.
    """
    allocation: object
    site: object
    summary: object
    target_frame: object
    block: object
    instruction: object
    candidates: dict[cython.longlong, CallStackAllocationCandidate8616] = {}
    for block in artifact.blocks:
        allocation = None
        origin: int | None = None
        for instruction in block.instrs:
            destination = instruction.dst
            if isinstance(destination, IRValue) and destination.space is MemSpace.REG and destination.name in _AX_FAMILY:
                allocation = _constant_ax_write(instruction)
                origin = instruction.addr if allocation is not None else None
            if instruction.op != "CALL":
                continue
            site = instruction.addr
            summary = summaries.get(site) if summaries is not None and site is not None else None
            candidate_present = summaries is None or summary is not None
            if candidate_present and site is not None:
                target_frame = _binary_stack_allocation_target_frame_8616(project, instruction, summary)
                if target_frame is not None:
                    target, frame_kind = target_frame
                    # Keep guarded identity candidates so the consumer refuses
                    # the call instead of falling back to a zero-allocation ABI.
                    candidates[site] = CallStackAllocationCandidate8616(
                        site, target, origin, allocation, frame_kind,
                    )
            allocation = None
            origin = None
    return candidates
