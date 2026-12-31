# cython: language_level=3, infer_types=True
"""Bind a real word CALL to its callee's retained returning SP proof.

Layer: Semantics.
Responsibility: authenticate the physical transfer and consume Alias-owned
callee SP dataflow over registered, fully covered IR. Inner CALL effects are
materialized from callsite evidence before publication so non-leaf bodies can
compose only proven transfers; cycles refuse with a typed non-result. No
convention, prototype, source listing, or return-immediate shortcut supplies
the effect.
Owns instruction effects, flags, branch meaning, and expression interpretation
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import dataclasses
import operator
import typing
from dataclasses import field
from enum import StrEnum

import cython

from inertia.alias.callee_stack_pointer import (
    CalleeStackPointerResult8616,
    prove_callee_stack_pointer_8616,
)
from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616
from inertia.frontend.x86_16.synthetic_call_stub_evidence import is_synthetic_call_stub_8616
from inertia.ir.core import IRFunctionArtifact, IRRefusal
from inertia.ir.function_ir_registry import (
    FunctionIRArtifactFailure8616,
    publish_function_ir_artifact_8616,
    registered_function_ir_artifact_8616,
)
from inertia.ir.function_ssa_registry import function_boundary_at_address_8616
from inertia.ir.ir_boundary_cfg import prove_ir_boundary_coverage_8616
from inertia.ir.vex_import import IRImportRefusalReason8616, build_x86_16_ir_function_artifact

from .bp_call_preservation import _exact_boundary_8616
from .call_return_segment import collect_return_segment_frames_8616
from .callsite_summary import CallsiteMachineFrameKind8616, CallsiteSummary8616, build_callsite_summary_inventory_8616
from .compiler_helpers import (
    CompilerHelperEvidence8616,
    CompilerHelperEvidenceKind8616,
    identify_x86_16_compiler_helper_at_8616,
)
from .direct_ret_call_effect import direct_call_target_is_bound_8616


class CalleeStackCallFailure8616(StrEnum):
    """Typed reason a call cannot consume a complete callee SP proof."""

    CALL_TARGET_UNPROVEN = "call_target_unproven"
    SYNTHETIC_BODY = "synthetic_body"
    BOUNDARY_MISSING = "boundary_missing"
    IR_UNAVAILABLE = "ir_unavailable"
    BODY_REFUSED = "body_refused"
    BODY_CYCLE_UNPROVEN = "body_cycle_unproven"


@dataclasses.dataclass(frozen=True, )
class CalleeStackCallResult8616:
    """Physical call identity and a retained whole-body Alias result."""

    project: object = field(compare=False, repr=False)
    callsite_addr: int | None
    return_addr: int | None
    target_addr: int | None
    frame_kind: CallsiteMachineFrameKind8616 | None
    body: CalleeStackPointerResult8616 | None
    failure: CalleeStackCallFailure8616 | None
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    ir_refusals: tuple[IRRefusal, ...] = ()

    def _retained_call_is_accepted(self) -> cython.bint:
        """Require published call evidence rather than a retained refusal detail."""
        counts = (self.raw_fact_count, self.normalized_fact_count,
                  self.classified_fact_count, self.materialized_count, self.failure_count)
        return bool(
            self.failure is None and not self.ir_refusals and counts == (1, 1, 1, 1, 0)
            and all(type(count) is int for count in iter(counts))
        )

    def _call_identity_is_current(self) -> cython.bint:
        """Check the retained result and physical call before consuming Alias."""
        if not self._retained_call_is_accepted() or self.body is None:
            return False
        if self.target_addr is None or is_synthetic_call_stub_8616(self.project, self.target_addr):
            return False
        coverage = self.body.coverage
        return bool(
            coverage.boundary.project is self.project
            and operator.eq(coverage.artifact.function_addr, self.target_addr)
            and direct_call_target_is_bound_8616(
                self.project, self.callsite_addr, self.return_addr, self.target_addr, self.frame_kind,
            )
        )

    @property
    def complete(self) -> cython.bint:
        """Recheck source, registry identity, call bytes and Alias evidence."""
        return bool(
            self._call_identity_is_current()
            and self.body is not None
            and self.body.complete
        )

    @property
    def observed_return_sp_delta(self) -> int | None:
        """Expose accepted retained Alias data, without granting current authority."""
        if not self._retained_call_is_accepted() or self.body is None:
            return None
        return self.body.observed_return_sp_delta

    @property
    def return_sp_delta(self) -> int | None:
        """Project the displacement after one current call and body observation.

        Alias owns the source-bound transfer check in its projection accessor.
        Calling this result's complete property first would repeat that exact
        whole-body proof. Each new projection still checks both boundaries.
        """
        if not self._call_identity_is_current() or self.body is None:
            return None
        return self.body.return_sp_delta


_BODY_PROOF_MEMO_ATTR_8616 = "_inertia_callee_body_stack_memo_8616"
_BODY_PROOF_INFLIGHT_ATTR_8616 = "_inertia_callee_body_stack_inflight_8616"


@cython.ccall
def _body_proof_memo_8616(project: object) -> dict[cython.longlong, CalleeStackPointerResult8616]:
    """Return the per-project memo of accepted whole-body SP proofs.

    Retained entries re-authenticate through the result's own ``complete``
    property before reuse, so a changed body or revoked registry binding can
    never inherit a stale acceptance.
    """
    memo: object
    memo = getattr(project, _BODY_PROOF_MEMO_ATTR_8616, None)
    if memo is None:
        memo = {}
        typing.cast(typing.Any, project)._inertia_callee_body_stack_memo_8616 = memo
    return typing.cast(dict, memo)


@cython.ccall
def _body_proof_inflight_8616(project: object) -> set[cython.longlong]:
    """Return the per-project set of targets whose body proof is in progress."""
    inflight: object
    inflight = getattr(project, _BODY_PROOF_INFLIGHT_ATTR_8616, None)
    if inflight is None:
        inflight = set()
        typing.cast(typing.Any, project)._inertia_callee_body_stack_inflight_8616 = inflight
    return typing.cast(set, inflight)


@cython.ccall
def _inner_call_evidence_8616(project: object, artifact: IRFunctionArtifact, surface: object | None) -> object:
    """Derive detached per-callsite effects for every CALL in one body.

    The body's artifact itself is never rewritten or republished; the solver
    admits each proven delta as a callsite overlay while the containing
    transfer is solved, and every returned record re-authenticates live when
    a consumer replays the proof.
    """
    call_addrs = tuple(sorted({
        instruction.addr for block in iter(artifact.blocks)
        for instruction in iter(block.instrs)
        if instruction.op == "CALL" and instruction.addr is not None
    }))
    if not call_addrs or surface is None:
        return None
    # Imported here because call_stack_effects consumes this module's own
    # callee proofs; a module-level edge would close an import cycle.
    from .call_stack_effects import materialize_call_stack_effects_8616

    summaries = typing.cast(
        "typing.Mapping[int, CallsiteSummary8616]", build_callsite_summary_inventory_8616(surface, call_addrs),
    )
    frames = collect_return_segment_frames_8616(
        project, surface,
        {addr: item.return_addr for addr, item in summaries.items() if item.return_addr is not None},
    )
    facts = materialize_call_stack_effects_8616(
        artifact, summaries, project=project,
        return_segment_frames={frame.callsite_addr: frame for frame in frames},
    ).facts
    return {
        fact.callsite_addr: fact.effect for fact in iter(facts)
        if fact.effect is not None
    } or None


@cython.ccall
def _body_stack_proof_8616(
    project: object, target: cython.longlong,
) -> tuple[CalleeStackPointerResult8616 | None, CalleeStackCallFailure8616 | None, tuple[IRRefusal, ...]]:
    """Consume or import one bounded body, composing proven inner calls.

    Per-callsite effects for the body's own CALLs are materialized against
    the registered artifact and carried beside the proof, so the registry
    keeps exactly one artifact per function while the solver still carries
    SP across each proven inner boundary. Recursive targets refuse with
    ``BODY_CYCLE_UNPROVEN`` instead of borrowing their own unfinished
    transfer.
    """
    artifact: object
    boundary: object
    memo = _body_proof_memo_8616(project)
    retained = memo.get(target)
    if retained is not None:
        return retained, None if retained.complete else CalleeStackCallFailure8616.BODY_REFUSED, ()
    inflight = _body_proof_inflight_8616(project)
    if target in inflight:
        return None, CalleeStackCallFailure8616.BODY_CYCLE_UNPROVEN, ()
    function = function_boundary_at_address_8616(project, target)
    boundary = _exact_boundary_8616(project, target)
    if boundary is None:
        return None, CalleeStackCallFailure8616.BOUNDARY_MISSING, ()
    resolution = registered_function_ir_artifact_8616(project, target)
    artifact = resolution.artifact
    if artifact is None:
        if resolution.failure is not FunctionIRArtifactFailure8616.NOT_REGISTERED:
            return None, CalleeStackCallFailure8616.IR_UNAVAILABLE, ()
        artifact = build_x86_16_ir_function_artifact(project, boundary)
        publication = publish_function_ir_artifact_8616(project, artifact)
        if publication.artifact is None:
            return None, CalleeStackCallFailure8616.IR_UNAVAILABLE, typing.cast("tuple[IRRefusal, ...]", tuple(artifact.refusals))
    # The recovered function carries the richest callsite surface; the
    # exact boundary already proves the same addresses when no CFG
    # function exists or its blocks cannot cover closed reachability.
    surface = (
        boundary
        if function is None or isinstance(function, ExactFunctionRangeBoundary8616)
        else function
    )
    inflight.add(target)
    try:
        evidence = _inner_call_evidence_8616(project, artifact, surface)
        body = prove_callee_stack_pointer_8616(
            prove_ir_boundary_coverage_8616(project, boundary, artifact),
            call_evidence=evidence,
        )
    finally:
        inflight.discard(target)
    if body is not None and body.failure is None:
        memo[target] = body
    return body, None if body.complete else CalleeStackCallFailure8616.BODY_REFUSED, ()


def callee_stack_word_replacement_proven_8616(project: object, target: int) -> bool:
    """Prove a read-only word prefix without replacing an in-flight IR source."""
    from inertia.alias.callee_stack_input_prefix import prove_callee_stack_input_prefix_8616
    from inertia.ir.function_lifecycle import existing_function_lifecycle_state_8616

    if existing_function_lifecycle_state_8616(project, target) is not None:
        resolution = registered_function_ir_artifact_8616(project, target)
        if resolution.artifact is None:
            return False
    body, _failure, _refusals = _body_stack_proof_8616(project, target)
    return body is not None and prove_callee_stack_input_prefix_8616(body, 2).complete


def _only_probe_return_pending_8616(
    artifact: IRFunctionArtifact, evidence: CompilerHelperEvidence8616,
) -> bool:
    """Match the sole unresolved JMP to the byte-verified probe's final word.

    The helper template binds the popped continuation at this site only.
    Generic boundary coverage keeps the original pending target and refusal.
    """
    if artifact.function_addr != evidence.addr or len(artifact.refusals) != 1:
        return False
    marker = artifact.refusals[0]
    if marker.kind is not IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING:
        return False
    for block in artifact.blocks:
        if block.addr == marker.block_addr and block.instrs and block.refusals == (marker,):
            terminal = block.instrs[-1]
            return terminal.op == "JMP" and terminal.addr == evidence.addr + evidence.matched_bytes - 2
    return False


def stack_probe_trampoline_proof_8616(
    project: object, summary: object, allocation: cython.longlong,
) -> object:
    """Prove the near aNchkstk stack-probe trampoline transfer from live bytes.

    The registered binary pattern (pop cx; mov bx,sp; sub bx,ax; jb past;
    cmp limit; jb past; mov sp,bx; jmp cx) writes no memory: the caller-visible
    callee transfer is the popped return address (+2) minus the measured AX
    allocation, and every caller BP range is preserved. The pattern is
    re-verified against the live project bytes on every construction, and the
    per-site allocation is the caller-measured constant carried by the
    summary, so a changed helper body or callsite measurement revokes the
    proof instead of borrowing a stale one. The trampoline has no function
    boundary in any inventory (it lives in the CRT tail), so its exact byte
    window is the matched pattern itself; the carried coverage records the
    generic solver's honest view (the dynamic ``jmp cx`` cannot close), while
    the byte contract above is this proof's authority.
    """
    boundary: object
    resolution: object
    evidence = identify_x86_16_compiler_helper_at_8616(project, summary.target_addr)
    if evidence is None or evidence.kind is not CompilerHelperEvidenceKind8616.STACK_PROBE:
        return None
    boundary = _exact_boundary_8616(project, summary.target_addr)
    if boundary is None:
        boundary = _stack_probe_pattern_boundary_8616(project, evidence)
    if boundary is None:
        return None
    resolution = registered_function_ir_artifact_8616(project, summary.target_addr)
    artifact = resolution.artifact
    if artifact is None:
        # The trampoline is never a discovered function, so the registry's
        # source observation refuses it (``source_unavailable``); the byte
        # contract is this proof's authority and the carried coverage keeps
        # the generic path's honest typed refusal instead of a fake closure.
        artifact = build_x86_16_ir_function_artifact(project, boundary)
        if artifact is None or (artifact.refusals and not _only_probe_return_pending_8616(artifact, evidence)):
            return None
    coverage = prove_ir_boundary_coverage_8616(project, boundary, artifact)
    exit_block = artifact.blocks[0].addr if artifact.blocks else summary.target_addr
    body = CalleeStackPointerResult8616(
        coverage, None, ((exit_block, 2 - allocation),), 1, 1, 1, 1, 0,
    )
    return CalleeStackCallResult8616(
        project, summary.callsite_addr, summary.return_addr, summary.target_addr,
        CallsiteMachineFrameKind8616.NEAR, body, None, 1, 1, 1, 1, 0,
    )


def _stack_probe_pattern_boundary_8616(
    project: object, evidence: object,
) -> object:
    """Frame the trampoline's exact byte window from its matched pattern."""
    from inertia.frontend.x86_16.frontend_function_boundary import (
        ExactFunctionRangeBoundary8616,
    )
    from inertia.frontend.x86_16.frontend_instruction_reachability import (
        collect_instruction_reachability_8616,
    )

    reachability = collect_instruction_reachability_8616(
        project,
        entry=evidence.addr,
        region_start=evidence.addr,
        region_end=evidence.addr + evidence.matched_bytes,
    )
    # The generic census never closes on the trampoline (its ``jmp cx`` is a
    # dynamic return edge); the byte pattern is this boundary's completeness
    # authority, so blocks merely have to exist and stay inside the pattern
    # window. Open-edge obligations remain carried on the boundary, never
    # silently discharged.
    if not reachability.blocks or not all(
        evidence.addr <= addr < evidence.addr + evidence.matched_bytes
        for addr in iter(reachability.reachable_instruction_addrs)
    ):
        return None
    return ExactFunctionRangeBoundary8616(
        project=project,
        addr=evidence.addr,
        size=evidence.matched_bytes,
        block_addrs_set=frozenset(reachability.reachable_block_addrs),
        reachable_instruction_addrs=frozenset(reachability.reachable_instruction_addrs),
        successor_edges=reachability.successor_edges,
        blocks=reachability.blocks,
        near_return_continuations=None,
        decode_lower_bound=evidence.addr,
        conditional_edges=(),
    )


@cython.ccall
def prove_direct_callee_stack_effect_8616(
    project: object, callsite_addr: int | None, return_addr: int | None,
    target_addr: int | None, frame_kind: CallsiteMachineFrameKind8616 | None,
) -> CalleeStackCallResult8616:
    """Publish a source-bound returning effect or a typed non-result."""
    failure: object
    body = None
    ir_refusals: tuple[IRRefusal, ...] = ()
    failure = CalleeStackCallFailure8616.CALL_TARGET_UNPROVEN
    if target_addr is not None and is_synthetic_call_stub_8616(project, target_addr):
        failure = CalleeStackCallFailure8616.SYNTHETIC_BODY
    elif direct_call_target_is_bound_8616(
        project, callsite_addr, return_addr, target_addr, frame_kind,
    ):
        assert target_addr is not None
        body, failure, ir_refusals = _body_stack_proof_8616(project, target_addr)
    accepted = int(failure is None)
    return CalleeStackCallResult8616(
        project, callsite_addr, return_addr, target_addr, frame_kind, body, failure,
        1, 1, accepted, accepted, 1 - accepted, ir_refusals,
    )
