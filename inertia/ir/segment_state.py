# cython: language_level=3, infer_types=True
"""Track proven segment-register state across IR blocks.

Layer: IR.
Responsibility: owns typed Value, Address, Condition, instruction facts, and lossless
normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
import typing
from collections.abc import Mapping
from dataclasses import field
from typing import TYPE_CHECKING, Protocol, cast

import cython

DeclaredCallAdmission8616 = typing.TypeVar("DeclaredCallAdmission8616")
DeclaredCallEffectConsumption8616 = typing.TypeVar("DeclaredCallEffectConsumption8616")
NearCallJumpScope8616 = typing.TypeVar("NearCallJumpScope8616")
Real16InvocationDomain8616 = typing.TypeVar("Real16InvocationDomain8616")
ScopedFunctionIRView8616 = typing.TypeVar("ScopedFunctionIRView8616")
ScopedNativeReturnView8616 = typing.TypeVar("ScopedNativeReturnView8616")
ScopedIndirectTargetView8616 = typing.TypeVar("ScopedIndirectTargetView8616")
ScopedNearReturnContinuationView8616 = typing.TypeVar("ScopedNearReturnContinuationView8616")
SegmentEntryContext8616 = typing.TypeVar("SegmentEntryContext8616")

if TYPE_CHECKING:
    from inertia.frontend.x86_16.declared_external_call_evidence import (
        DeclaredCallEffectConsumption8616,
    )

    from .direct_call_segment_context import SegmentEntryContext8616
    from .near_call_jump_scope import NearCallJumpScope8616
    from .near_return_continuation_view import (
        ScopedNearReturnContinuationView8616,
    )
    from .real16_invocation_domain import Real16InvocationDomain8616
    from .scoped_function_ir_view import ScopedFunctionIRView8616
    from .scoped_indirect_target_view import ScopedIndirectTargetView8616
    from .scoped_return_reachability import ScopedNativeReturnView8616

from .core import IRFunctionArtifact, IRValue, MemSpace, SegmentOrigin
from .declared_selector_native_effects import NativeEffectSurvey8616, survey_native_effects_8616
from .segment_call_preservation import SegmentCallPreservationResult8616
from .segment_state_solver import (
    SegmentStateSolution8616,
    _solve_identity_segment_survey_8616,
    solve_segment_state_8616,
)
from .segment_state_transfer import (
    SEGMENT_REGISTERS,
    InstructionStateKey,
    SegmentRegisterState,
    SegmentRestoreSource,
    SegmentValueKind8616,
    architectural_live_in_state,
    call_preservation_at_instruction_8616,
    declared_call_effect_at_instruction_8616,
    join_register_states,
)
from .ssa_function import SSAFunctionArtifact

__all__ = [
    "SegmentRegisterState",
    "SegmentRestoreSource",
    "SegmentStateArtifact",
    "SegmentValueKind8616",
    "apply_x86_16_segment_state_artifact",
    "build_x86_16_segment_state_artifact",
    "republish_declared_call_consumptions_8616",
]

class _SegmentStateCodegenBoundary(Protocol):
    """Dynamic codegen attributes consumed and produced by this IR attachment."""

    _inertia_vex_ir_artifact: object
    _inertia_vex_ir_function_ssa: object
    _inertia_segment_stack_restore_artifact: object
    _inertia_segment_state_artifact: object
    _inertia_segment_call_preservations_8616: object
    _inertia_segment_function_summary_8616: object
    _inertia_call_semantic_projection_8616: object


class _SegmentStateProjectBoundary(Protocol):
    """Project registry field the apply path refreshes for receipts."""

    _inertia_segment_function_summaries_8616: object


class _SegmentRestoreEvidenceSurface(Protocol):
    """Alias-owned restore evidence consumed through a typed IR relation."""

    restore_sources: object


@dataclasses.dataclass(frozen=True, )
class SegmentStateArtifact:
    """Entry/exit state retaining the identical analyzed IR artifact.

    An absent source is unbound legacy/test evidence. Serialized source address
    is diagnostic only and cannot reconstruct in-process artifact identity.

    ``scoped_view`` retains the exact conditional CFG view the predecessor
    relation was taken from — a retained application, near-return
    continuation, or invocation-proven indirect-target view — alongside the
    still-raw ``source_artifact`` and the supplied ``invocation_scope``
    consuming entry. Its presence marks the state as scoped evidence for
    that entry only — never universal function proof. Builder/codegen paths
    attach one only when the consuming caller supplies it explicitly.
    ``near_call_scope`` is a distinct conditional selector premise, never an
    invocation-domain substitute. State consumers must retain the scoped view
    and this premise; the result cannot close a universal callee summary.
    """

    entry_states: object
    exit_states: object
    summary: object
    instruction_entry_states: object = field(default_factory=dict)
    instruction_exit_states: object = field(default_factory=dict)
    source_artifact: IRFunctionArtifact | None = field(default=None, repr=False, compare=False)
    call_preservations: tuple[SegmentCallPreservationResult8616, ...] = ()
    declared_call_consumptions: tuple[DeclaredCallEffectConsumption8616, ...] = ()
    entry_context: SegmentEntryContext8616 | None = field(default=None, repr=False, compare=False)
    #: Byte-proven stack-probe retentions keyed by instruction address; a
    #: retained callsite is classified by its template certificate and needs
    #: no nested preservation proof.
    probe_call_retentions: Mapping[cython.longlong, frozenset[str]] = field(
        default_factory=dict, repr=False, compare=False,
    )
    near_call_scope: NearCallJumpScope8616 | None = field(default=None, repr=False, compare=False)
    invocation_scope: Real16InvocationDomain8616 | None = field(default=None, repr=False, compare=False)
    scoped_view: (
        ScopedFunctionIRView8616 | ScopedNearReturnContinuationView8616 | ScopedIndirectTargetView8616 | ScopedNativeReturnView8616 | None
    ) = field(default=None, repr=False, compare=False)

    #: Segment identities certified by this scoped native return, keyed by CALL site.
    return_call_retentions: Mapping[int, frozenset[str]] = field(default_factory=dict, repr=False, compare=False)

    def state_for_register(self, register: object) -> SegmentRegisterState | None:
        """Return the one proven identity held throughout the function."""
        observed = tuple(
            state
            for state_map in iter(tuple(self.entry_states.values()) + tuple(self.exit_states.values()) + tuple(self.instruction_entry_states.values()) + tuple(self.instruction_exit_states.values()))
            if (state := state_map.get(register)) is not None
        )
        joined = join_register_states(observed, register)
        return joined if joined.origin is SegmentOrigin.PROVEN else None

    def state_at_block_entry(self, block_addr: cython.longlong, register: object) -> SegmentRegisterState | None:
        """Return the exact state before one IR block when available."""
        return self.entry_states.get(block_addr, {}).get(register)

    def state_at_block_exit(self, block_addr: cython.longlong, register: object) -> SegmentRegisterState | None:
        """Return the exact state after one IR block when available."""
        return self.exit_states.get(block_addr, {}).get(register)

    def state_before_instruction(
        self,
        instruction_addr: cython.longlong,
        register: object,
    ) -> SegmentRegisterState | None:
        """Return the exact state immediately before one typed IR instruction."""
        return self.instruction_entry_states.get(instruction_addr, {}).get(register)

    def state_after_instruction(
        self,
        instruction_addr: cython.longlong,
        register: object,
    ) -> SegmentRegisterState | None:
        """Return the exact state immediately after one typed IR instruction."""
        return self.instruction_exit_states.get(instruction_addr, {}).get(register)

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic JSON-friendly representation."""
        return {
            "near_call_scope": None if self.near_call_scope is None else self.near_call_scope.to_dict(),
            "invocation_scope": None if self.invocation_scope is None else self.invocation_scope.to_dict(),
            "return_call_retentions": {str(addr): sorted(lanes) for addr, lanes in self.return_call_retentions.items()},
            "scoped_view": None if self.scoped_view is None else self.scoped_view.to_dict(),
            "entry_context_callsite": None if self.entry_context is None else self.entry_context.candidate.callsite_addr,
            "entry_context_complete": None if self.entry_context is None else self.entry_context.complete,
            "source_function_addr": None if self.source_artifact is None else self.source_artifact.function_addr,
            "call_preservation_sites": [proof.callsite_addr for proof in iter(self.call_preservations)],
            "declared_call_consumptions": [
                consumption.to_record() for consumption in iter(self.declared_call_consumptions)
            ],
            "entry_states": {
                hex(addr): {name: state.to_dict() for name, state in builtins.iter(sorted(tuple(states.items())))}
                for addr, states in builtins.iter(sorted(tuple(self.entry_states.items())))
            },
            "exit_states": {
                hex(addr): {name: state.to_dict() for name, state in builtins.iter(sorted(tuple(states.items())))}
                for addr, states in builtins.iter(sorted(tuple(self.exit_states.items())))
            },
            "instruction_entry_states": {
                _instruction_state_key_text(key): {name: state.to_dict() for name, state in builtins.iter(sorted(tuple(states.items())))}
                for key, states in builtins.iter(sorted(tuple(self.instruction_entry_states.items()), key=lambda item: str(item[0])))
            },
            "instruction_exit_states": {
                _instruction_state_key_text(key): {name: state.to_dict() for name, state in builtins.iter(sorted(tuple(states.items())))}
                for key, states in builtins.iter(sorted(tuple(self.instruction_exit_states.items()), key=lambda item: str(item[0])))
            },
            "summary": dict(self.summary),
        }


@cython.ccall
def _instruction_state_key_text(key: InstructionStateKey) -> object:
    """Format an exact instruction coordinate for diagnostic serialization."""
    return hex(key) if isinstance(key, int) else f"{key[0]:#x}:{key[1]}"


def build_x86_16_segment_state_artifact(
    artifact: IRFunctionArtifact,
    function_ssa: SSAFunctionArtifact | None = None,
    restore_sources: object = (),
    *,
    call_preservations: object = (),
    entry_context: SegmentEntryContext8616 | None = None,
    invocation_scope: Real16InvocationDomain8616 | None = None,
    near_call_scope: NearCallJumpScope8616 | None = None,
    scoped_view: (
        ScopedFunctionIRView8616 | ScopedNearReturnContinuationView8616 | ScopedIndirectTargetView8616 | ScopedNativeReturnView8616 | None
    ) = None,
    declared_call_effects: object = (),
    probe_call_retentions: Mapping[cython.longlong, frozenset[str]] | None = None,
) -> SegmentStateArtifact:
    """Build forward segment-register state from typed IR and SSA predecessors.

    Closed evidence accounting counts one raw fact per explicit segment write
    and one raw CALL boundary. A write is classified when its exit
    state is proven. A CALL is classified by one complete, bound leaf
    preservation proof, an admitted declared effect, or a byte-proven
    stack-probe retention; unsupported and ambiguous calls remain counted
    refusals. GP proxy identities never survive on that segment evidence.
    An optional entry context remains callsite-local and contributes one
    retained proof fact; it must never become a universal callee summary.

    A supplied ``scoped_view`` routes the solve through the view's
    authenticated effective CFG while keeping ``artifact`` — the identical
    raw source — as the call/write accounting and instruction-identity
    surface; the solver owns the binding checks and refuses unbound
    combinations. The default codegen apply path remains unscoped; callers
    can explicitly retain authenticated conditional scope and view inputs.

    ``declared_call_effects`` carries only already-admitted frontend
    declarations bound to this identical artifact's function address; each
    consumed declaration contributes one classified CALL-boundary fact and
    one retained immutable consumption receipt, never a universal callee
    summary. ``probe_call_retentions`` carries per-instruction-address
    segment sets already certified by the byte-proven stack-probe template
    owner (the stack-probe helper writes no segment register on its only
    returning path); each retained callsite contributes one classified
    CALL-boundary fact and retains its enumerated registers across that one
    CALL boundary, granting nothing else — the caller-visible stack effect
    stays owned by the call-stack position proof.
    """
    admission: object
    block: object
    instruction: object
    declared_consumptions: list[DeclaredCallEffectConsumption8616] = []
    if declared_call_effects:
        from inertia.frontend.x86_16.declared_external_call_evidence import DeclaredCallEffectConsumption8616

        for block in artifact.blocks:
            for instruction in block.instrs:
                if instruction.op != "CALL":
                    continue
                admission = declared_call_effect_at_instruction_8616(
                    artifact, block, instruction, declared_call_effects
                )
                if admission is not None:
                    declared_consumptions.append(
                        DeclaredCallEffectConsumption8616.from_admission_8616(admission)
                    )
    solution = solve_segment_state_8616(
        artifact, function_ssa, restore_sources, call_preservations, entry_context=entry_context, invocation_scope=invocation_scope, near_call_scope=near_call_scope, scoped_view=scoped_view, declared_call_effects=declared_call_effects,
        probe_call_retentions=probe_call_retentions,
    )
    call_boundary_count = sum(
        1
        for block in iter(artifact.blocks)
        for instruction in iter(block.instrs)
        if instruction.op == "CALL"
    )
    explicit_write_count = sum(
        1
        for block in iter(artifact.blocks)
        for instruction in iter(block.instrs)
        if instruction.op != "CALL"
        and isinstance(instruction.dst, IRValue)
        and instruction.dst.space is MemSpace.REG
        and instruction.dst.name in SEGMENT_REGISTERS
    )
    classified_write_count = sum(
        1
        for block in iter(artifact.blocks)
        for instruction_index, instruction in builtins.iter(enumerate(block.instrs))
        if instruction.op != "CALL"
        and isinstance(instruction.dst, IRValue)
        and instruction.dst.space is MemSpace.REG
        and instruction.dst.name in SEGMENT_REGISTERS
        and solution.instruction_exit_states[
            instruction.addr if isinstance(instruction.addr, int) else (block.addr, instruction_index)
        ][instruction.dst.name].origin
        is SegmentOrigin.PROVEN
    )
    retained_addrs = set(probe_call_retentions or ()) | solution.return_call_retentions.keys()
    classified_call_count = 0
    for block in iter(artifact.blocks):
        for instruction in iter(block.instrs):
            if instruction.op != "CALL":
                continue
            if (call_preservation_at_instruction_8616(
                    artifact, block, instruction, call_preservations, invocation_scope) is not None
                    or declared_call_effect_at_instruction_8616(
                        artifact, block, instruction, declared_call_effects) is not None
                    or (isinstance(instruction.addr, int)
                        and instruction.addr in retained_addrs)
                    or (near_call_scope is not None
                        and isinstance(instruction.addr, int)
                        and operator.eq(
                            solution.instruction_entry_states.get(instruction.addr, {}).get("cs"),
                            architectural_live_in_state("cs")))):
                classified_call_count += 1
    return _assemble_segment_state_8616(
        artifact, solution, explicit_write_count, call_boundary_count,
        classified_write_count, classified_call_count, declared_consumptions,
        call_preservations, entry_context, invocation_scope, near_call_scope, scoped_view,
        probe_call_retentions, solution.return_call_retentions)


def _assemble_segment_state_8616(
    artifact: IRFunctionArtifact, solution: SegmentStateSolution8616,
    explicit_write_count: cython.longlong, call_boundary_count: cython.longlong,
    classified_write_count: cython.longlong, classified_call_count: cython.longlong,
    declared_consumptions: object,
    call_preservations: object,
    entry_context: object,
    invocation_scope: Real16InvocationDomain8616 | None,
    near_call_scope: NearCallJumpScope8616 | None,
    scoped_view: object,
    probe_call_retentions: Mapping[cython.longlong, frozenset[str]] | None = None,
    return_effects: Mapping[int, frozenset[str]] | None = None,
) -> SegmentStateArtifact:
    """Assemble one authoritative summary from a solved state and classified counts."""
    scoped_projection: object
    entry_context_count = int(entry_context is not None)
    raw_fact_count = explicit_write_count + call_boundary_count + entry_context_count
    scoped_projection = solution.scoped_projection
    summary: dict[str, object] = {
        "block_count": len(artifact.blocks),
        "scoped_view_bound": scoped_view is not None,
        "scoped_discharged_edge_count": (
            0 if scoped_projection is None else len(scoped_projection.applied)
        ),
        "scoped_pending_block_count": (
            0
            if scoped_projection is None
            else sum(
                1 for refusals in builtins.iter(scoped_projection.pending.values()) if refusals
            )
        ),
        "explicit_write_count": explicit_write_count,
        "call_boundary_count": call_boundary_count,
        "classified_call_count": classified_call_count,
        "declared_call_consumption_count": len(declared_consumptions),
        "entry_context_count": entry_context_count,
        "raw_fact_count": raw_fact_count,
        "normalized_fact_count": raw_fact_count,
        "classified_fact_count": classified_write_count + classified_call_count + entry_context_count,
        "materialized_count": classified_write_count + classified_call_count + entry_context_count,
        "failure_count": raw_fact_count - classified_write_count - classified_call_count - entry_context_count,
        "architectural_live_in_count": sum(
            state.value_kind is SegmentValueKind8616.ARCHITECTURAL_LIVE_IN
            for state in builtins.iter(solution.entry_states.get(artifact.function_addr, {}).values())
        ),
        "proven_register_count": sum(
            state.origin is SegmentOrigin.PROVEN
            for states in builtins.iter(solution.exit_states.values())
            for state in builtins.iter(states.values())
        ),
        "unknown_register_count": sum(
            state.origin is SegmentOrigin.UNKNOWN
            for states in builtins.iter(solution.exit_states.values())
            for state in builtins.iter(states.values())
        ),
    }
    return SegmentStateArtifact(
        entry_states=solution.entry_states,
        exit_states=solution.exit_states,
        summary=summary,
        instruction_entry_states=solution.instruction_entry_states,
        instruction_exit_states=solution.instruction_exit_states,
        source_artifact=artifact,
        call_preservations=call_preservations,
        declared_call_consumptions=tuple(declared_consumptions),
        entry_context=entry_context, invocation_scope=invocation_scope,
        scoped_view=scoped_view, near_call_scope=near_call_scope,
        return_call_retentions=dict(return_effects or {}),
        probe_call_retentions=(probe_call_retentions if probe_call_retentions is not None else {}),
    )


@cython.ccall
def build_segment_state_with_native_survey_8616(
    artifact: IRFunctionArtifact, expected_addrs: object,
) -> tuple[SegmentStateArtifact, NativeEffectSurvey8616, cython.longlong]:
    """Classify once for universal segment solving and later selector induction.

    The sparse identity solve is limited to a complete freshly produced survey
    with no selector-affecting or unknown rows. Other bodies retain the ordinary
    solver; their additional full instruction visit remains charged.
    """
    survey = survey_native_effects_8616(artifact.blocks, expected_addrs)
    work = survey.raw
    if survey.census_covered is True and survey.segment_identity_transfer:
        solution, solved_work = _solve_identity_segment_survey_8616(artifact, survey)
        state = _assemble_segment_state_8616(artifact, solution, 0, 0, 0, 0, [], (), None, None, None, None)
        return state, survey, work + solved_work + 2 * len(artifact.blocks)
    return build_x86_16_segment_state_artifact(artifact), survey, work + survey.raw + len(artifact.blocks)


@cython.ccall
def _retained_refresh_context_8616(
    boundary: _SegmentStateCodegenBoundary,
    project: object,
    artifact: object,
) -> tuple[
    Real16InvocationDomain8616 | None,
    NearCallJumpScope8616 | None,
    ScopedFunctionIRView8616 | ScopedNearReturnContinuationView8616 | ScopedIndirectTargetView8616 | ScopedNativeReturnView8616 | None,
]:
    """Retain a consumed scoped context; never infer one from the project."""
    active_scope: object
    near_scope: object
    previous: object
    view: object
    try:
        previous = boundary._inertia_segment_state_artifact
    except AttributeError:
        return None, None, None
    if previous is None:
        return None, None, None
    if not isinstance(previous, SegmentStateArtifact):
        raise TypeError("retained segment state must be a SegmentStateArtifact or None")
    scope, view = previous.invocation_scope, previous.scoped_view
    near_scope = previous.near_call_scope
    active_scope = near_scope if near_scope is not None else scope
    if active_scope is None and view is None and not previous.summary.get("scoped_view_bound"):
        return None, None, None
    if (
        active_scope is None or view is None or active_scope.project is not project
        or previous.source_artifact is not artifact
    ):
        raise ValueError("retained conditional segment state no longer binds the codegen source")
    # The canonical builder below reauthenticates these retained inputs and
    # recomputes state with the current restore/call preservation evidence.
    return scope, near_scope, view


@cython.ccall
def _scoped_semantic_source_8616(
    boundary: _SegmentStateCodegenBoundary, project: object, artifact: object,
    scope: object,
    view: object,
) -> object:
    """Authenticate a retained conditional Semantics projection back to raw IR."""
    from inertia.semantics.call_stack_effect_pipeline import CallSemanticProjection8616

    try:
        projection = boundary._inertia_call_semantic_projection_8616
    except AttributeError:
        return artifact
    if not isinstance(projection, CallSemanticProjection8616) or projection.scoped_input is None:
        return artifact
    if scope is None and view is None:
        try:
            previous = boundary._inertia_segment_state_artifact
        except AttributeError:
            previous = None
        if isinstance(previous, SegmentStateArtifact):
            scope, view = previous.near_call_scope or previous.invocation_scope, previous.scoped_view
    context = projection.scoped_input
    if context.project is not project or context.scope is not scope or context.view is not view:
        raise ValueError("conditional Semantics requires its explicitly consumed entry")
    try:
        function_ssa = boundary._inertia_vex_ir_function_ssa
    except AttributeError:
        function_ssa = None
    if not isinstance(artifact, IRFunctionArtifact) or not isinstance(function_ssa, SSAFunctionArtifact):
        raise ValueError("conditional Semantics requires its typed IR and SSA outputs")
    if not projection.matches_codegen(artifact, function_ssa) or not projection.complete:
        raise ValueError("conditional Semantics source projection is stale or detached")
    return projection.source_ir


#: Pinned memo: the segment-state solve is pure in its typed inputs (the raw
#: IR artifact, SSA, restore sources, call preservations, declared effects and
#: the authenticated scope/view); identical inputs across stage re-runs reuse
#: the retained artifact instead of re-solving the whole tree (CMP16 main:
#: apply_pipeline_segment_state 5.4s -> one solve per distinct input set).
_SEGMENT_STATE_MEMO_8616: dict[object, object] = {}


def _segment_state_memo_hit_8616(
    artifact: object, function_ssa: object, restore_sources: object,
    call_preservations: object, declared_call_effects: object,
    invocation_scope: object, near_call_scope: object, scoped_view: object,
) -> object:
    """Return the retained solve for identical pinned inputs, or None."""
    inputs = (artifact, function_ssa, restore_sources, call_preservations,
              declared_call_effects, invocation_scope, near_call_scope, scoped_view)
    entry = _SEGMENT_STATE_MEMO_8616.get(tuple(id(obj) for obj in inputs))
    if entry is None:
        return None
    pins, solved = entry
    index: cython.longlong = 0
    while index < len(inputs):
        if pins[index] is not inputs[index]:
            return None
        index += 1
    return solved


def _segment_state_memo_store_8616(
    artifact: object, function_ssa: object, restore_sources: object,
    call_preservations: object, declared_call_effects: object,
    invocation_scope: object, near_call_scope: object, scoped_view: object,
    solved: object,
) -> None:
    """Pin every identity input so ids stay unique while the entry lives."""
    inputs = (artifact, function_ssa, restore_sources, call_preservations,
              declared_call_effects, invocation_scope, near_call_scope, scoped_view)
    if len(_SEGMENT_STATE_MEMO_8616) > 8:
        _SEGMENT_STATE_MEMO_8616.clear()
    _SEGMENT_STATE_MEMO_8616[tuple(id(obj) for obj in inputs)] = (inputs, solved)


@cython.ccall


def apply_x86_16_segment_state_artifact(
    project: object,
    codegen: object,
    *,
    invocation_scope: Real16InvocationDomain8616 | None = None,
    near_call_scope: NearCallJumpScope8616 | None = None,
    scoped_view: (
        ScopedFunctionIRView8616 | ScopedNearReturnContinuationView8616 | ScopedIndirectTargetView8616 | ScopedNativeReturnView8616 | None
    ) = None,
) -> cython.bint:
    """Attach state retaining the consuming caller's explicit conditional inputs.

    The existing builder/solver authenticates a supplied scope and view against
    the identical codegen IR before attachment. Invalid supplied evidence
    raises its binding failure; it never retries an unscoped solve. With no
    explicit inputs, a previously consumed conditional scope is retained and
    reauthenticated over the identical source. Fresh codegen remains unscoped.
    """
    declared_registry: object
    if near_call_scope is not None and near_call_scope.project is not project:
        raise ValueError("near-call segment scope belongs to another project")
    boundary = cast(_SegmentStateCodegenBoundary, codegen)
    try:
        artifact = boundary._inertia_vex_ir_artifact
    except AttributeError:
        artifact = None
    artifact = _scoped_semantic_source_8616(
        boundary, project, artifact, near_call_scope or invocation_scope, scoped_view,
    )
    explicit_scope = invocation_scope is not None or near_call_scope is not None or scoped_view is not None
    if invocation_scope is None and near_call_scope is None and scoped_view is None:
        invocation_scope, near_call_scope, scoped_view = _retained_refresh_context_8616(boundary, project, artifact)
    if not isinstance(artifact, IRFunctionArtifact):
        if invocation_scope is not None or near_call_scope is not None or scoped_view is not None:
            raise ValueError("conditional segment state requires its identical source artifact")
        return False
    try:
        candidate_function_ssa = boundary._inertia_vex_ir_function_ssa
    except AttributeError:
        candidate_function_ssa = None
    function_ssa = candidate_function_ssa if isinstance(candidate_function_ssa, SSAFunctionArtifact) else None
    try:
        restore_evidence = cast(
            _SegmentRestoreEvidenceSurface,
            boundary._inertia_segment_stack_restore_artifact,
        )
        restore_sources = restore_evidence.restore_sources
    except AttributeError:
        restore_sources = ()
    try:
        call_preservations = boundary._inertia_segment_call_preservations_8616
    except AttributeError:
        call_preservations = ()
    if not isinstance(call_preservations, tuple):
        raise TypeError("segment call preservation evidence must be a tuple")
    from inertia.frontend.x86_16.declared_external_call_evidence import (
        declared_external_call_registry_8616,
    )

    declared_registry = declared_external_call_registry_8616(project)
    declared_call_effects = (
        ()
        if declared_registry is None or not declared_registry.closes_evidence
        else declared_registry.admissions_for_function_8616(artifact.function_addr)
    )
    # The default retained refresh is contracted to re-attach a fresh
    # artifact on every call (tests pin `after is not before`); memoize only
    # explicitly scoped solves, which are pure in their pinned typed inputs.
    segment_artifact = (
        _segment_state_memo_hit_8616(
            artifact, function_ssa, restore_sources, call_preservations,
            declared_call_effects, invocation_scope, near_call_scope, scoped_view,
        )
        if explicit_scope
        else None
    )
    if segment_artifact is None:
        segment_artifact = build_x86_16_segment_state_artifact(
            artifact,
            function_ssa=function_ssa,
            restore_sources=restore_sources,
            call_preservations=call_preservations,
            declared_call_effects=declared_call_effects,
            invocation_scope=invocation_scope,
            scoped_view=scoped_view, near_call_scope=near_call_scope,
        )
        if explicit_scope:
            _segment_state_memo_store_8616(
                artifact, function_ssa, restore_sources, call_preservations,
                declared_call_effects, invocation_scope, near_call_scope, scoped_view,
                segment_artifact,
            )
    boundary._inertia_segment_state_artifact = segment_artifact
    _publish_declared_consumption_receipts_8616(
        project, boundary, artifact.function_addr, segment_artifact.declared_call_consumptions
    )
    return False


@cython.ccall
def republish_declared_call_consumptions_8616(
    project: object, codegen: object, function_addr: cython.longlong,
) -> None:
    """Rebind consumed assumptions after the later function-summary stage.

    Summary construction replaces its project/codegen objects after segment
    state has run. Reauthenticate only receipts actually consumed by that
    state; an admission alone cannot manufacture a consumption receipt.
    """
    admission: object
    registry: object
    block: object
    instruction: object
    from inertia.frontend.x86_16.declared_external_call_evidence import (
        DeclaredCallEffectConsumption8616,
        declared_external_call_registry_8616,
    )

    boundary = cast(_SegmentStateCodegenBoundary, codegen)
    try:
        state = boundary._inertia_segment_state_artifact
    except AttributeError:
        return
    if not isinstance(state, SegmentStateArtifact) or state.source_artifact is None:
        return
    source = state.source_artifact
    if operator.ne(source.function_addr, function_addr):
        return
    registry = declared_external_call_registry_8616(project)
    admissions = (
        registry.admissions_for_function_8616(source.function_addr)
        if registry is not None and registry.closes_evidence else ()
    )
    verified: list[DeclaredCallEffectConsumption8616] = []
    if state.declared_call_consumptions:
        for block in source.blocks:
            for instruction in block.instrs:
                admission = declared_call_effect_at_instruction_8616(source, block, instruction, admissions)
                if admission is None:
                    continue
                receipt = DeclaredCallEffectConsumption8616.from_admission_8616(admission)
                if receipt in state.declared_call_consumptions:
                    verified.append(receipt)
    _publish_declared_consumption_receipts_8616(project, boundary, source.function_addr, tuple(verified))


@cython.ccall
def _publish_declared_consumption_receipts_8616(
    project: object,
    boundary: _SegmentStateCodegenBoundary,
    function_addr: cython.longlong,
    consumptions: object,
) -> None:
    """Attach immutable consumption receipts to the retained summary surfaces.

    Both segment-state refresh and the later summary stage publish through this
    owner. Empty current receipts clear prior consumption after revocation;
    summary reconstruction must not discard freshly consumed assumptions.
    """
    prior: object
    from dataclasses import replace

    from inertia.semantics.segment_function_summary import SegmentFunctionSummary8616

    try:
        summary = boundary._inertia_segment_function_summary_8616
    except AttributeError:
        summary = None
    if isinstance(summary, SegmentFunctionSummary8616) and operator.eq(summary.function_addr, function_addr):
        summary = replace(summary, declared_call_consumptions=consumptions)
        boundary._inertia_segment_function_summary_8616 = summary
    try:
        summaries = cast(
            _SegmentStateProjectBoundary, project
        )._inertia_segment_function_summaries_8616
    except AttributeError:
        return
    if not isinstance(summaries, dict):
        return
    prior = summaries.get(function_addr)
    if isinstance(prior, SegmentFunctionSummary8616) and operator.eq(prior.function_addr, function_addr):
        summaries[function_addr] = replace(
            prior, declared_call_consumptions=consumptions
        )
