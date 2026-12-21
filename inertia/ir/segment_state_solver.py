# cython: language_level=3, infer_types=True
"""Solve typed segment-register state across a function CFG.

Layer: IR.
Responsibility: owns typed Value, Address, Condition, instruction facts, and
lossless normalization. Iteratively consumes Alias-proved restore relations
without owning stack identity. Do not perform alias-state ownership, widening,
lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting
work here.
"""

from __future__ import annotations

import dataclasses
import operator
import typing
from collections.abc import Mapping
from dataclasses import field, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, cast

import cython

DeclaredCallAdmission8616 = typing.TypeVar("DeclaredCallAdmission8616")
NearCallJumpScope8616 = typing.TypeVar("NearCallJumpScope8616")
Real16InvocationDomain8616 = typing.TypeVar("Real16InvocationDomain8616")
ScopedFunctionCFGProjection8616 = typing.TypeVar("ScopedFunctionCFGProjection8616")
ScopedFunctionIRView8616 = typing.TypeVar("ScopedFunctionIRView8616")
ScopedNativeReturnView8616 = typing.TypeVar("ScopedNativeReturnView8616")
ScopedIndirectTargetView8616 = typing.TypeVar("ScopedIndirectTargetView8616")
ScopedNearReturnContinuationView8616 = typing.TypeVar("ScopedNearReturnContinuationView8616")
SegmentCallPreservationResult8616 = typing.TypeVar("SegmentCallPreservationResult8616")
SegmentEntryContext8616 = typing.TypeVar("SegmentEntryContext8616")

if TYPE_CHECKING:

    from .direct_call_segment_context import SegmentEntryContext8616
    from .near_call_jump_scope import NearCallJumpScope8616
    from .near_return_continuation_view import (
        ScopedNearReturnContinuationView8616,
    )
    from .real16_invocation_domain import Real16InvocationDomain8616
    from .scoped_function_ir_view import (
        ScopedFunctionCFGProjection8616,
        ScopedFunctionIRView8616,
    )
    from .scoped_indirect_target_view import ScopedIndirectTargetView8616
    from .scoped_return_reachability import ScopedNativeReturnView8616

from .core import IRFunctionArtifact
from .declared_selector_native_effects import NativeEffectSurvey8616
from .segment_state_transfer import (
    SEGMENT_REGISTERS,
    InstructionStateKey,
    SegmentRegisterState,
    SegmentValueKind8616,
    architectural_live_in_state,
    join_register_states,
    transfer_block_with_instruction_states,
    unknown_segment_state,
)
from .ssa_function import SSAFunctionArtifact, build_x86_16_ir_predecessor_map

__all__ = ["SegmentStateSolution8616", "solve_segment_state_8616"]


@dataclasses.dataclass(frozen=True, )
class SegmentStateSolution8616:
    """Raw block and instruction state maps from the IR fixed point.

    ``scoped_projection`` retains the single authenticated CFG projection
    the solve consumed when a scoped view supplied the predecessor
    relation; ``None`` marks the universal route. It is this operation's
    bounded evidence, never a cache: another consumer must revalidate the
    view itself.
    """

    entry_states: object
    exit_states: object
    instruction_entry_states: object
    instruction_exit_states: object
    scoped_projection: ScopedFunctionCFGProjection8616 | None = field(
        default=None, repr=False, compare=False
    )
    return_call_retentions: Mapping[int, frozenset[str]] = field(default_factory=dict, repr=False, compare=False)


def _predecessor_register_states(
    predecessors: object,
    exit_states: object,
    register: object,
) -> tuple[SegmentRegisterState, ...]:
    """Return initialized predecessor facts, treating absent maps as dataflow bottom."""
    return tuple(
        state
        for predecessor in iter(predecessors)
        if (state := exit_states.get(predecessor, {}).get(register)) is not None
    )


@cython.ccall
def _join_entry_state(
    predecessor_map: object,
    exit_states: object,
    block_addr: cython.longlong,
    function_addr: cython.longlong,
    entry_context: SegmentEntryContext8616 | None,
) -> object:
    """Join predecessor segment identities as must-state."""
    predecessors: object
    register: object
    predecessors = predecessor_map.get(block_addr, ())
    if not predecessors and block_addr != function_addr:
        return {register: unknown_segment_state(register) for register in iter(SEGMENT_REGISTERS)}
    result: dict[str, SegmentRegisterState] = {}
    for register in SEGMENT_REGISTERS:
        states = (
            (tuple((_contextual_live_in_8616(register, entry_context),)) if block_addr == function_addr else tuple(()))
            + _predecessor_register_states(predecessors, exit_states, register)
        )
        if states:
            result[register] = join_register_states(states, register)
    return result


@cython.ccall
def _contextual_live_in_8616(
    register: object, entry_context: object,
) -> SegmentRegisterState:
    """Name a proved equality relative to this callee's SS live-in value."""
    state = architectural_live_in_state("ss" if entry_context is not None and register == "ds" else register)
    kind = SegmentValueKind8616.CALL_ENTRY_RELATION if entry_context is not None and register == "ds" else state.value_kind
    return SegmentRegisterState(register, kind, state.source, state.origin)


def _scoped_predecessor_map_8616(
    artifact: IRFunctionArtifact,
    scoped_view: (
        ScopedFunctionIRView8616 | ScopedNearReturnContinuationView8616 | ScopedIndirectTargetView8616 | ScopedNativeReturnView8616
    ),
    invocation_scope: object,
    near_call_scope: object,
) -> tuple[dict[cython.longlong, tuple[cython.longlong, ...]], ScopedFunctionCFGProjection8616]:
    """Authenticate the scoped view once and return its effective CFG.

    The consuming entry is independently supplied — never read back from
    the view's retained scope — and the whole retained chain is validated
    through one ``cfg_projection_for`` replay per solve. That canonical
    typed view producer owns entry authentication; independently repeating
    it here would open another full parent replay before the same operation.
    The projection
    census is then reconciled against the raw block census: a missing or
    foreign block, a foreign recorded in-edge, or a pending block that
    still publishes an outgoing-edge claim is a caller-contract error,
    not a tolerated repair. A pending block contributes only its recorded
    census in-edges; its withheld successor claim is never turned into an
    exit. Blocks the effective CFG cannot reach carry an empty
    predecessor tuple and join to honest unknowns exactly like the
    universal route.
    """
    projection: object
    retained_scope: object
    block_addr: object
    from .near_call_jump_scope import NearCallJumpScope8616
    from .real16_invocation_domain import Real16InvocationDomain8616
    from .scoped_function_ir_view import ScopedFunctionIRView8616

    scope = near_call_scope if near_call_scope is not None else invocation_scope
    if (near_call_scope is not None and invocation_scope is not None) or (
        type(scope) is not Real16InvocationDomain8616 and type(scope) is not NearCallJumpScope8616
    ):
        raise ValueError(
            "scoped segment state requires an independently supplied "
            "typed consuming entry"
        )
    if scoped_view.source_artifact is not artifact:
        raise ValueError(
            "scoped view is not bound to the identical raw IR artifact"
        )
    retained_scope = scope
    if retained_scope is None:
        raise ValueError(
            "supplied entry does not authenticate the retained scoped view"
        )
    projection = (
        scoped_view.cfg_projection_for(scope)
        if type(scoped_view) is ScopedFunctionIRView8616
        else scoped_view.cfg_projection_for(
            cast(Real16InvocationDomain8616, scope)
        )
    )
    if (
        projection is None
        or projection.source_artifact is not artifact
        or projection.scope is not scope
        or operator.ne(projection.function_addr, artifact.function_addr)
    ):
        raise ValueError(
            "scoped view refused its CFG projection under the supplied entry"
        )
    census = {block.addr for block in iter(artifact.blocks)}
    if (
        operator.ne(set(projection.predecessors), census)
        or operator.ne(set(projection.pending), census)
    ):
        raise ValueError(
            "scoped projection census diverges from the raw IR census"
        )
    for block_addr in census:
        if projection.pending[block_addr] and (
            projection.successors_for(block_addr) is not None
        ):
            raise ValueError(
                "a pending block must not publish an outgoing-edge claim"
            )
    predecessor_map: dict[cython.longlong, tuple[cython.longlong, ...]] = {}
    for block_addr in sorted(census):
        predecessors = projection.predecessors[block_addr]
        if any(predecessor not in census for predecessor in iter(predecessors)):
            raise ValueError(
                "scoped projection records a foreign predecessor edge"
            )
        predecessor_map[block_addr] = tuple(predecessors)
    return predecessor_map, projection


def _require_supplied_predecessor_map_8616(
    function_ssa: SSAFunctionArtifact,
    census: object,
    predecessor_map: object,
) -> None:
    """Reject a supplied SSA map that conflicts with the effective CFG.

    A supplied ``function_ssa`` is cross-checked, never silently preferred:
    its predecessor map is completed over the authenticated census —
    omitted entries read as empty — and must equal the effective
    predecessor relation exactly. A foreign block address, a foreign
    recorded predecessor, or any edge disagreement refuses the solve;
    the scoped route never falls back to either graph alone.
    """
    block_addr: object
    predecessors: object
    supplied = function_ssa.predecessor_map
    for block_addr, predecessors in supplied.items():
        if block_addr not in census or any(
            predecessor not in census for predecessor in iter(predecessors)
        ):
            raise ValueError(
                "supplied SSA predecessor map names a foreign CFG address"
            )
    completed = {
        block_addr: tuple(sorted(tuple(supplied.get(block_addr, ()))))
        for block_addr in iter(census)
    }
    if completed != predecessor_map:
        raise ValueError(
            "supplied SSA predecessor map conflicts with the "
            "authenticated scoped CFG"
        )


@cython.ccall
def _solve_once(
    artifact: IRFunctionArtifact,
    predecessor_map: object,
    restore_sources: object,
    saved_instruction_entries: object,
    call_preservations: object,
    entry_context: SegmentEntryContext8616 | None,
    invocation_scope: Real16InvocationDomain8616 | None,
    declared_call_effects: object = (),
    near_call_effects: Mapping[int, frozenset[str]] | None = None,
    native_call_retentions: Mapping[cython.longlong, frozenset[str]] | None = None,
) -> SegmentStateSolution8616:
    """Solve one CFG fixed point using the prior restore-source state surface."""
    block_addr: object
    blocks_by_addr = {block.addr: block for block in iter(artifact.blocks)}
    ordered_blocks = sorted(blocks_by_addr)
    entry_states: dict[cython.longlong, dict[str, SegmentRegisterState]] = {addr: {} for addr in iter(blocks_by_addr)}
    exit_states: dict[cython.longlong, dict[str, SegmentRegisterState]] = {addr: {} for addr in iter(blocks_by_addr)}
    instruction_entries: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
    instruction_exits: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
    changed = True
    while changed:
        changed = False
        # The converged sweep already transfers every block under the final
        # joined entry states, so its per-instruction maps are exactly the
        # fixed point's instruction states; retaining them makes a separate
        # final transfer pass over the same inputs redundant.
        sweep_entries: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
        sweep_exits: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
        for block_addr in ordered_blocks:
            new_entry = _join_entry_state(
                predecessor_map,
                exit_states,
                block_addr,
                artifact.function_addr,
                entry_context,
            )
            new_exit, block_entries, block_exits = transfer_block_with_instruction_states(
                blocks_by_addr[block_addr],
                new_entry,
                restore_sources,
                saved_instruction_entries,
                call_preservations=call_preservations,
                source_artifact=artifact, invocation_scope=invocation_scope,
                declared_call_effects=declared_call_effects,
                near_call_effects=near_call_effects,
                probe_call_retentions=native_call_retentions,
            )
            sweep_entries.update(block_entries)
            sweep_exits.update(block_exits)
            if operator.ne(new_entry, entry_states[block_addr]):
                entry_states[block_addr] = new_entry
                changed = True
            if operator.ne(new_exit, exit_states[block_addr]):
                exit_states[block_addr] = new_exit
                changed = True
        instruction_entries = sweep_entries
        instruction_exits = sweep_exits
    if call_preservations or declared_call_effects:
        # Bound CALL-boundary evidence revalidates inside the ambient
        # dependency traversal and consumes its budgeted work; replay the
        # original final pass so evaluation counts match exactly. With no
        # such evidence the retained converged-sweep maps are already exact.
        instruction_entries = {}
        instruction_exits = {}
        for block_addr in ordered_blocks:
            _, block_entries, block_exits = transfer_block_with_instruction_states(
                blocks_by_addr[block_addr],
                entry_states[block_addr],
                restore_sources,
                saved_instruction_entries,
                call_preservations=call_preservations,
                source_artifact=artifact, invocation_scope=invocation_scope,
                declared_call_effects=declared_call_effects,
                near_call_effects=near_call_effects,
                probe_call_retentions=native_call_retentions,
            )
            instruction_entries.update(block_entries)
            instruction_exits.update(block_exits)
    return SegmentStateSolution8616(
        entry_states,
        exit_states,
        instruction_entries,
        instruction_exits,
    )


@cython.ccall
def _prepare_near_call_effects(
    artifact: IRFunctionArtifact, near_call_scope: object,
) -> tuple[Mapping[cython.longlong, frozenset[str]], str | None, str | None]:
    """Authenticate and prepare operation-local conditional CALL effects.

    Each step's effect is read through the step owner's own projection: a
    step's callee may be a universal closure, a byte-proven helper or a
    closure proven through its own near-call scope, and only that owner
    knows which state carries each kind's preserved segment registers.
    """
    step: object
    source_before: object = None
    dependencies_before: object = None
    near_call_effects: dict[cython.longlong, frozenset[str]] = {}
    if near_call_scope is not None:
        from .near_call_jump_scope import _dependency_facts_8616, authenticate_near_call_jump_scope_8616
        from .near_call_preservation import _conditional_callee_preserved_registers_8616
        from .source_graph_binding import canonical_source_graph_8616

        if not authenticate_near_call_jump_scope_8616(near_call_scope, project=near_call_scope.project, artifact=artifact):
            raise ValueError("near-call segment dependencies are stale")
        source_before = canonical_source_graph_8616(artifact.function_addr, artifact.blocks)
        dependencies_before = _dependency_facts_8616(near_call_scope)
        for step in near_call_scope.preservations:
            if step.theorem is None or step.callee is None:
                raise ValueError("near-call segment dependency missing")
            near_call_effects[id(step.theorem.instruction)] = frozenset(
                _conditional_callee_preserved_registers_8616(step.callee)
            )
    return MappingProxyType(near_call_effects), source_before, dependencies_before


@cython.ccall
def _reconcile_near_call_effects(
    artifact: IRFunctionArtifact, near_call_scope: object,
    source_before: object, dependencies_before: object,
) -> None:
    """Revalidate bytes and frozen dependencies before publishing solved state."""
    from .near_call_jump_scope import _dependency_facts_8616, authenticate_near_call_jump_scope_8616
    from .source_graph_binding import canonical_source_graph_8616

    if near_call_scope is not None and (
        not authenticate_near_call_jump_scope_8616(near_call_scope, project=near_call_scope.project, artifact=artifact)
        or operator.ne(source_before, canonical_source_graph_8616(artifact.function_addr, artifact.blocks))
        or operator.ne(dependencies_before, _dependency_facts_8616(near_call_scope))
    ):
        raise ValueError("near-call segment dependencies changed during solve")


@cython.ccall
def _restore_chain_fixed_point_8616(
    artifact: IRFunctionArtifact,
    predecessor_map: object,
    restore_sources: object,
    call_preservations: object,
    entry_context: SegmentEntryContext8616 | None,
    invocation_scope: Real16InvocationDomain8616 | None,
    declared_call_effects: object,
    near_call_effects: Mapping[int, frozenset[str]] | None,
    native_call_retentions: Mapping[cython.longlong, frozenset[str]] | None = None,
) -> SegmentStateSolution8616:
    """Re-solve while prior instruction entries still feed restore chains.

    Saved instruction entries are reachable only through a proved restore
    source; with no sources a second solve consumes identical inputs and
    cannot differ, so the propagation loop has no work to close over. Bound
    CALL-boundary evidence forces the original replay count because its
    revalidation consumes ambient traversal budget.
    """
    saved_entries: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
    solution = _solve_once(
        artifact, predecessor_map, restore_sources, saved_entries,
        call_preservations, entry_context, invocation_scope,
        declared_call_effects, near_call_effects, native_call_retentions,
    )
    if restore_sources or call_preservations or declared_call_effects:
        for _ in range(len(restore_sources) + 2):
            if operator.eq(solution.instruction_entry_states, saved_entries):
                break
            saved_entries = solution.instruction_entry_states
            solution = _solve_once(
                artifact, predecessor_map, restore_sources, saved_entries,
                call_preservations, entry_context, invocation_scope,
                declared_call_effects, near_call_effects, native_call_retentions,
            )
    return solution


@cython.ccall
def _require_distinct_near_scope(
    scope: object, view: object,
    invocation: object, entry: object,
) -> None:
    """Require independently supplied near scope with no competing entry domain."""
    if scope is not None and (view is None or invocation is not None or entry is not None):
        raise ValueError("near-call scope requires its distinct scoped view")


def _require_native_invocation_surface_8616(
    artifact: IRFunctionArtifact, scope: Real16InvocationDomain8616,
) -> None:
    """Authenticate ordinary coverage or an identical refusal-free chained body."""
    retained: object
    from .real16_invocation_domain import (
        Real16InvocationKind8616,
        _retained_parent_census_surface_8616,
        same_real16_entry_scope_8616,
    )

    if not same_real16_entry_scope_8616(scope, scope):
        raise ValueError("invocation scope is not bound to this registered IR")
    if scope.coverage is not None and scope.coverage.artifact is artifact:
        return
    retained = _retained_parent_census_surface_8616(scope)
    if (scope.kind is Real16InvocationKind8616.CALL_CHAINED and retained is not None
            and retained[0] is artifact and not artifact.refusals
            and not any(block.refusals for block in iter(artifact.blocks))):
        return
    raise ValueError("invocation scope is not bound to this registered IR")


@cython.ccall
def solve_segment_state_8616(
    artifact: IRFunctionArtifact,
    function_ssa: object,
    restore_sources: object,
    call_preservations: object = (),
    *,
    entry_context: SegmentEntryContext8616 | None = None,
    invocation_scope: Real16InvocationDomain8616 | None = None,
    near_call_scope: NearCallJumpScope8616 | None = None,
    scoped_view: (
        ScopedFunctionIRView8616 | ScopedNearReturnContinuationView8616 | ScopedIndirectTargetView8616 | ScopedNativeReturnView8616 | None
    ) = None,
    declared_call_effects: object = (),
    probe_call_retentions: Mapping[cython.longlong, frozenset[str]] | None = None,
) -> SegmentStateSolution8616:
    """Solve local restore chains with an optional exact-callsite entry relation.

    Invalid supplied contexts are caller contract errors, never permission to
    substitute a guessed relation. The default remains universal architectural
    live-ins; no contextual fact is published to project state.

    A supplied ``scoped_view`` switches only the predecessor relation to the
    view's authenticated effective CFG: the view must be bound to this
    identical raw artifact, the consuming entry must be supplied
    independently (never read back from the view) and must authenticate
    the retained view, and the universal registry route
    (``coverage.artifact is artifact``) is not required for the
    already-authenticated in-flight chain. A supplied ``function_ssa``
    must carry a predecessor map identical to the effective CFG —
    conflicting or vacuous supplied maps refuse rather than silently
    preferring one graph. Effect transfer and call-proof binding still
    run over the original source blocks and instruction objects; the
    conditional view is retained as scoped evidence, never published as
    universal function state.
    """
    scoped_projection: object
    if entry_context is not None and (
        not entry_context.complete or entry_context.callee.artifact is not artifact
    ):
        raise ValueError("segment entry context is not bound to this callee IR")
    scoped_projection = None
    _require_distinct_near_scope(near_call_scope, scoped_view, invocation_scope, entry_context)
    if scoped_view is None:
        if invocation_scope is not None:
            _require_native_invocation_surface_8616(artifact, invocation_scope)
        predecessor_map = (
            dict(function_ssa.predecessor_map)
            if function_ssa is not None and function_ssa.predecessor_map
            else build_x86_16_ir_predecessor_map(artifact)
        )
    else:
        from .near_return_continuation_view import (
            ScopedNearReturnContinuationView8616,
        )
        from .scoped_function_ir_view import ScopedFunctionIRView8616
        from .scoped_indirect_target_view import ScopedIndirectTargetView8616
        from .scoped_return_reachability import ScopedNativeReturnView8616

        if (
            type(scoped_view) is not ScopedFunctionIRView8616
            and type(scoped_view) is not ScopedNearReturnContinuationView8616
            and type(scoped_view) is not ScopedNativeReturnView8616
            and type(scoped_view) is not ScopedIndirectTargetView8616
        ):
            raise TypeError(
                "scoped segment state requires a typed scoped view owner"
            )
        predecessor_map, scoped_projection = _scoped_predecessor_map_8616(
            artifact, scoped_view, invocation_scope, near_call_scope
        )
        if function_ssa is not None:
            _require_supplied_predecessor_map_8616(
                function_ssa, set(predecessor_map), predecessor_map
            )
    from .scoped_return_reachability import authenticated_return_call_segments_8616

    return_effects = authenticated_return_call_segments_8616(artifact, invocation_scope, scoped_view)
    native_effects = dict(probe_call_retentions or {})
    for addr, lanes in return_effects.items():
        native_effects[addr] = native_effects.get(addr, lanes).intersection(lanes)
    near_call_effects, source_before, dependencies_before = _prepare_near_call_effects(artifact, near_call_scope)
    solution = _restore_chain_fixed_point_8616(
        artifact, predecessor_map, restore_sources, call_preservations,
        entry_context, invocation_scope, declared_call_effects, near_call_effects,
        native_effects,
    )
    _reconcile_near_call_effects(artifact, near_call_scope, source_before, dependencies_before)
    if scoped_projection is not None:
        solution = replace(solution, scoped_projection=scoped_projection, return_call_retentions=MappingProxyType(return_effects))
    return solution


@cython.ccall
def _solve_identity_segment_survey_8616(
    artifact: IRFunctionArtifact, survey: NativeEffectSurvey8616,
) -> tuple[SegmentStateSolution8616, cython.longlong]:
    """Solve identity transfers from the caller's freshly classified native survey.

    Only the canonical paired builder calls this private operation. No input
    CALL, segment write, unknown effect, or opaque instruction key is eligible.
    Ordinary predecessor joins preserve disconnected and loop behavior.
    """
    address: object
    row: object
    if not survey.segment_identity_transfer or survey.census_covered is not True:
        raise ValueError("identity transfer requires the complete fresh native survey")
    predecessors = build_x86_16_ir_predecessor_map(artifact)
    blocks = {item.block.addr: item for item in iter(survey.selector_blocks)}
    entries: dict[cython.longlong, dict[str, SegmentRegisterState]] = {address: {} for address in iter(blocks)}
    exits: dict[cython.longlong, dict[str, SegmentRegisterState]] = {address: {} for address in iter(blocks)}
    work = len(blocks)
    changed = True
    while changed:
        changed = False
        for address in sorted(blocks):
            work += 1
            incoming = _join_entry_state(predecessors, exits, address, artifact.function_addr, None)
            if operator.ne(incoming, entries[address]) or operator.ne(incoming, exits[address]):
                entries[address] = incoming
                exits[address] = dict(incoming)
                changed = True
    instruction_entries: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
    instruction_exits: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
    for address in sorted(blocks):
        item = blocks[address]
        work += 1
        block_entries: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
        block_exits: dict[InstructionStateKey, dict[str, SegmentRegisterState]] = {}
        for row in item.record_rows:
            work += 1
            if type(row.addr) is not int:
                raise ValueError("identity survey retained an opaque instruction key")
            block_entries.setdefault(row.addr, dict(entries[address]))
            block_exits[row.addr] = dict(exits[address])
        instruction_entries.update(block_entries)
        instruction_exits.update(block_exits)
    return SegmentStateSolution8616(entries, exits, instruction_entries, instruction_exits), work
