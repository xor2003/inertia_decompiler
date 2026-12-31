# cython: language_level=3, infer_types=True
"""Scope-bound caller CALL positions from authenticated call evidence.

Layer: Alias.
Responsibility: derive caller-before, callee-entry and caller-after word-SP
positions for one exact CALL through the canonical must-state stack solver,
with the callee's caller-visible SP effect supplied by a callsite-keyed
``ScopedCallStackContext8616`` overlay instead of universal effect fields.
A callsite the context admits without a binding takes its own transfer
from the universal effect fields, but its position still comes from the
overlay solve. The raw caller artifact is never mutated or re-sealed — the
overlay lives outside the instruction. A position projects only while the
carrier's dual scopes re-authenticate and its physical source still matches
this exact CALL; SP-only evidence never upgrades BP or stack-byte proof.
Owns storage identity. Do not perform semantics decoding, IR production,
lowering, structuring, rewrite, postprocess, or CLI/reporting work here.
Do not perform lowering, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import dataclasses
import operator
from dataclasses import field
from enum import StrEnum

import cython

from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.real16_invocation_domain import (
    Real16InvocationDomain8616,
    same_real16_entry_scope_8616,
)
from inertia.ir.scoped_call_stack_coordinates import (
    IRScopedCallStackCoordinates8616,
)

from .call_stack_positions import (
    CallStackPosition8616,
    _call_coordinates,
    _CallObserver,
    _predecessor_map,
)
from .scoped_call_stack_context import (
    ScopedCallEntryBinding8616,
    ScopedCallStackContext8616,
    _call_row_matches_carrier_8616,
)
from .segment_stack_restore import _solve_stack_states, _transfer_block
from .stack_restore_state import (
    StackRestoreState8616,
    join_stack_restore_states_8616,
)

__all__ = [
    "ScopedCallStackPositionFailure8616",
    "ScopedCallStackPositionResult8616",
    "prove_scoped_call_stack_position_8616",
    "solve_scoped_stack_states_8616",
]


class ScopedCallStackPositionFailure8616(StrEnum):
    """Why one exact source CALL cannot supply a scoped position proof."""

    SCOPE_ABSENT = "scope_absent"
    INVALID_SOURCE = "invalid_source"
    INVALID_CALL = "invalid_call"
    CONTEXT_UNBOUND = "context_unbound"
    CONTEXT_EXPIRED = "context_expired"
    SOURCE_MISMATCH = "source_mismatch"
    DELTA_UNPROVEN = "delta_unproven"
    TRANSFER_UNPROVEN = "transfer_unproven"
    UNKNOWN_POSITION = "unknown_position"
    FRAME_MISMATCH = "frame_mismatch"


@dataclasses.dataclass(frozen=True, )
class ScopedCallStackPositionResult8616:
    """Scope-bound position proof, or one explicit refusal.

    ``proof`` reuses the universal position record — it is a plain offset
    triple, never authority. ``complete`` stays permanently false; reading a
    position requires ``position_for(caller_scope, callee_scope)``, which
    re-runs the same scoped proof under the offered domains and requires an
    identical result.

    A bound callsite retains its carrier and callee domain. A callsite the
    context admitted without a binding keeps both ``None``: its own transfer
    is the universal effect fields, but its position was solved on the
    scoped overlay, so it is no more a universal proof than a bound one.
    """

    artifact: IRFunctionArtifact | None = field(
        default=None, compare=False, repr=False,
    )
    call: IRInstr | None = field(default=None, compare=False, repr=False)
    carrier: IRScopedCallStackCoordinates8616 | None = field(
        default=None, compare=False, repr=False,
    )
    caller_scope: Real16InvocationDomain8616 | None = field(
        default=None, compare=False, repr=False,
    )
    callee_scope: Real16InvocationDomain8616 | None = field(
        default=None, compare=False, repr=False,
    )
    context: ScopedCallStackContext8616 | None = field(
        default=None, compare=False, repr=False,
    )
    block_addr: cython.longlong = 0
    instruction_index: cython.longlong = 0
    proof: CallStackPosition8616 | None = None
    failure: ScopedCallStackPositionFailure8616 | None = None
    detail: str = ""
    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 1

    def _retained_position_is_accepted(self) -> cython.bint:
        """Require an accepted publication, independent of current source."""
        counts = (
            self.raw_fact_count, self.normalized_fact_count,
            self.classified_fact_count, self.materialized_count,
            self.failure_count,
        )
        return bool(
            self.failure is None and counts == (1, 1, 1, 1, 0)
            and all(type(count) is int for count in iter(counts))
        )

    @property
    def complete(self) -> cython.bint:
        """Scoped evidence is never context-free; see ``position_for``."""
        return self.complete_for(None, None)

    def complete_for(
        self,
        offered_caller_scope: object,
        offered_callee_scope: object,
    ) -> cython.bint:
        """Re-run the scoped proof under the offered domains.

        The offered scopes must share provenance with both retained domains,
        and a fresh solve under the retained context must reproduce the
        retained position exactly — source drift or foreign scopes refuse.
        A universal-transfer site has no retained callee domain, so the
        offered one must be absent too.
        """
        if self.artifact is None or self.context is None:
            return False
        if type(offered_caller_scope) is not Real16InvocationDomain8616:
            return False
        if offered_callee_scope is not None and type(offered_callee_scope) is not Real16InvocationDomain8616:
            return False
        if not self._accepts_scopes(offered_caller_scope, offered_callee_scope):
            return False
        fresh = prove_scoped_call_stack_position_8616(
            self.artifact, self.block_addr, self.instruction_index,
            offered_caller_scope, offered_callee_scope,
            context=self.context,
        )
        return fresh.failure is None and operator.eq(fresh.proof, self.proof)

    def _accepts_scopes(
        self, offered_caller_scope: Real16InvocationDomain8616,
        offered_callee_scope: Real16InvocationDomain8616 | None,
    ) -> cython.bint:
        """Check retained evidence and both domains before a fresh solve."""
        if not self._retained_position_is_accepted() or self.proof is None:
            return False
        if self.callee_scope is None:
            # Universal transfers and root replay both lack a separate callee domain.
            if self.carrier is not None or offered_callee_scope is not None:
                return False
        elif type(offered_callee_scope) is not Real16InvocationDomain8616:
            return False
        return (
            same_real16_entry_scope_8616(offered_caller_scope, self.caller_scope)
            and (self.callee_scope is None or same_real16_entry_scope_8616(
                offered_callee_scope, self.callee_scope))
        )

    def position_for(
        self,
        offered_caller_scope: object,
        offered_callee_scope: object,
    ) -> CallStackPosition8616 | None:
        """Project the retained position only under revalidated scopes."""
        if not self.complete_for(offered_caller_scope, offered_callee_scope):
            return None
        return self.proof



def _scoped_call_target_8616(
    artifact: IRFunctionArtifact,
    block_addr: cython.longlong,
    instruction_index: cython.longlong,
) -> tuple[IRBlock | None, IRInstr | None, ScopedCallStackPositionFailure8616 | None]:
    """Validate the raw artifact and resolve the exact CALL row."""
    block: object
    blocks = {block.addr: block for block in iter(artifact.blocks)}
    if (artifact.refusals or operator.ne(len(blocks), len(artifact.blocks))
            or artifact.function_addr not in blocks
            or any(block.refusals for block in iter(artifact.blocks))
            or any(successor not in blocks for block in iter(artifact.blocks)
                   for successor in iter(block.successor_addrs))):
        return None, None, ScopedCallStackPositionFailure8616.INVALID_SOURCE
    block = blocks.get(block_addr)
    if block is None or not 0 <= instruction_index < len(block.instrs):
        return None, None, ScopedCallStackPositionFailure8616.INVALID_CALL
    call = block.instrs[instruction_index]
    if call.op != "CALL" or call.addr is None:
        return None, None, ScopedCallStackPositionFailure8616.INVALID_CALL
    return block, call, None


def _map_owns_transfer_8616(
    context: ScopedCallStackContext8616,
    selected: ScopedCallEntryBinding8616,
    callee: Real16InvocationDomain8616,
) -> bool:
    """Only the exact callee of a unique binding can use the map's body proof."""
    if selected.callee_scope is not callee:
        return False
    return sum(binding.callsite_addr == selected.callsite_addr for binding in context.bindings) == 1


@cython.ccall
def _scoped_position_evidence_8616(
    call: IRInstr,
    context: ScopedCallStackContext8616,
    caller_scope: Real16InvocationDomain8616,
    callee_scope: Real16InvocationDomain8616,
) -> tuple[
    IRScopedCallStackCoordinates8616 | None,
    int | None,
    ScopedCallStackPositionFailure8616 | None,
]:
    """Authenticate the binding. Defer the same callee body to the required whole-map proof."""
    binding: object
    net: object
    binding = context.for_callsite(call.addr)
    if binding is None or type(binding) is not ScopedCallEntryBinding8616:
        return None, None, ScopedCallStackPositionFailure8616.CONTEXT_UNBOUND
    carrier = binding.carrier
    if not (
        type(carrier) is IRScopedCallStackCoordinates8616
        and carrier.failure is None
        and _call_row_matches_carrier_8616(call, carrier)
        and same_real16_entry_scope_8616(caller_scope, binding.caller_scope)
        and same_real16_entry_scope_8616(callee_scope, binding.callee_scope)
    ):
        return carrier, None, ScopedCallStackPositionFailure8616.SOURCE_MISMATCH
    if _map_owns_transfer_8616(context, binding, callee_scope):
        # The map authenticates its retained caller. A separate offered
        # caller must independently bind this same physical CALL and callee.
        if caller_scope is not binding.caller_scope:
            effect = carrier.effect
            if effect is None or not effect.binding_current_for(caller_scope, callee_scope):
                return carrier, None, ScopedCallStackPositionFailure8616.DELTA_UNPROVEN
        return carrier, None, None
    net = carrier.net_sp_delta_for(caller_scope, callee_scope)
    if net is None:
        return carrier, None, ScopedCallStackPositionFailure8616.DELTA_UNPROVEN
    return carrier, net, None


@cython.ccall
def _failure_result_8616(
    artifact: IRFunctionArtifact,
    call: IRInstr | None,
    block_addr: cython.longlong,
    instruction_index: cython.longlong,
    failure: ScopedCallStackPositionFailure8616,
    detail: object = "",
    *,
    carrier: IRScopedCallStackCoordinates8616 | None = None,
    caller_scope: Real16InvocationDomain8616 | None = None,
    callee_scope: Real16InvocationDomain8616 | None = None,
    context: ScopedCallStackContext8616 | None = None,
) -> ScopedCallStackPositionResult8616:
    """Publish one atomic scoped non-result with closed refusal counters."""
    return ScopedCallStackPositionResult8616(
        artifact, call, carrier, caller_scope, callee_scope, context,
        block_addr, instruction_index, None, failure, detail, 1, 1, 0, 0, 1,
    )


@cython.ccall
def solve_scoped_stack_states_8616(
    artifact: IRFunctionArtifact,
    offered_caller_scope: object,
    *,
    context: ScopedCallStackContext8616,
) -> object:
    """Run the shared solver with the context's fully-projected delta map.

    The offered caller domain must share provenance with every bound caller
    execution and the artifact must be the chain-bound caller artifact —
    a foreign artifact, foreign domain or unprojectable binding refuses
    the whole solve rather than silently dropping a call's effect.
    """
    deltas: object
    if type(context) is not ScopedCallStackContext8616:
        return None
    deltas = context.call_deltas_for(offered_caller_scope, artifact)
    if not isinstance(deltas, dict) or context.expired_8616:
        return None
    return _solve_stack_states(artifact, call_deltas=deltas)


@cython.ccall
def _bound_transfer_8616(
    call: IRInstr,
    context: ScopedCallStackContext8616,
    caller_scope: Real16InvocationDomain8616,
    callee_scope: Real16InvocationDomain8616 | None,
) -> tuple[object, object, object, ScopedCallStackPositionFailure8616 | None]:
    """Authenticate a bound callsite's transfer: ``(carrier, net, coordinates, failure)``."""
    carrier: object
    coordinates: object
    evidence_failure: object
    net: object
    if type(callee_scope) is not Real16InvocationDomain8616:
        return None, None, None, ScopedCallStackPositionFailure8616.SCOPE_ABSENT
    carrier, net, evidence_failure = _scoped_position_evidence_8616(
        call, context, caller_scope, callee_scope,
    )
    if evidence_failure is not None or carrier is None:
        return (carrier, None, None,
                evidence_failure or ScopedCallStackPositionFailure8616.DELTA_UNPROVEN)
    coordinates = carrier.coordinates
    if (coordinates is None or coordinates.return_addr is None
            or coordinates.return_frame_bytes is None
            or coordinates.target_addr is None):
        return carrier, None, None, ScopedCallStackPositionFailure8616.DELTA_UNPROVEN
    return carrier, net, coordinates, None


@cython.ccall
def _universal_transfer_8616(
    call: IRInstr,
) -> tuple[object, object, ScopedCallStackPositionFailure8616 | None]:
    """Read an unbound callsite's own transfer from the universal effect fields.

    The admission is the universal owner's: an authenticated frame and a
    proven net delta attached to this exact CALL row. The result is
    ``(net, coordinates, failure)``.
    """
    coordinates: object
    coordinates = _call_coordinates(call)
    if (coordinates is None or coordinates.return_addr is None
            or coordinates.return_frame_bytes is None
            or coordinates.net_sp_delta is None
            or coordinates.target_addr is None):
        return None, None, ScopedCallStackPositionFailure8616.TRANSFER_UNPROVEN
    return coordinates.net_sp_delta, coordinates, None


def _position_delta_map_8616(
    artifact: IRFunctionArtifact,
    call: IRInstr,
    context: ScopedCallStackContext8616,
    caller_scope: Real16InvocationDomain8616,
    callee_scope: Real16InvocationDomain8616 | None,
    carrier: object,
    net: object,
    failure: ScopedCallStackPositionFailure8616 | None,
    capture_deltas: dict[int, int] | None,
) -> tuple[dict[int, int] | None, object, ScopedCallStackPositionFailure8616 | None]:
    """Consume one live map for both the deferred transfer and the caller solve."""
    if failure is not None:
        return None, None, failure
    deltas = capture_deltas if capture_deltas is not None else context.call_deltas_for(caller_scope, artifact)
    if context.expired_8616:
        return None, None, ScopedCallStackPositionFailure8616.CONTEXT_EXPIRED
    if not isinstance(deltas, dict):
        # A refused sibling must not erase the selected transfer's own failure.
        # This diagnostic replay cannot authorize the solve.
        if (net is None and type(carrier) is IRScopedCallStackCoordinates8616
                and carrier.net_sp_delta_for(caller_scope, callee_scope) is None):
            return None, None, ScopedCallStackPositionFailure8616.DELTA_UNPROVEN
        return None, None, ScopedCallStackPositionFailure8616.CONTEXT_UNBOUND
    if net is None:
        net = deltas.get(call.addr)
        if net is None:
            return None, None, ScopedCallStackPositionFailure8616.DELTA_UNPROVEN
    return deltas, net, None


def _scoped_observed_positions_8616(
    artifact: IRFunctionArtifact, block: IRBlock, block_addr: cython.longlong,
    instruction_index: cython.longlong, call: IRInstr,
    deltas: dict[int, int] | None,
) -> tuple[object, object, ScopedCallStackPositionFailure8616 | None]:
    """Observe positions from the same authenticated deltas used for the selected transfer."""
    states: object
    states = None if deltas is None else _solve_stack_states(artifact, call_deltas=deltas)
    if states is None:
        return None, None, ScopedCallStackPositionFailure8616.CONTEXT_UNBOUND
    predecessors = _predecessor_map(artifact)
    incoming = tuple(states[pred] for pred in iter(predecessors[block_addr]))
    if operator.eq(block_addr, artifact.function_addr):
        incoming = (StackRestoreState8616(0), *incoming)
    if not incoming:
        return None, None, ScopedCallStackPositionFailure8616.UNKNOWN_POSITION
    observer = _CallObserver(call)
    _transfer_block(
        block_addr, block.instrs[:instruction_index + 1],
        join_stack_restore_states_8616(incoming),
        call_observer=observer.observe,
    )
    if observer.caller_before is None or observer.callee_entry is None:
        return None, None, ScopedCallStackPositionFailure8616.UNKNOWN_POSITION
    return observer.caller_before, observer.callee_entry, None


def _prove_scoped_call_stack_position_under_traversal_8616(
    artifact: IRFunctionArtifact,
    block_addr: cython.longlong,
    instruction_index: cython.longlong,
    caller_scope: Real16InvocationDomain8616 | None,
    callee_scope: Real16InvocationDomain8616 | None,
    context: ScopedCallStackContext8616 | None,
    capture_deltas: dict[int, int] | None = None,
) -> ScopedCallStackPositionResult8616:
    """Body of one scoped position proof; the public owner supplies the traversal.

    Authentication order mirrors the universal owner: exact source artifact,
    exact CALL row, then the callsite's transfer. A bound callsite
    authenticates its scoped binding — physical source match and projected
    net delta under both scopes. A callsite the context admits without a
    binding takes its own transfer from the universal effect fields exactly
    as the universal owner proves it (``callee_scope`` is then ignored); a
    context without that policy refuses it. Either way the position comes
    from the shared solver run with the context's overlay deltas, so
    downstream instructions see the real post-call SP.
    """
    before: object
    block: object
    call: object
    call_failure: object
    carrier: object
    coordinates: object
    entry: object
    net: object
    position_failure: object
    transfer_failure: object
    if (
        type(caller_scope) is not Real16InvocationDomain8616
        or type(context) is not ScopedCallStackContext8616
    ):
        return _failure_result_8616(
            artifact, None, block_addr, instruction_index,
            ScopedCallStackPositionFailure8616.SCOPE_ABSENT,
        )
    if context.expired_8616:
        # The overlay's cooperative deadline elapsed: refuse before any
        # re-validation, so a rescue never outlives the share it was given.
        return _failure_result_8616(
            artifact, None, block_addr, instruction_index,
            ScopedCallStackPositionFailure8616.CONTEXT_EXPIRED,
            caller_scope=caller_scope, context=context,
        )
    block, call, call_failure = _scoped_call_target_8616(
        artifact, block_addr, instruction_index,
    )
    if call_failure is not None or block is None or call is None or call.addr is None:
        return _failure_result_8616(
            artifact, call, block_addr, instruction_index,
            call_failure or ScopedCallStackPositionFailure8616.INVALID_CALL,
            caller_scope=caller_scope, callee_scope=callee_scope, context=context,
        )
    if context.for_callsite(call.addr) is None:
        if not context.universal_transfers:
            return _failure_result_8616(
                artifact, call, block_addr, instruction_index,
                ScopedCallStackPositionFailure8616.CONTEXT_UNBOUND,
                caller_scope=caller_scope, context=context,
            )
        coordinates = context.declared_coordinates(call) if context.declared_calls else None
        if coordinates is None:
            net, coordinates, transfer_failure = _universal_transfer_8616(call)
        else:
            net, transfer_failure = 0, None
        carrier, callee_scope = None, None
    else:
        carrier, net, coordinates, transfer_failure = _bound_transfer_8616(
            call, context, caller_scope, callee_scope,
        )
    deltas, net, transfer_failure = _position_delta_map_8616(
        artifact, call, context, caller_scope, callee_scope, carrier, net, transfer_failure, capture_deltas,
    )
    if transfer_failure is not None:
        return _failure_result_8616(
            artifact, call, block_addr, instruction_index, transfer_failure,
            caller_scope=caller_scope, callee_scope=callee_scope,
            carrier=carrier, context=context,
        )
    before, entry, position_failure = _scoped_observed_positions_8616(
        artifact, block, block_addr, instruction_index, call, deltas,
    )
    if position_failure is not None:
        return _failure_result_8616(
            artifact, call, block_addr, instruction_index, position_failure,
            caller_scope=caller_scope, callee_scope=callee_scope,
            carrier=carrier, context=context,
        )
    if operator.ne((entry - before) & 0xFFFF, (-coordinates.return_frame_bytes) & 0xFFFF):
        return _failure_result_8616(
            artifact, call, block_addr, instruction_index,
            ScopedCallStackPositionFailure8616.FRAME_MISMATCH,
            caller_scope=caller_scope, callee_scope=callee_scope,
            carrier=carrier, context=context,
        )
    proof = CallStackPosition8616(
        artifact.function_addr, block_addr, instruction_index, call.addr,
        coordinates.target_addr, coordinates.return_addr,
        coordinates.return_frame_bytes, before, entry, before + net,
    )
    return ScopedCallStackPositionResult8616(
        artifact, call, carrier, caller_scope, callee_scope, context,
        block_addr, instruction_index, proof, None, "", 1, 1, 1, 1, 0,
    )


def prove_scoped_call_stack_position_8616(
    artifact: IRFunctionArtifact,
    block_addr: cython.longlong,
    instruction_index: cython.longlong,
    caller_scope: Real16InvocationDomain8616 | None,
    callee_scope: Real16InvocationDomain8616 | None,
    *,
    context: ScopedCallStackContext8616 | None,
) -> ScopedCallStackPositionResult8616:
    """Reproduce one CALL's scoped positions from current CFG and scopes.

    One proof is one declared-entry dependency request. The entry scope
    comparisons, the callee coverage re-validation and the body solve it
    performs then recall their per-traversal verdicts instead of re-deriving
    the same caller and callee domains for every check, under the same
    resource policy the declared-entry preparation used (the universal default
    ledger cannot hold one proof's caller and callee derivations together).
    Every public proof is its own fresh request — an ambient one is inherited
    with its limits unchanged — so no verdict outlives the proof that produced
    it. Nothing is admitted that the separate checks would have refused: each
    check keeps its own gates, per-derivation budget and fresh body solve.
    """
    # Deferred: the traversal owner imports this package's IR consumers lazily,
    # and a module-level edge would close that cycle.
    from inertia.ir.segment_call_preservation import (
        declared_entry_dependency_traversal_scope_8616,
    )

    with declared_entry_dependency_traversal_scope_8616():
        return _prove_scoped_call_stack_position_under_traversal_8616(
            artifact, block_addr, instruction_index,
            caller_scope, callee_scope, context,
        )


def scoped_capture_positions_current_8616(
    artifact: IRFunctionArtifact,
    caller: Real16InvocationDomain8616,
    context: ScopedCallStackContext8616,
    results: tuple[ScopedCallStackPositionResult8616, ...],
) -> cython.bint:
    """Authenticate one capture's delta map once, solving each position independently.

    The map never leaves this check. Every site must belong to this exact
    source and context, retain its carrier and reprove the full SP position.
    """
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    if type(context) is not ScopedCallStackContext8616 or type(caller) is not Real16InvocationDomain8616:
        return False
    if not results or context.expired_8616:
        return False
    with declared_entry_dependency_traversal_scope_8616():
        deltas = context.call_deltas_for(caller, artifact)
        if not isinstance(deltas, dict) or context.expired_8616:
            return False
        for result in results:
            if result.artifact is not artifact or result.context is not context or result.proof is None:
                return False
            binding = context.for_callsite(result.proof.callsite_addr)
            if (None if binding is None else binding.carrier) is not result.carrier:
                return False
            callee = None if binding is None else binding.callee_scope
            if not result._accepts_scopes(caller, callee):
                return False
            fresh = _prove_scoped_call_stack_position_under_traversal_8616(
                artifact, result.block_addr, result.instruction_index,
                caller, callee, context, deltas,
            )
            if fresh.failure is not None or fresh.proof != result.proof:
                return False
        return not context.expired_8616
