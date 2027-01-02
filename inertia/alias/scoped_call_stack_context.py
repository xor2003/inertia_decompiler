# cython: language_level=3, infer_types=True
"""Explicit callsite-keyed scoped evidence overlay for the Alias solver.

Layer: Alias.
Responsibility: bind each physical callsite to its retained
``IRScopedCallStackCoordinates8616`` carrier plus the caller and callee
invocation domains that authenticated it. The overlay never mutates or
re-seals source IR: the raw artifact keeps every pending refusal marker and
its instructions carry no scoped scalar. A delta map is produced only under
an offered caller domain that shares provenance with EVERY bound caller
execution — each binding then projects its own retained callee pair. Every
callee chain must have bound the artifact this context names — the solved
artifact itself, or the chain-bound artifact a consumer names for an
authenticated derivation of it — and every overlaid CALL must still match
its carrier's physical source, target and frame. One unprovable binding
refuses the whole map rather than guessing zero.
Owns storage identity. Do not perform semantics decoding, IR production,
lowering, structuring, rewrite, postprocess, or CLI/reporting work here.
Do not perform lowering, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import dataclasses
import operator
from dataclasses import field
from typing import cast

import cython

from inertia.ir.call_stack_coordinates import CallStackCoordinateRefusal8616, IRCallStackCoordinates8616
from inertia.ir.core import IRFunctionArtifact, IRInstr, IRValue, MemSpace
from inertia.ir.declared_entry_pipeline import GuardedBootEntry8616
from inertia.ir.declared_selector_invariant import DeclaredSelectorCallsite8616
from inertia.ir.direct_evidence_deadline import deadline_reached_8616
from inertia.ir.real16_invocation_domain import (
    DeclaredFunctionEntryLink8616,
    Real16CallChainLink8616,
    Real16InvocationDomain8616,
    same_real16_entry_scope_8616,
)
from inertia.ir.scoped_call_stack_coordinates import (
    IRScopedCallStackCoordinates8616,
)
from inertia.semantics.call_stack_effect_pipeline import CallSemanticProjection8616

__all__ = [
    "ScopedCallEntryBinding8616",
    "ScopedCallStackContext8616",
    "prove_scoped_call_stack_context_8616",
]


@dataclasses.dataclass(frozen=True, )
class ScopedCallEntryBinding8616:
    """One callsite's retained carrier and the two authenticating domains."""

    carrier: IRScopedCallStackCoordinates8616
    caller_scope: Real16InvocationDomain8616 = field(compare=False, repr=False)
    callee_scope: Real16InvocationDomain8616 = field(compare=False, repr=False)

    @property
    def callsite_addr(self) -> int | None:
        """Read the bound callsite from the physical coordinate record."""
        coordinates: object
        coordinates = self.carrier.coordinates
        return None if coordinates is None else coordinates.callsite_addr


@cython.ccall
def _call_row_matches_carrier_8616(
    call: IRInstr,
    carrier: IRScopedCallStackCoordinates8616,
) -> cython.bint:
    """Bind the carrier's physical record to this exact CALL instruction."""
    coordinates: object
    coordinates = carrier.coordinates
    if coordinates is None or carrier.effect is None:
        return False
    if (coordinates.source is None or coordinates.return_addr is None
            or coordinates.return_frame_bytes is None):
        return False
    if (not coordinates.source.matches_call(call)
            or operator.ne(coordinates.callsite_addr, call.addr)
            or type(coordinates.target_addr) is not int):
        return False
    target = call.args[0] if call.args else None
    if (isinstance(target, IRValue) and target.space is MemSpace.CONST
            and operator.ne(target.const, coordinates.target_addr)):
        return False
    return bool(
        operator.eq(carrier.effect.callsite_addr, coordinates.callsite_addr)
        and operator.eq(carrier.effect.target_addr, coordinates.target_addr)
    )


@cython.ccall
def _artifact_binds_callsite_8616(
    artifact: IRFunctionArtifact,
    callee_scope: Real16InvocationDomain8616,
) -> cython.bint:
    """Require the artifact the callee chain authenticated at link time.

    The retained link carries the identical registered caller artifact its
    census bound — a foreign or rebuilt artifact, even one decoding to the
    same text, is not that provenance.
    """
    chain = callee_scope.chain
    return (
        type(chain) is Real16CallChainLink8616
        and chain.callsite_artifact is artifact
    )


@dataclasses.dataclass(frozen=True, )
class ScopedCallStackContext8616:
    """Immutable per-callsite bindings consumed by the scoped solver path.

    ``chain_artifact`` is the registered caller artifact every binding's
    callee chain bound at link time; absent, the solved artifact must be
    that artifact itself. ``chain_projection`` is the call-Semantics
    projection whose source is that artifact: it lets a solve run on the
    projection's output artifact — the same caller execution, with its
    call effects materialized — and on nothing else. ``universal_transfers``
    is the rescue policy: a CALL without a binding is admitted when its own
    transfer is proven by universal effect fields. Its position still comes
    from the scoped solve, so its proof stays scope-restricted and never
    becomes a universal pass. ``deadline`` bounds a rescue overlay on the
    monotonic clock: once it elapses every consumer — the solve, a position
    proof, capture revalidation, a validator — refuses and the universal
    outcome stands, so a rescue can only spend the share it was given.
    """

    bindings: tuple[ScopedCallEntryBinding8616, ...] = ()
    chain_artifact: IRFunctionArtifact | None = field(
        default=None, compare=False, repr=False,
    )
    chain_projection: CallSemanticProjection8616 | None = field(
        default=None, compare=False, repr=False,
    )
    universal_transfers: cython.bint = False
    deadline: float | None = field(default=None, compare=False, repr=False)
    declared_calls: tuple[DeclaredSelectorCallsite8616, ...] = field(default=(), repr=False)
    declared_caller: Real16InvocationDomain8616 | None = field(default=None, repr=False)

    guarded_entry: GuardedBootEntry8616 | None = field(default=None, repr=False)

    def same_declared_path(self, other: ScopedCallStackContext8616) -> bool:
        """Check the shared premise before independently proving a regenerated projection."""
        if (self.chain_artifact is None or self.chain_artifact is not other.chain_artifact
                or not self.declared_calls or not other.declared_calls):
            return False
        previous = self.declared_calls[0].scope
        current = other.declared_calls[0].scope
        return (previous.project is current.project and previous.source is current.source
                and previous.path_binding is not None and previous.path_binding == current.path_binding
                and previous.path_binding.current(current.project))

    def _missing_stack_proof(self, coords: IRCallStackCoordinates8616) -> bool:
        """Allow only missing callee facts when the caller has independent argument evidence."""
        missing = CallStackCoordinateRefusal8616.CALLEE_STACK_EFFECT_UNPROVEN
        if coords.refusals == (missing,):
            return True
        return (self.guarded_entry is not None and coords.argument_top is not None
                and coords.caller_cleanup_bytes == coords.argument_top.extent_bytes
                and coords.refusals == (CallStackCoordinateRefusal8616.CALLEE_TERMINAL_EVIDENCE_INCOMPLETE, missing))

    def _balanced_coordinates(self, call: IRInstr) -> IRCallStackCoordinates8616 | None:
        """Match one projected CALL with a balanced live frame, pending whole-map authentication."""
        effect = call.call_stack_effect
        coords = effect.stack_coordinates if effect is not None else None
        target = call.args[0] if call.args else None
        if (coords is None or effect is None or coords.source is None or not coords.source.matches_call(call)):
            return None
        if coords.callsite_addr != call.addr or coords.return_frame_bytes != 2:
            return None
        if self._missing_stack_proof(coords):
            if coords.net_sp_delta is not None or effect.net_stack_delta is not None:
                return None
        else:
            # An ordinary leaf in the same replay may already have a complete
            # transfer. Recheck its own live source and require agreement with
            # the balanced frame before checking the declared edge below.
            from .call_stack_positions import _call_coordinates

            if coords.net_sp_delta != 0 or _call_coordinates(call) is not coords:
                return None
        if coords.callee_purged_bytes not in (None, 0) or coords.additional_return_bytes not in (None, 0):
            return None
        if (isinstance(target, IRValue) and target.space is MemSpace.CONST
                and target.const != coords.target_addr):
            return None
        return coords

    def declared_coordinates(self, call: IRInstr) -> IRCallStackCoordinates8616 | None:
        """Bind one declared call to its path-specific balanced frame."""
        coords = self._balanced_coordinates(call)
        if coords is None:
            return None
        for edge in self.declared_calls:
            path = edge.scope.path_binding
            if (path is not None and edge.callsite_addr == call.addr and edge.target_addr == coords.target_addr
                    and edge.next_addr == coords.return_addr
                    and path.balanced_near_call(edge.callsite_addr, edge.target_addr, edge.next_addr)):
                return coords
        return None

    def projected_coordinates(self, call: IRInstr) -> IRCallStackCoordinates8616 | None:
        """Match a candidate before the complete call map is authenticated."""
        entry = self.guarded_entry
        if entry is None:
            return self.declared_coordinates(call) if self.declared_calls else None
        coords = self._balanced_coordinates(call)
        if coords is None:
            return None
        for edge in entry.scope.guarded_returns:
            if (edge.callsite_addr == call.addr and edge.target_addr == coords.target_addr
                    and (edge.selector << 4) + edge.return_ip == coords.return_addr
                    and edge.net_sp_delta == 0):
                return coords
        return None

    def _guarded_deltas(self, caller: Real16InvocationDomain8616, artifact: IRFunctionArtifact) -> dict[int, int] | None:
        """Consume only balanced, replayed physical CALLs of the same guarded invocation."""
        from inertia.ir.guarded_call_projection import guarded_call_records_8616

        link = caller.chain
        entry = self.guarded_entry
        if entry is None or entry.scope is not caller or not entry.source_current(caller.project):
            return None
        if self.bindings or self.declared_calls:
            return None
        if (self.declared_caller is not None or type(link) is not Real16CallChainLink8616
                or link.callee_artifact is not self.chain_artifact):
            return None
        records = guarded_call_records_8616(caller, link.callee_artifact, link.callee_boundary)
        sites = {record.callsite_addr for record in records}
        if not sites or len(sites) != len(caller.guarded_returns):
            return None
        return self._balanced_deltas(artifact, sites)

    def _balanced_deltas(self, artifact: IRFunctionArtifact, sites: set[int]) -> dict[int, int] | None:
        """Require a bijection between authenticated sites and projected balanced calls."""
        result: dict[int, int] = {}
        for block in artifact.blocks:
            for row in block.instrs:
                if row.op == "CALL" and row.addr is not None and row.addr in sites:
                    if row.addr in result or self.projected_coordinates(row) is None:
                        return None
                    result[row.addr] = 0
        return result if sites == result.keys() else None

    def _declared_deltas(self, caller: object, artifact: IRFunctionArtifact) -> dict[int, int] | None:
        """Rebind all native dependencies and refuse ambiguous physical rows atomically."""
        from inertia.ir.declared_selector_invariant import consume_declared_selector_cs_preservation_batch_8616

        if (self.bindings or caller is not self.declared_caller or not isinstance(caller, Real16InvocationDomain8616)
                or not isinstance(caller.chain, DeclaredFunctionEntryLink8616)
                or caller.chain.artifact is not self.chain_artifact):
            return None
        scope = self.declared_calls[0].scope
        if (scope.root_link is not caller.chain or scope.path_binding is None
                or scope.path_binding.root is not caller.chain.admission
                or not scope.path_binding.current(scope.project)):
            return None
        sites = {edge.callsite_addr for edge in self.declared_calls if edge.scope is scope}
        if len(sites) != len(self.declared_calls):
            return None
        result = self._balanced_deltas(artifact, sites)
        if result is None:
            return None
        checks = consume_declared_selector_cs_preservation_batch_8616(scope.project, self.declared_calls)
        return result if isinstance(checks, tuple) and len(checks) == len(sites) and all(checks) else None

    @property
    def expired_8616(self) -> cython.bint:
        """Return whether the cooperative deadline elapsed; an expired overlay proves nothing."""
        return bool(deadline_reached_8616(self.deadline))

    def for_callsite(self, callsite_addr: int | None) -> ScopedCallEntryBinding8616 | None:
        """Return the binding owned by one exact callsite, never by prefix."""
        binding: object
        for binding in self.bindings:
            if operator.eq(binding.callsite_addr, callsite_addr):
                return binding
        return None

    def binds_artifact_8616(self, artifact: IRFunctionArtifact) -> cython.bint:
        """Return whether ``artifact`` is the caller execution the chains bound.

        The chain-bound artifact itself always qualifies. Without a retained
        chain artifact every binding checks the solved artifact directly. A
        different artifact qualifies only as the output of the retained
        projection, which must name the chain-bound artifact as its source.
        """
        chain: object
        projection: object
        chain = self.chain_artifact
        if chain is None or artifact is chain:
            return True
        projection = self.chain_projection
        if type(projection) is not CallSemanticProjection8616:
            return False
        retained = cast(CallSemanticProjection8616, projection)
        return bool(
            retained.source_ir is chain and retained.outputs.function is artifact
        )

    def call_deltas_for(
        self,
        offered_caller_scope: object,
        artifact: IRFunctionArtifact | None,
    ) -> object:
        """Project every bound callsite delta for one caller execution.

        The offered caller domain must share entry provenance with every
        bound caller scope — that is the single caller execution the
        bindings belong to. Each binding still projects through its own
        retained caller/callee pair, so distinct physical calls keep
        distinct callee domains. Each callee chain must have bound the
        artifact this context names, the solved artifact must be that
        artifact or the retained projection's output of it, and each
        callsite's physical CALL row of the solved artifact must still
        satisfy the carrier's physical source, target and frame. A projection
        may add further rows at the callsite address (call outputs); only the
        CALL row is ever matched. Any failure refuses the entire map.
        """
        call: object
        callsite: object
        delta: object
        binding: object
        bound: object
        if (
            type(offered_caller_scope) is not Real16InvocationDomain8616
            or offered_caller_scope.failure is not None
            or type(artifact) is not IRFunctionArtifact
            or not self.binds_artifact_8616(artifact)
            or self.expired_8616
        ):
            return None
        if self.guarded_entry is not None:
            return self._guarded_deltas(offered_caller_scope, artifact)
        if self.declared_calls:
            return self._declared_deltas(offered_caller_scope, artifact)
        bound = artifact if self.chain_artifact is None else self.chain_artifact
        instructions = {
            instr.addr: instr
            for block in iter(artifact.blocks)
            for instr in iter(block.instrs)
            if instr.addr is not None and instr.op == "CALL"
        }
        deltas: dict[cython.longlong, cython.longlong] = {}
        for binding in self.bindings:
            callsite = binding.callsite_addr
            if callsite is None:
                return None
            if not same_real16_entry_scope_8616(
                offered_caller_scope, binding.caller_scope,
            ):
                return None
            if not _artifact_binds_callsite_8616(bound, binding.callee_scope):
                return None
            call = instructions.get(callsite)
            if (
                call is None or call.op != "CALL"
                or not _call_row_matches_carrier_8616(call, binding.carrier)
            ):
                return None
            delta = binding.carrier.net_sp_delta_for(
                binding.caller_scope, binding.callee_scope,
            )
            if delta is None:
                return None
            deltas[callsite] = delta
        return deltas


@cython.ccall
def prove_scoped_call_stack_context_8616(
    bindings: object,
    *,
    chain_artifact: IRFunctionArtifact | None = None,
    chain_projection: CallSemanticProjection8616 | None = None,
    universal_transfers: cython.bint = False,
    deadline: float | None = None,
) -> ScopedCallStackContext8616 | None:
    """Authenticate one binding set; conflicting callsites refuse.

    Every carrier must be an accepted scoped publication retaining both its
    physical record and its effect, and every binding's declared domains
    must share provenance with the carrier's authenticated scope pair — a
    binding may not relabel another pair onto a valid carrier. Two bindings
    claiming one callsite, or a binding without a callsite, refuse the
    whole context rather than picking a winner. A supplied
    ``chain_artifact`` must be the exact artifact every binding's callee
    chain bound, and a supplied ``chain_projection`` must name that
    artifact as its source, or the context refuses.
    """
    callsite: object
    effect: object
    binding: object
    seen: set[cython.longlong] = set()
    if ((chain_artifact is not None and type(chain_artifact) is not IRFunctionArtifact)
            or (deadline is not None and type(deadline) is not float)):
        return None
    if chain_projection is not None and (
        chain_artifact is None
        or type(chain_projection) is not CallSemanticProjection8616
        or chain_projection.source_ir is not chain_artifact
    ):
        return None
    for binding in bindings:
        if type(binding) is not ScopedCallEntryBinding8616:
            return None
        carrier = binding.carrier
        if type(carrier) is not IRScopedCallStackCoordinates8616:
            return None
        effect = carrier.effect
        if (
            carrier.failure is not None
            or carrier.coordinates is None
            or effect is None
            or type(binding.caller_scope) is not Real16InvocationDomain8616
            or type(binding.callee_scope) is not Real16InvocationDomain8616
        ):
            return None
        if not (
            same_real16_entry_scope_8616(binding.caller_scope, effect.caller_scope)
            and same_real16_entry_scope_8616(binding.callee_scope, effect.callee_scope)
        ):
            return None
        callsite = binding.callsite_addr
        if callsite is None or callsite in seen:
            return None
        seen.add(callsite)
        if chain_artifact is not None and not _artifact_binds_callsite_8616(
            chain_artifact, binding.callee_scope,
        ):
            return None
    return ScopedCallStackContext8616(
        tuple(bindings), chain_artifact, chain_projection, universal_transfers,
        deadline)
