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

from inertia.ir.core import IRFunctionArtifact, IRInstr, IRValue, MemSpace
from inertia.ir.direct_evidence_deadline import deadline_reached_8616
from inertia.ir.real16_invocation_domain import (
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
