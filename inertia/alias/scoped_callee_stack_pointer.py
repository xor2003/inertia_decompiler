# cython: language_level=3, infer_types=True
"""Prove a callee's returning SP transfer under one authenticated entry scope.

Layer: Alias.
Responsibility: consume ``IRBoundaryCoverageResult8616.complete_for(scope)``
together with the scope's authenticated entry register state, then run the
existing must-state stack solver over the scope's live effective blocks and
retain the entry-SP displacement on every returning edge. Numeric register
constants seeded from the chain are plain data values; they never become
SP-relative coordinates. The result stays scope-bound: it can never be read
as a context-free displacement, and every accessor re-authenticates the
offered scope, the retained coverage and the derived transfers.
Owns storage identity. Do not perform lowering, structuring, rewrite,
postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import dataclasses
import operator
from collections.abc import Mapping
from dataclasses import field
from enum import StrEnum
from typing import cast

import cython

from inertia.ir.core import IRBlock, IRCallStackEffect8616
from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageResult8616
from inertia.ir.near_return_continuation_view import ScopedNearReturnContinuationView8616
from inertia.ir.real16_invocation_domain import (
    DeclaredFunctionEntryLink8616,
    Real16CallChainLink8616,
    Real16InvocationDomain8616,
    same_real16_entry_scope_8616,
)
from inertia.ir.scoped_function_ir_view import (
    ScopedFunctionCFGProjection8616,
    ScopedFunctionIRView8616,
)
from inertia.ir.scoped_indirect_target_view import ScopedIndirectTargetView8616
from inertia.ir.scoped_return_reachability import ScopedNativeReturnView8616
from inertia.ir.segment_call_preservation import SegmentCallPreservationResult8616
from inertia.semantics.callsite_summary import CallsiteMachineFrameKind8616
from inertia.semantics.register_value_preservation import register_value_family_8616

from .bp_preservation import authenticated_stack_probe_body_8616, prove_bp_preservation_8616
from .callee_stack_pointer import _word_delta_8616, prove_callee_stack_pointer_8616
from .segment_stack_restore import _solve_stack_states
from .stack_pointer_snapshots import _GENERAL_WORD_REGISTERS

#: Every scoped view kind the IR coverage owner retains, each projecting the
#: control surface its entry reauthenticates; a body solve needs nothing else.
_SCOPED_BODY_VIEWS_8616: tuple[type, ...] = (
    ScopedNearReturnContinuationView8616,
    ScopedFunctionIRView8616,
    ScopedIndirectTargetView8616,
    ScopedNativeReturnView8616,
)
_EXTERNAL_OPS_8616 = frozenset({"INT", "INTERRUPT", "SYSCALL", "IRET"})
_SEEDABLE_REGISTERS_8616 = frozenset(
    member
    for register in builtins.iter(sorted(_GENERAL_WORD_REGISTERS))
    for member in builtins.iter(register_value_family_8616(register))
)


class ScopedCalleeStackPointerFailure8616(StrEnum):
    """Why a scope-bound returning SP transfer could not be established."""

    COVERAGE_INCOMPLETE = "coverage_incomplete"
    SCOPE_ABSENT = "scope_absent"
    SCOPE_UNBOUND = "scope_unbound"
    ENTRY_STATE_UNPROVEN = "entry_state_unproven"
    ENTRY_SEED_CONFLICT = "entry_seed_conflict"
    PROJECTION_REFUSED = "projection_refused"
    ENTRY_REENTERED = "entry_reentered"
    EXTERNAL_EFFECT = "external_effect"
    RETURN_UNPROVEN = "return_unproven"
    STACK_POINTER_UNKNOWN = "stack_pointer_unknown"
    RETURN_DELTAS_DISAGREE = "return_deltas_disagree"


@dataclasses.dataclass(frozen=True, )
class ScopedCalleeStackPointerResult8616:
    """A scope-bound returning-SP transfer, or one explicit refusal.

    ``coverage`` and ``scope`` retain the exact objects the transfer was
    proved from; both are provenance bindings, not authorization. Reading
    the delta requires ``complete_for(offered)`` under a scope that shares
    provenance with the retained one, while the retained coverage still
    authenticates and a fresh solve reproduces the retained transfers.
    """

    coverage: IRBoundaryCoverageResult8616 | None
    scope: Real16InvocationDomain8616 | None = field(
        default=None, compare=False, repr=False,
    )
    failure: ScopedCalleeStackPointerFailure8616 | None = None
    detail: str = ""
    return_transfers: tuple[tuple[cython.longlong, cython.longlong], ...] = ()
    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 1
    call_preservations: tuple[SegmentCallPreservationResult8616, ...] = ()

    def _retained_transfer_is_accepted(self) -> cython.bint:
        """Require an accepted publication, independently of its source."""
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
        """Scoped evidence is never context-free; see ``complete_for``."""
        return self.complete_for(None)

    def complete_for(
        self, offered_scope: object,
    ) -> cython.bint:
        """Authorize only under shared entry provenance and fresh evidence.

        The offered scope must be a typed invocation domain sharing
        provenance with the retained one, the retained coverage must still
        authenticate under it, and a fresh scoped solve must reproduce the
        retained transfers bit-for-bit. A foreign scope, a mutated surface,
        or a stale view revokes the verdict.
        """
        failure: object
        if not self._retained_transfer_is_accepted():
            return False
        if self.coverage is None or self.scope is None:
            return False
        if type(offered_scope) is not Real16InvocationDomain8616:
            return False
        if not same_real16_entry_scope_8616(offered_scope, self.scope):
            return False
        # The fresh solve authenticates the exact projection it consumes.
        # Its closed-body branch also verifies universal coverage.
        failure, transfers, _detail = _scoped_return_transfers_8616(
            self.coverage, offered_scope, self.call_preservations,
        )
        return failure is None and operator.eq(transfers, self.return_transfers)

    @property
    def observed_return_sp_delta(self) -> int | None:
        """Expose the retained delta for inventories without authorization."""
        if not self._retained_transfer_is_accepted() or not self.return_transfers:
            return None
        return self.return_transfers[0][1]

    def return_sp_delta_for(self, offered_scope: object) -> int | None:
        """Return the scoped entry-to-after-RET displacement only when proven."""
        return self.observed_return_sp_delta if self.complete_for(offered_scope) else None


@cython.ccall
def _seed_registers_8616(
    scope: Real16InvocationDomain8616,
) -> tuple[dict[str, int] | None, ScopedCalleeStackPointerFailure8616 | None, str]:
    """Extract authenticated entry register facts from the retained chain.

    Call-chained scopes transport the parent census's callsite register
    words; declared-entry scopes transport the declaration's fixed
    registers. Both keep the chain's own completeness obligation; anything
    else is not usable entry evidence. Only general word-register family
    members are seedable — frame and selector registers carry distinct
    coordinate meanings and are never numeric constants here.
    """
    pairs: object
    name: object
    word: object
    link = scope.chain
    pairs = None
    if type(link) is Real16CallChainLink8616:
        if not link.complete:
            return None, ScopedCalleeStackPointerFailure8616.ENTRY_STATE_UNPROVEN, "chain_incomplete"
        pairs = link.call_state
    elif type(link) is DeclaredFunctionEntryLink8616:
        if not link.admission.complete:
            return None, ScopedCalleeStackPointerFailure8616.ENTRY_STATE_UNPROVEN, "admission_incomplete"
        pairs = link.admission.spec.registers
    if type(pairs) is not tuple:
        return None, ScopedCalleeStackPointerFailure8616.ENTRY_STATE_UNPROVEN, "chain_kind"
    seed: dict[str, cython.longlong] = {}
    for name, word in cast(tuple[tuple[str, int], ...], pairs):
        if type(name) is not str or type(word) is not int:
            return None, ScopedCalleeStackPointerFailure8616.ENTRY_SEED_CONFLICT, "pair_shape"
        key = name.lower()
        if key not in _SEEDABLE_REGISTERS_8616:
            continue
        if word < 0 or word > 0xFFFF or (key in seed and operator.ne(seed[key], word)):
            return None, ScopedCalleeStackPointerFailure8616.ENTRY_SEED_CONFLICT, key
        seed[key] = word
    return seed, None, ""


def _live_scoped_blocks_8616(
    projection: ScopedFunctionCFGProjection8616,
) -> tuple[tuple[IRBlock, ...] | None, dict[cython.longlong, tuple[cython.longlong, ...]], ScopedCalleeStackPointerFailure8616 | None]:
    """Restrict the authenticated projection to its live effective surface.

    Unreachable block addresses stay on the shared artifact's pending
    records; they are only excluded from the solved graph. A pending
    refusal on a live block, or an edge leaving the live set, means the
    conditioned surface is not closed and the transfer refuses.
    """
    unreachable = projection.unreachable_block_addrs
    blocks = projection.blocks
    if type(blocks) is not tuple:
        return None, {}, ScopedCalleeStackPointerFailure8616.PROJECTION_REFUSED
    live = tuple(block for block in iter(cast(tuple[IRBlock, ...], blocks)) if block.addr not in unreachable)
    live_addrs = frozenset(block.addr for block in iter(live))
    if not live or projection.function_addr not in live_addrs:
        return None, {}, ScopedCalleeStackPointerFailure8616.PROJECTION_REFUSED
    if any(
        addr in live_addrs and projection.pending[addr] for addr in iter(projection.pending)
    ):
        return None, {}, ScopedCalleeStackPointerFailure8616.RETURN_UNPROVEN
    successors: dict[cython.longlong, tuple[cython.longlong, ...]] = {}
    for block in live:
        outgoing = tuple(projection.successors.get(block.addr, ()))
        if any(target not in live_addrs for target in iter(outgoing)):
            return None, {}, ScopedCalleeStackPointerFailure8616.PROJECTION_REFUSED
        successors[block.addr] = outgoing
    return live, successors, None


def _scoped_exit_blocks_8616(
    live: tuple[IRBlock, ...],
    successors: Mapping[cython.longlong, tuple[cython.longlong, ...]],
) -> tuple[tuple[IRBlock, ...] | None, ScopedCalleeStackPointerFailure8616 | None]:
    """Require every scoped exit to be exactly one final RET."""
    exits = tuple(block for block in iter(live) if not successors[block.addr])
    mid_ret = any(
        instruction.op == "RET" and operator.ne(index, len(block.instrs) - 1)
        for block in iter(live)
        for index, instruction in builtins.iter(enumerate(block.instrs))
    )
    terminal_ret_with_flow = any(
        successors[block.addr] and block.instrs and block.instrs[-1].op == "RET"
        for block in iter(live)
    )
    if (
        not exits
        or any(not block.instrs or block.instrs[-1].op != "RET" for block in iter(exits))
        or mid_ret
        or terminal_ret_with_flow
    ):
        return None, ScopedCalleeStackPointerFailure8616.RETURN_UNPROVEN
    return exits, None


@cython.ccall
def _scoped_projection_8616(
    coverage: IRBoundaryCoverageResult8616,
    scope: Real16InvocationDomain8616,
) -> tuple[ScopedFunctionCFGProjection8616 | None, ScopedCalleeStackPointerFailure8616 | None]:
    """Authenticate the coverage under the scope and yield its projection.

    ``validated_projection_for`` authenticates the retained chain once and
    returns the identical projection that authentication produced, so one
    consumer operation performs a single replay instead of revalidating
    the same ``(view, scope, mode)`` triple again here. The verdict,
    projection-refusal, and surface-identity checks below keep their
    original ordering and failure classes.
    """
    projection: object
    coverage_failure: object
    coverage_failure, projection = coverage.validated_projection_for(scope)
    if coverage_failure is not None:
        return None, ScopedCalleeStackPointerFailure8616.COVERAGE_INCOMPLETE
    view = coverage.scoped_view
    if type(view) not in _SCOPED_BODY_VIEWS_8616:
        return None, ScopedCalleeStackPointerFailure8616.SCOPE_UNBOUND
    if projection is None:
        return None, ScopedCalleeStackPointerFailure8616.PROJECTION_REFUSED
    if projection.source_artifact is not coverage.artifact:
        return None, ScopedCalleeStackPointerFailure8616.SCOPE_UNBOUND
    return projection, None


def _stack_body_surface_8616(
    coverage: IRBoundaryCoverageResult8616,
    scope: Real16InvocationDomain8616,
    call_preservations: tuple[SegmentCallPreservationResult8616, ...],
) -> tuple[
    tuple[IRBlock, ...] | None, Mapping[int, tuple[int, ...]] | None,
    ScopedCalleeStackPointerFailure8616 | None,
]:
    """Select a projected body or the exact closed body of the chained scope."""
    if coverage.scoped_view is not None or not call_preservations:
        projection, failure = _scoped_projection_8616(coverage, scope)
        if projection is None or failure is not None:
            return None, None, failure
        return _live_scoped_blocks_8616(projection)
    chain = scope.chain
    if (type(chain) is not Real16CallChainLink8616 or chain.callee_artifact is not coverage.artifact
            or chain.callee_boundary is not coverage.boundary or not scope.complete):
        return None, None, ScopedCalleeStackPointerFailure8616.SCOPE_UNBOUND
    if not coverage.complete:
        return None, None, ScopedCalleeStackPointerFailure8616.COVERAGE_INCOMPLETE
    blocks = coverage.artifact.blocks
    return blocks, {block.addr: block.successor_addrs for block in blocks}, None


def _probe_effects_8616(
    coverage: IRBoundaryCoverageResult8616, sites: frozenset[int],
) -> dict[int, IRCallStackEffect8616] | None:
    """Expose only complete, individually bound probes to the detached solver."""
    if not sites:
        return {}
    body = authenticated_stack_probe_body_8616(coverage, sites)
    if body is None:
        return None
    return {
        row.addr: row.call_stack_effect
        for block in body.blocks for row in block.instrs
        if row.op == "CALL" and row.addr is not None and row.addr in sites and row.call_stack_effect is not None
    }


def _indirect_callee_transfer_8616(
    proof: SegmentCallPreservationResult8616, scope: Real16InvocationDomain8616,
) -> tuple[int, bool] | None:
    """Require the callback's measured near return and independent BP proof."""
    if proof.indirect_target is None or not proof.complete_for(scope):
        return None
    callee = proof.callee
    effects = _probe_effects_8616(callee.coverage, frozenset(callee.state.probe_call_retentions))
    if effects is None:
        return None
    delta = prove_callee_stack_pointer_8616(callee.coverage, call_evidence=effects).return_sp_delta
    if delta is None:
        return None
    return (
        _word_delta_8616(delta - CallsiteMachineFrameKind8616.NEAR.return_frame_width),
        prove_bp_preservation_8616(callee.coverage).complete,
    )


def _scoped_indirect_call_transfers_8616(
    coverage: IRBoundaryCoverageResult8616,
    scope: Real16InvocationDomain8616,
    live: tuple[IRBlock, ...],
    proofs: tuple[SegmentCallPreservationResult8616, ...],
) -> tuple[dict[int, int], frozenset[int]] | None:
    """Compose authenticated near-word indirect calls as detached stack transfers."""
    rows = tuple(row for block in live for row in block.instrs)
    if any(row.op in _EXTERNAL_OPS_8616 for row in rows):
        return None
    calls = [row.addr for row in rows if row.op == "CALL"]
    sites = frozenset(site for site in calls if type(site) is int)
    if len(sites) != len(calls):
        return None
    deltas: dict[int, int] = {}
    preserves_bp: set[int] = set()
    for proof in proofs:
        if (type(proof) is not SegmentCallPreservationResult8616 or proof.caller is not coverage
                or proof.callsite_addr not in sites or proof.callsite_addr in deltas):
            return None
        transfer = _indirect_callee_transfer_8616(proof, scope)
        if transfer is None:
            return None
        deltas[proof.callsite_addr] = transfer[0]
        if transfer[1]:
            preserves_bp.add(proof.callsite_addr)
    effects = _probe_effects_8616(coverage, sites.difference(deltas))
    if effects is None or effects.keys() != sites.difference(deltas):
        return None
    for site, effect in effects.items():
        if effect.net_stack_delta is None:
            return None
        deltas[site] = effect.net_stack_delta
        preserves_bp.add(site)
    return deltas, frozenset(preserves_bp)


def _exit_transfers_8616(
    coverage: IRBoundaryCoverageResult8616,
    scope: Real16InvocationDomain8616,
    live: tuple[IRBlock, ...],
    successors: Mapping[cython.longlong, tuple[cython.longlong, ...]],
    exits: tuple[IRBlock, ...],
    call_deltas: dict[int, int],
    bp_preserving: frozenset[int],
) -> tuple[ScopedCalleeStackPointerFailure8616 | None, tuple[tuple[cython.longlong, cython.longlong], ...], str]:
    """Seed authenticated entry constants and read a common exit delta."""
    delta: object
    seed: object
    seed_failure: object
    block: object
    seed, seed_failure, detail = _seed_registers_8616(scope)
    if seed_failure is not None or seed is None:
        return seed_failure, (), detail
    states = _solve_stack_states(
        coverage.artifact,
        entry_constants=seed,
        scoped_blocks=live,
        scoped_successors=successors,
        call_deltas=call_deltas,
        bp_preserving_calls=bp_preserving,
    )
    transfers: list[tuple[cython.longlong, cython.longlong]] = []
    for block in sorted(exits, key=lambda item: item.addr):
        delta = states[block.addr].sp_delta
        if delta is None:
            return ScopedCalleeStackPointerFailure8616.STACK_POINTER_UNKNOWN, (), ""
        transfers.append((block.addr, _word_delta_8616(delta)))
    retained = tuple(transfers)
    if len({delta for _, delta in iter(retained)}) != 1:
        return ScopedCalleeStackPointerFailure8616.RETURN_DELTAS_DISAGREE, retained, ""
    return None, retained, ""


def _scoped_return_transfers_8616(
    coverage: IRBoundaryCoverageResult8616,
    scope: Real16InvocationDomain8616,
    call_preservations: tuple[SegmentCallPreservationResult8616, ...],
) -> tuple[ScopedCalleeStackPointerFailure8616 | None, tuple[tuple[int, int], ...], str]:
    """Solve the scope's live surface and collect a common returning delta."""
    live: tuple[IRBlock, ...] | None
    live, successors, failure = _stack_body_surface_8616(coverage, scope, call_preservations)
    if live is None or successors is None or failure is not None:
        return failure, (), ""
    if any(
        coverage.artifact.function_addr in outgoing for outgoing in builtins.iter(successors.values())
    ):
        return ScopedCalleeStackPointerFailure8616.ENTRY_REENTERED, (), ""
    call_transfers = _scoped_indirect_call_transfers_8616(coverage, scope, live, call_preservations)
    if call_transfers is None:
        return ScopedCalleeStackPointerFailure8616.EXTERNAL_EFFECT, (), ""
    exits, failure = _scoped_exit_blocks_8616(live, successors)
    if exits is None or failure is not None:
        return failure, (), ""
    deltas, preserves_bp = call_transfers
    return _exit_transfers_8616(coverage, scope, live, successors, exits, deltas, preserves_bp)


@cython.ccall
def prove_scoped_callee_stack_pointer_8616(
    coverage: IRBoundaryCoverageResult8616 | None,
    consuming_scope: object,
    call_preservations: tuple[SegmentCallPreservationResult8616, ...] = (),
) -> ScopedCalleeStackPointerResult8616:
    """Publish one scope-bound returning-SP transfer or a typed refusal.

    The invocation domain supplies authenticated entry registers. Coverage
    supplies either its scope-authenticated CFG projection or the exact
    closed body bound by the invocation chain. Each live indirect CALL
    needs a scope-bound proof before its SP transfer participates in the
    solve. The solver retains the supplied proofs for revalidation.
    """
    failure: object
    if consuming_scope is None:
        return ScopedCalleeStackPointerResult8616(
            coverage, None, ScopedCalleeStackPointerFailure8616.SCOPE_ABSENT, "",
        )
    if type(consuming_scope) is not Real16InvocationDomain8616:
        return ScopedCalleeStackPointerResult8616(
            coverage, None, ScopedCalleeStackPointerFailure8616.SCOPE_UNBOUND, "",
        )
    if type(coverage) is not IRBoundaryCoverageResult8616:
        return ScopedCalleeStackPointerResult8616(
            None, consuming_scope, ScopedCalleeStackPointerFailure8616.COVERAGE_INCOMPLETE, "",
        )
    failure, transfers, detail = _scoped_return_transfers_8616(coverage, consuming_scope, call_preservations)
    accepted = int(failure is None)
    return ScopedCalleeStackPointerResult8616(
        coverage,
        consuming_scope,
        failure,
        detail,
        transfers,
        1,
        1,
        accepted,
        accepted,
        1 - accepted,
        call_preservations,
    )
