# cython: language_level=3, infer_types=True
"""Prove a callee's returning SP transfer from its complete IR.

Layer: Alias.
Responsibility: consume authoritative instruction/CFG coverage and the existing
stack-state solver, retaining the SP displacement on every returning edge.
The displacement includes the machine RET updates already present in the IR.
It is not inferred from a return immediate or a calling-convention name.
A body containing CALL instructions is admitted only when every inner call
carries an independently proven per-call SP coordinate — attached to the
instruction or offered as detached evidence through the shared
``authenticated_call_sp_coordinate_delta_8616`` owner; any other external
effect still refuses the whole transfer.
Owns storage identity
Do not perform lowering, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import dataclasses
import operator
import typing
import builtins
from enum import StrEnum

import cython

from inertia.ir.ir_boundary_cfg import IRBoundaryCoverageResult8616

from .bp_preservation import _return_blocks_8616
from .segment_stack_restore import (
    _solve_stack_states,
    authenticated_call_evidence_delta_8616,
    authenticated_call_sp_coordinate_delta_8616,
)


class CalleeStackPointerFailure8616(StrEnum):
    """Why a complete returning SP transfer could not be established."""

    COVERAGE_INCOMPLETE = "coverage_incomplete"
    ENTRY_REENTERED = "entry_reentered"
    EXTERNAL_EFFECT = "external_effect"
    RETURN_UNPROVEN = "return_unproven"
    STACK_POINTER_UNKNOWN = "stack_pointer_unknown"
    RETURN_DELTAS_DISAGREE = "return_deltas_disagree"


@cython.ccall
def _word_delta_8616(value: cython.longlong) -> cython.longlong:
    """Express one modular word displacement in signed affine coordinates."""
    return ((value + 0x8000) & 0xFFFF) - 0x8000


@cython.ccall
def _external_effect_call_deltas_8616(
    artifact: object, call_evidence: object | None,
) -> dict[cython.longlong, cython.longlong] | None:
    """Return detached CALL overlays, or ``None`` on an unproven extern.

    Interrupt-like effects always refuse the whole transfer. A CALL admits
    its attached per-call effect first; only when that is absent may a
    detached evidence record offered by a composing consumer supply the same
    authenticated delta, which the solver applies as an SP-only overlay.
    """
    delta: object
    call_deltas: dict[cython.longlong, cython.longlong] = {}
    for block in iter(artifact.blocks):
        for row in iter(block.instrs):
            if row.op in {"INT", "INTERRUPT", "SYSCALL", "IRET"}:
                return None
            if row.op != "CALL":
                continue
            if authenticated_call_sp_coordinate_delta_8616(row) is not None:
                continue
            delta = None
            if call_evidence is not None and isinstance(row.addr, int):
                delta = authenticated_call_evidence_delta_8616(
                    row, call_evidence.get(row.addr)
                )
            if delta is None:
                return None
            call_deltas[typing.cast(int, row.addr)] = typing.cast(int, delta)
    return call_deltas


@cython.ccall
def _bp_preserving_call_addrs_8616(artifact: object, call_evidence: object) -> frozenset:
    """Collect callsites whose authenticated effect proves BP survives.

    Only effects that also authenticate their SP delta against the artifact's
    own CALL instruction count: the same record binding that admits the delta
    admits the preservation flag, so an unauthenticated record never keeps a
    caller frame coordinate alive.
    """
    effect: object
    row: object
    if not call_evidence:
        return frozenset()
    rows_by_addr = {
        row.addr: row
        for block in builtins.iter(artifact.blocks)
        for row in builtins.iter(block.instrs)
        if row.op == "CALL" and row.addr is not None
    }
    preserved: set[cython.longlong] = set()
    for callsite, effect in builtins.iter(call_evidence.items()):
        row = rows_by_addr.get(callsite)
        if row is None or not getattr(effect, "bp_preserved", False):
            continue
        if authenticated_call_evidence_delta_8616(row, effect) is None:
            continue
        preserved.add(callsite)
    return frozenset(preserved)


def _return_transfers_8616(
    coverage: IRBoundaryCoverageResult8616,
    call_evidence: object | None = None,
) -> tuple[CalleeStackPointerFailure8616 | None, tuple[tuple[cython.longlong, cython.longlong], ...]]:
    """Collect a common returning delta without assuming balanced bodies."""
    delta: object
    exits: object
    block: object
    if not coverage.complete:
        return CalleeStackPointerFailure8616.COVERAGE_INCOMPLETE, ()
    artifact = coverage.artifact
    if any(artifact.function_addr in block.successor_addrs for block in iter(artifact.blocks)):
        return CalleeStackPointerFailure8616.ENTRY_REENTERED, ()
    call_deltas = _external_effect_call_deltas_8616(artifact, call_evidence)
    if call_deltas is None:
        return CalleeStackPointerFailure8616.EXTERNAL_EFFECT, ()
    exits = _return_blocks_8616(artifact)
    if exits is None:
        return CalleeStackPointerFailure8616.RETURN_UNPROVEN, ()
    states = _solve_stack_states(
        artifact,
        call_deltas=call_deltas,
        bp_preserving_calls=_bp_preserving_call_addrs_8616(artifact, call_evidence),
    )
    transfers: list[tuple[cython.longlong, cython.longlong]] = []
    for block in sorted(exits, key=lambda item: item.addr):
        delta = states[block.addr].sp_delta
        if delta is None:
            return CalleeStackPointerFailure8616.STACK_POINTER_UNKNOWN, ()
        transfers.append((block.addr, _word_delta_8616(delta)))
    retained = tuple(transfers)
    if len({delta for _, delta in iter(retained)}) != 1:
        return CalleeStackPointerFailure8616.RETURN_DELTAS_DISAGREE, retained
    return None, retained


@dataclasses.dataclass(frozen=True, )
class CalleeStackPointerResult8616:
    """A source-bound whole-callee transfer, or one explicit refusal."""

    coverage: IRBoundaryCoverageResult8616
    failure: CalleeStackPointerFailure8616 | None
    return_transfers: object
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    call_evidence: object | None = dataclasses.field(default=None, compare=False, repr=False)

    def _retained_transfer_is_accepted(self) -> cython.bint:
        """Require an accepted publication, independently of its current source."""
        counts = (self.raw_fact_count, self.normalized_fact_count,
                  self.classified_fact_count, self.materialized_count, self.failure_count)
        return bool(
            self.failure is None and counts == (1, 1, 1, 1, 0)
            and all(type(count) is int for count in iter(counts))
        )

    @property
    def complete(self) -> cython.bint:
        """Recheck body identity and transfers before authorizing a consumer.

        Retained detached call evidence re-authenticates on every replay, so
        a mutated inner target revokes the transfer the same way a mutated
        own-body instruction does. Inside one ambient dependency traversal a
        proven revalidation settles once per request; a refusal is always
        re-derived so a later admission can still settle it. A settled verdict
        is served only while the live gates it skips — ``coverage.complete``
        and detached/attached call-effect re-authentication — still pass, so
        mutated own-body or inner-callee bytes revoke it inside the same
        request.
        """
        failure: object
        verdict: object
        if not self._retained_transfer_is_accepted():
            return False
        from inertia.ir.segment_call_preservation import (
            ambient_complete_revalidation_8616,
            settle_complete_revalidation_8616,
        )
        if ambient_complete_revalidation_8616(self):
            if not self.coverage.complete:
                return False
            deltas = _external_effect_call_deltas_8616(
                self.coverage.artifact, self.call_evidence
            )
            return deltas is not None
        failure, transfers = _return_transfers_8616(self.coverage, self.call_evidence)
        verdict = failure is None and operator.eq(transfers, self.return_transfers)
        if verdict:
            settle_complete_revalidation_8616(self)
        return verdict

    @property
    def observed_return_sp_delta(self) -> int | None:
        """Expose the retained transfer value without authorizing its currency.

        Structural inventories may count this fact without replaying its proof.
        Consumers requiring a current effect must use return_sp_delta or complete.
        """
        if not self._retained_transfer_is_accepted() or not self.return_transfers:
            return None
        return self.return_transfers[0][1]

    @property
    def return_sp_delta(self) -> int | None:
        """Return the entry-to-after-RET displacement only with a valid proof."""
        return self.observed_return_sp_delta if self.complete else None


@cython.ccall
def prove_callee_stack_pointer_8616(
    coverage: IRBoundaryCoverageResult8616,
    call_evidence: object | None = None,
) -> CalleeStackPointerResult8616:
    """Publish one retained transfer or an atomic conservative non-result.

    ``call_evidence`` maps a callsite address to a detached
    ``IRCallStackEffect8616`` derived at the semantics layer; each record is
    re-authenticated against the body's own instruction before its delta is
    admitted as a solver overlay.
    """
    failure: object
    failure, transfers = _return_transfers_8616(coverage, call_evidence)
    accepted = int(failure is None)
    return CalleeStackPointerResult8616(
        coverage, failure, transfers, 1, 1, accepted, accepted, 1 - accepted,
        call_evidence=call_evidence,
    )
