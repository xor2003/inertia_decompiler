# cython: language_level=3, infer_types=True
"""Layer: IR.
Responsibility: retain raw boot census identity without claiming proven CFG edges.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""
from __future__ import annotations
import typing
import cython

from dataclasses import dataclass

from inertia.frontend.x86_16.frontend_function_boundary import ExactFunctionRangeBoundary8616

from .core import IRFunctionArtifact
import dataclasses
import operator


@dataclasses.dataclass(frozen=True, )
class RawBootEntrySurface8616:
    """Exact raw startup facts; only an authenticated path census can prove them.

    This record grants neither complete coverage nor registry publication. Its
    boundary and artifact are retained by identity for replay and consumption.
    """

    artifact: IRFunctionArtifact
    boundary: ExactFunctionRangeBoundary8616


def raw_boot_entry_surface_pending_8616(surface: RawBootEntrySurface8616) -> cython.bint:
    """Return whether a raw surface's only refusals are pending window gates.

    Raw census geometry is not edge proof: the sole refusal a raw boot
    surface may carry is the importer's retained
    ``SELECTOR_WINDOW_UNPROVED`` obligation, which the consuming census
    discharges by re-evaluating each pending transfer's destination under
    the live register/tmp state, and at least one such pending obligation
    must exist — an empty refusal pool means the surface needs no raw
    bootstrap and belongs to the ordinary coverage route. Any other
    refusal kind — decode, fetch, or effect — means the surface was never
    a census this prover can close, so the surface is ineligible.
    """
    from .vex_terminal_jump import TerminalJumpRefusalReason8616

    allowed = TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED
    refusals = (
        *surface.artifact.refusals,
        *(
            row
            for block in iter(surface.artifact.blocks)
            for row in iter(block.refusals)
        ),
    )
    return bool(refusals) and all(
        operator.eq(refusal.kind, allowed) for refusal in iter(refusals)
    )


def declared_entry_surface_pending_8616(surface: RawBootEntrySurface8616) -> cython.bint:
    """Return whether a declared surface's only refusals are pending gates.

    A declared entry accepts a selector-pending surface exactly like a raw
    boot surface. It also accepts the importer's retained
    ``INDIRECT_TERMINAL_PENDING`` marker, but only when it names a block
    whose conditional inventory edge the same boundary retains: the
    consuming census re-evaluates that transfer under the live
    register/tmp/memory state and demands the single edge target. A marker
    anywhere else, or any other refusal kind, was never a census this
    prover can close.
    """
    from .vex_import import IRImportRefusalReason8616

    indirect = IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING
    dispatch_blocks = frozenset(edge.block_addr for edge in iter(surface.boundary.conditional_edges))
    for refusal in iter(surface.artifact.refusals):
        if not _declared_gate_8616(refusal, dispatch_blocks):
            return False
    pending = False
    for block in iter(surface.artifact.blocks):
        for refusal in iter(block.refusals):
            if not _declared_gate_8616(refusal, dispatch_blocks) or (
                operator.eq(refusal.kind, indirect) and operator.ne(refusal.block_addr, block.addr)
            ):
                return False
            pending = True
    return pending


def _declared_gate_8616(refusal: object, dispatch_blocks: frozenset) -> cython.bint:
    """Name one refusal a declared surface may retain for its consuming census."""
    from .vex_import import IRImportRefusalReason8616
    from .vex_terminal_jump import TerminalJumpRefusalReason8616

    if operator.eq(refusal.kind, TerminalJumpRefusalReason8616.SELECTOR_WINDOW_UNPROVED):
        return True
    return bool(
        operator.eq(refusal.kind, IRImportRefusalReason8616.INDIRECT_TERMINAL_PENDING)
        and operator.contains(dispatch_blocks, refusal.block_addr)
    )
