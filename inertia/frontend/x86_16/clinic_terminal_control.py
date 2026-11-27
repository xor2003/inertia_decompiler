# cython: language_level=3, infer_types=True
"""Transport proven native terminal JMP targets into converted AIL blocks.

Layer: Frontend/runtime.
Responsibility: at the Clinic VEX-to-AIL conversion boundary, bind the
per-block terminal direct-jump destination already proven by
``terminal_direct_jump_evidence_8616`` onto the exact ``Jump`` statement that
carries this block's own ``next`` operand, replacing only that operand with
the proven loader-linear ``Expr.Const``. A discovered indirect terminal — a
switch dispatch whose singleton target an invocation-bound discovery
evaluated under the consuming entry — is bound the same way by its owner.
Execution VEX is never mutated;
absent proof, byte/shape/segment mismatches, selector-window refusals,
non-native callers, and non-matching AIL terminals keep the symbolic operand
and are recorded as typed non-results under closed counters. No alias, type,
structuring, or rewrite-stage semantics are recovered here.
"""

from __future__ import annotations
import typing
import cython

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, cast

import pyvex
from angr import ailment

from inertia.ir.core import IRRefusal
from inertia.ir.vex_terminal_jump import (
    TerminalJumpEvidence8616,
    terminal_direct_jump_evidence_8616,
)

from .control_coordinates import ControlWidth
from .relative_control_edge import DecodedRelativeEdge
import dataclasses
import operator
import builtins

__all__ = (
    "CLINIC_TERMINAL_TRANSPORT_ATTR_8616",
    "ClinicTerminalBinding8616",
    "ClinicTerminalControlRefusal8616",
    "ClinicTerminalControlStats8616",
    "ClinicTerminalTransport8616",
    "rebind_terminal_indirect_jump_8616",
    "rebind_terminal_jump_8616",
    "record_clinic_terminal_transport_8616",
    "transport_terminal_direct_jump_8616",
)

# Typed report ledger stashed on the third-party Clinic instance so the
# per-block transport census survives for diagnostics without owning angr
# state. Tuple-append keeps earlier decisions immutable.
CLINIC_TERMINAL_TRANSPORT_ATTR_8616: str = "_inertia_terminal_jump_transports_8616"


class ClinicTerminalControlRefusal8616(StrEnum):
    """Typed transport reason a classified terminal kept its symbolic operand."""

    TERMINAL_STATEMENT_NOT_JUMP = "clinic_terminal_statement_not_jump"
    NEXT_OPERAND_UNBOUND = "clinic_terminal_next_operand_unbound"
    AIL_TARGET_MISMATCH = "clinic_terminal_ail_target_mismatch"
    AIL_SOURCE_MISMATCH = "clinic_terminal_ail_source_mismatch"
    MISSING_DECODED_EDGE = "clinic_terminal_missing_decoded_edge"
    DECODED_TARGET_MISMATCH = "clinic_terminal_decoded_target_mismatch"
    UNPROVEN_TARGET = "clinic_terminal_unproven_target"


@dataclasses.dataclass(frozen=True, )
class ClinicTerminalControlStats8616:
    """Closed five-stage ledger for one converted block terminal.

    ``raw_fact_count`` counts the examined ``Ijk_Boring`` terminal;
    ``normalized_fact_count`` and ``classified_fact_count`` are carried from
    the proof owner's own byte-decode and jump-form classification.
    ``materialized_count`` counts AIL terminal operands bound to the proven
    loader-linear constant; ``failure_count`` counts typed refusals from the
    proof owner or this transport, so a classified-but-unbound candidate is a
    counted failure, never a silent drop.
    """

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong

    @property
    def closed(self) -> cython.bint:
        """Every classified candidate either materialized or was refused."""
        counts = (
            self.raw_fact_count,
            self.normalized_fact_count,
            self.classified_fact_count,
            self.materialized_count,
            self.failure_count,
        )
        if not all(type(count) is int and count >= 0 for count in iter(counts)):
            return False
        return bool(
            self.normalized_fact_count <= self.raw_fact_count
            and self.classified_fact_count <= self.normalized_fact_count
            and operator.eq(self.classified_fact_count, self.materialized_count + self.failure_count)
        )

    def to_dict(self) -> dict[str, cython.longlong]:
        """Serialize the transport ledger for diagnostics and workers."""
        return {
            "raw_fact_count": self.raw_fact_count,
            "normalized_fact_count": self.normalized_fact_count,
            "classified_fact_count": self.classified_fact_count,
            "materialized_count": self.materialized_count,
            "failure_count": self.failure_count,
        }


@dataclasses.dataclass(frozen=True, )
class ClinicTerminalTransport8616:
    """Closed transport decision for one converted AIL block.

    ``applied`` is True only when the exact terminal ``Jump`` carrying this
    block's converted ``next`` operand was re-pointed at ``proven_target``.
    ``evidence`` retains the proof owner's full decision; ``refusal`` is this
    transport's own typed reason when a classified candidate could not be
    bound. Whenever ``applied`` is False the symbolic operand is preserved.
    """

    applied: cython.bint
    proven_target: int | None
    refusal: ClinicTerminalControlRefusal8616 | None
    detail: object
    stats: ClinicTerminalControlStats8616
    evidence: TerminalJumpEvidence8616 | None

    @property
    def refusals(self) -> object:
        """Return the proof owner's refusals for this block, if evidence ran."""
        return () if self.evidence is None else self.evidence.refusals

    def to_dict(self) -> dict[str, object]:
        """Serialize the decision for diagnostics and workers."""
        return {
            "applied": self.applied,
            "proven_target": self.proven_target,
            "refusal": None if self.refusal is None else self.refusal.value,
            "detail": self.detail,
            "stats": self.stats.to_dict(),
            "evidence": None if self.evidence is None else self.evidence.to_dict(),
        }


class _AngrBlockBoundary8616(Protocol):
    """Third-party angr block surface required by the transport."""

    vex: object


class _VexExitBoundary8616(Protocol):
    """Third-party IRSB surface required before the proof owner is invoked."""

    addr: cython.longlong
    jumpkind: object
    next: object
    statements: object
    tyenv: object


@cython.ccall
def _block_vex_8616(block: object) -> object | None:
    """Return the converted block's own VEX, or None when absent."""
    try:
        return cast(_AngrBlockBoundary8616, block).vex
    except AttributeError:
        return None


@cython.ccall
def _is_boring_8616(vex: object) -> cython.bint:
    """Restrict transport to unconditional-exit block tails."""
    try:
        jumpkind = cast(_VexExitBoundary8616, vex).jumpkind
    except AttributeError:
        return False
    return str(jumpkind) == "Ijk_Boring"


@cython.ccall
def _vex_statements_8616(vex: object) -> tuple[object, ...]:
    """Return the IRSB statement list, or empty when the surface is absent."""
    try:
        statements = cast(_VexExitBoundary8616, vex).statements
    except AttributeError:
        return ()
    try:
        return tuple(cast("Iterable[object]", statements))
    except TypeError:
        return ()


@cython.ccall
def _terminal_instruction_mark_8616(vex: object) -> object:
    """Return ``(addr, size)`` of the last decoded instruction, if recorded."""
    marks = [
        row for row in builtins.iter(_vex_statements_8616(vex)) if isinstance(row, pyvex.stmt.IMark)
    ]
    if not marks:
        return None
    last = marks[-1]
    try:
        return int(last.addr) + int(last.delta), int(last.len)
    except (AttributeError, TypeError, ValueError):
        return None


@cython.ccall
def _tmp_exprs_8616(vex: object) -> dict[cython.longlong, object]:
    """Collect ``WrTmp`` producers exactly as the IR and CFG consumers do."""
    return {
        row.tmp: row.data
        for row in builtins.iter(_vex_statements_8616(vex))
        if isinstance(row, pyvex.stmt.WrTmp)
    }


@cython.ccall
def _type_environment_8616(vex: object) -> object | None:
    """Return the IRSB type environment for segment-leaf sizing."""
    try:
        return cast(_VexExitBoundary8616, vex).tyenv
    except AttributeError:
        return None


@cython.ccall
def _skipped_8616() -> ClinicTerminalTransport8616:
    """Return the closed non-candidate decision: nothing was examined."""
    return ClinicTerminalTransport8616(
        applied=False,
        proven_target=None,
        refusal=None,
        detail="",
        stats=ClinicTerminalControlStats8616(0, 0, 0, 0, 0),
        evidence=None,
    )


@cython.ccall
def _result_8616(
    *,
    applied: cython.bint,
    proven_target: int | None,
    evidence: TerminalJumpEvidence8616,
    refusal: object,
    detail: object,
) -> ClinicTerminalTransport8616:
    """Close one evaluated decision with transport-adjusted counters."""
    stats = evidence.stats
    return ClinicTerminalTransport8616(
        applied=applied,
        proven_target=proven_target,
        refusal=refusal,
        detail=detail,
        stats=ClinicTerminalControlStats8616(
            raw_fact_count=stats.raw_fact_count,
            normalized_fact_count=stats.normalized_fact_count,
            classified_fact_count=stats.classified_fact_count,
            materialized_count=int(applied),
            failure_count=stats.failure_count + int(refusal is not None),
        ),
        evidence=evidence,
    )


@cython.ccall
def _bound_next_operand_8616(
    jump: ailment.Stmt.Jump, next_expr: object, type_environment: object,
) -> bool | None:
    """Check the AIL terminal operand is exactly this block's converted ``next``.

    ``True`` binds the ``Jump`` to the same temporary index or constant value
    the IRSB ``next`` carried; ``False`` means a different operand occupies
    the terminal; ``None`` means the ``next`` expression kind carries no
    bindable identity here.
    """
    target = jump.target
    if isinstance(next_expr, pyvex.expr.RdTmp):
        if operator.ne(target.bits, next_expr.result_size(cast(pyvex.IRTypeEnv, type_environment))):
            return False
        return (
            isinstance(target, ailment.Expr.Tmp)
            and operator.eq(target.tmp_idx, next_expr.tmp)
        )
    if isinstance(next_expr, pyvex.expr.Const):
        if operator.ne(target.bits, next_expr.result_size(cast(pyvex.IRTypeEnv, type_environment))):
            return False
        return (
            isinstance(target, ailment.Expr.Const)
            and operator.eq(target.value, next_expr.con.value)
        )
    return None


@cython.ccall
def _decoded_edge_target_8616(decoded: DecodedRelativeEdge) -> cython.longlong:
    """Recompute the proven destination from the retained exact bytes."""
    target = decoded.next_head + decoded.displacement
    if decoded.width is ControlWidth.DWORD:
        target &= 0xFFFFFFFF
    return target


@dataclasses.dataclass(frozen=True, )
class ClinicTerminalBinding8616:
    """Shared AIL terminal rebinding outcome for both transport owners.

    ``applied`` is True only when the exact terminal ``Jump`` carrying the
    block's own ``next`` operand was re-pointed at the supplied
    loader-linear constant; ``refusal`` is the typed reason the operand
    stayed symbolic and ``detail`` carries its human-readable form.
    """

    applied: cython.bint
    refusal: ClinicTerminalControlRefusal8616 | None
    detail: object


@cython.ccall
def rebind_terminal_jump_8616(
    converted: object,
    vex: object,
    decoded: object,
    target: cython.longlong,
    *,
    next_atom: Callable[[], cython.longlong],
) -> ClinicTerminalBinding8616:
    """Repoint the exact ``next``-carrying terminal Jump at ``target``.

    Shared binding core for the per-block and function-entry transports.
    Every check is a binding obligation, not a proof obligation: the
    caller supplies the loader-linear ``target`` its own proof owner
    published and the retained ``decoded`` carrier it was proved under. A
    terminal that is not this block's ``next`` operand, a mismatched
    instruction site, a missing decoded edge, or a destination that does
    not recompute from the retained bytes keeps the symbolic operand
    under a typed refusal.
    """
    bound: object
    mark: object
    if not isinstance(converted, ailment.Block):
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.TERMINAL_STATEMENT_NOT_JUMP,
            detail="converted terminal statement is not a Jump",
        )
    statements = list(converted.statements)
    terminal = statements[-1] if statements else None
    if not isinstance(terminal, ailment.Stmt.Jump):
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.TERMINAL_STATEMENT_NOT_JUMP,
            detail="converted terminal statement is not a Jump",
        )
    jump = cast(ailment.Stmt.Jump, terminal)
    bound = _bound_next_operand_8616(
        jump, cast(_VexExitBoundary8616, vex).next,
        cast(_VexExitBoundary8616, vex).tyenv,
    )
    if bound is None:
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.NEXT_OPERAND_UNBOUND,
            detail="next operand kind carries no bindable AIL identity",
        )
    if not bound:
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.AIL_TARGET_MISMATCH,
            detail="AIL terminal operand is not this block's next expression",
        )
    mark = _terminal_instruction_mark_8616(vex)
    if (
        operator.ne(converted.addr, cast(_VexExitBoundary8616, vex).addr)
        or mark is None
        or operator.ne(jump.tags.get("ins_addr"), mark[0])
    ):
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.AIL_SOURCE_MISMATCH,
            detail="AIL block or terminal instruction differs from source VEX",
        )
    if decoded is None:
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.MISSING_DECODED_EDGE,
            detail="proven target lacks the retained decoded edge",
        )
    decoded_target = _decoded_edge_target_8616(decoded)
    if target != decoded_target:
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.DECODED_TARGET_MISMATCH,
            detail=(
                f"proven target 0x{target:x} disagrees with "
                f"the decoded edge destination 0x{decoded_target:x}"
            ),
        )
    bits = cast(int, jump.target.bits)
    statements[-1] = ailment.Stmt.Jump(
        jump.idx,
        ailment.Expr.Const(next_atom(), target, bits),
        target_idx=cast(int | None, jump.target_idx),
        **dict(jump.tags),
    )
    converted.statements = statements
    return ClinicTerminalBinding8616(applied=True, refusal=None, detail="")


@cython.ccall
def rebind_terminal_indirect_jump_8616(
    converted: object,
    vex: object,
    instruction_addr: cython.longlong,
    target: cython.longlong,
    *,
    next_atom: Callable[[], cython.longlong],
) -> ClinicTerminalBinding8616:
    """Repoint a discovered indirect terminal ``Jump`` at its conditional ``target``.

    The caller supplies the destination its discovery owner evaluated under
    the consuming entry — a declared seed or a transported call row — so
    every check here is a binding obligation, not a proof. No decoded
    relative edge exists for this terminal: the converted terminal must be
    the ``Jump`` carrying this block's own ``next`` operand, and the VEX
    instruction mark, the AIL tag and the discovery must name the same
    instruction site. Anything else keeps the symbolic operand under a
    typed refusal.
    """
    bound: object
    mark: object
    if not isinstance(converted, ailment.Block):
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.TERMINAL_STATEMENT_NOT_JUMP,
            detail="converted terminal statement is not a Jump",
        )
    statements = list(converted.statements)
    terminal = statements[-1] if statements else None
    if not isinstance(terminal, ailment.Stmt.Jump):
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.TERMINAL_STATEMENT_NOT_JUMP,
            detail="converted terminal statement is not a Jump",
        )
    jump = cast(ailment.Stmt.Jump, terminal)
    bound = _bound_next_operand_8616(
        jump, cast(_VexExitBoundary8616, vex).next,
        cast(_VexExitBoundary8616, vex).tyenv,
    )
    if bound is None:
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.NEXT_OPERAND_UNBOUND,
            detail="next operand kind carries no bindable AIL identity",
        )
    if not bound:
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.AIL_TARGET_MISMATCH,
            detail="AIL terminal operand is not this block's next expression",
        )
    mark = _terminal_instruction_mark_8616(vex)
    if (
        operator.ne(converted.addr, cast(_VexExitBoundary8616, vex).addr)
        or mark is None
        or operator.ne(jump.tags.get("ins_addr"), mark[0])
        or operator.ne(mark[0], instruction_addr)
    ):
        return ClinicTerminalBinding8616(
            applied=False,
            refusal=ClinicTerminalControlRefusal8616.AIL_SOURCE_MISMATCH,
            detail="AIL block or terminal instruction differs from the discovered instruction",
        )
    bits = cast(int, jump.target.bits)
    statements[-1] = ailment.Stmt.Jump(
        jump.idx,
        ailment.Expr.Const(next_atom(), target, bits),
        target_idx=cast(int | None, jump.target_idx),
        **dict(jump.tags),
    )
    converted.statements = statements
    return ClinicTerminalBinding8616(applied=True, refusal=None, detail="")


@cython.ccall
def transport_terminal_direct_jump_8616(
    block: object,
    converted: object,
    *,
    next_atom: Callable[[], cython.longlong],
) -> ClinicTerminalTransport8616:
    """Bind the converted block's proven terminal JMP target, or refuse.

    ``block`` is the angr block boundary whose ``vex`` produced ``converted``;
    it is read, never mutated. ``converted`` is rewritten only at the exact
    terminal ``Jump`` whose operand is this block's own ``next`` expression,
    and only when the shared proof owner already published a loader-linear
    destination for the block's own terminal bytes. Every other outcome keeps
    the operand symbolic and records a typed non-result under closed counters.
    """
    mark: object
    vex: object
    if not isinstance(converted, ailment.Block):
        return _skipped_8616()
    vex = _block_vex_8616(block)
    if vex is None or not _is_boring_8616(vex):
        return _skipped_8616()
    mark = _terminal_instruction_mark_8616(vex)
    if mark is None:
        return _skipped_8616()
    instruction_addr, instruction_size = mark
    evidence = terminal_direct_jump_evidence_8616(
        block,
        vex,
        instruction_addr=instruction_addr,
        instruction_size=instruction_size,
        tmp_exprs=_tmp_exprs_8616(vex),
        type_environment=_type_environment_8616(vex),
    )
    if not evidence.retain:
        return _result_8616(
            applied=False, proven_target=None, evidence=evidence,
            refusal=None, detail="",
        )
    if evidence.proven_target is None:
        refusal = (
            None
            if evidence.failure is not None
            else ClinicTerminalControlRefusal8616.UNPROVEN_TARGET
        )
        detail = (
            evidence.refusals[0].detail
            if evidence.refusals
            else "terminal jump destination was not proven"
        )
        return _result_8616(
            applied=False, proven_target=None, evidence=evidence,
            refusal=refusal, detail=detail,
        )
    return _bind_proven_terminal_8616(converted, vex, evidence, next_atom)


@cython.ccall
def _bind_proven_terminal_8616(
    converted: ailment.Block,
    vex: object,
    evidence: TerminalJumpEvidence8616,
    next_atom: Callable[[], cython.longlong],
) -> ClinicTerminalTransport8616:
    """Repoint the exact ``next``-carrying terminal Jump at the proven target.

    Every check here is a binding obligation, not a proof obligation: the
    proof owner already published ``proven_target`` for the block's own
    bytes. A terminal that is not this block's ``next`` operand, or a
    destination that does not recompute from the retained decoded edge,
    keeps the symbolic operand under a typed refusal.
    """
    binding = rebind_terminal_jump_8616(
        converted,
        vex,
        evidence.decoded,
        cast(int, evidence.proven_target),
        next_atom=next_atom,
    )
    return _result_8616(
        applied=binding.applied,
        proven_target=(
            evidence.proven_target if binding.applied else None
        ),
        evidence=evidence,
        refusal=binding.refusal,
        detail=binding.detail,
    )


@cython.ccall
def record_clinic_terminal_transport_8616(
    clinic: object, report: ClinicTerminalTransport8616,
) -> None:
    """Append one decision to the clinic's typed transport ledger.

    Dynamic boundary: the ledger attribute lives on the third-party Clinic
    instance; tuple-append keeps earlier per-block decisions immutable.
    """
    reports: object
    reports = getattr(clinic, CLINIC_TERMINAL_TRANSPORT_ATTR_8616, ())
    if not isinstance(reports, tuple):
        reports = ()
    setattr(clinic, CLINIC_TERMINAL_TRANSPORT_ATTR_8616, tuple(reports) + (report,))
