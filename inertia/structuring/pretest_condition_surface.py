# cython: language_level=3, infer_types=True
"""Expose exact structured condition carriers for pretest loops.

Layer: Structuring.
Responsibility: project a pretest loop's explicit header and unique leading
break guard as typed C expressions for Structuring consumers, and locate that
guard when it stands behind the flag effects of its own condition block.
This module identifies only C-AST shape. It does not infer condition meaning,
invert predicates, recover values or types, or perform rewrite cleanup.

Owns CFG shape, loops, switches, and structured condition lowering from proven
IR/semantic evidence. Do not perform alias-state ownership, widening,
type/materialization recovery, rewrite cleanup, postprocess, or CLI/reporting
work here.
"""

from __future__ import annotations

import dataclasses
import operator
import typing
from dataclasses import dataclass

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBreak,
    CExpression,
    CForLoop,
    CIfBreak,
    CIfElse,
    CStatements,
    CWhileLoop,
)


@dataclasses.dataclass(frozen=True, )
class PretestConditionSurface8616:
    """Typed condition carriers owned by one structured pretest loop."""

    conditions: object
    leading_break_guard: CIfBreak | CIfElse | None


@cython.ccall
def _first_executable_statement_8616(node: object) -> object | None:
    """Return the first node reached through statement-list wrappers only."""
    candidate: object
    statement: object
    if not isinstance(node, CStatements):
        return node
    for statement in node.statements:
        candidate = _first_executable_statement_8616(statement)
        if candidate is not None:
            return candidate
    return None


@cython.ccall
def _break_only_8616(node: object) -> cython.bint:
    """Return whether ``node`` contains exactly one unconditional break."""
    if isinstance(node, CBreak):
        return True
    return (
        isinstance(node, CStatements)
        and len(node.statements) == 1
        and _break_only_8616(node.statements[0])
    )


@cython.ccall
def _leading_break_condition_8616(
    node: object,
) -> object:
    """Return one exact leading break condition and its structured owner."""
    if isinstance(node, CIfBreak):
        return (node.condition, node) if isinstance(node.condition, CExpression) else None
    if not isinstance(node, CIfElse) or node.else_node is not None:
        return None
    arms = tuple(node.condition_and_nodes)
    if len(arms) != 1:
        return None
    condition, body = arms[0]
    if not isinstance(condition, CExpression) or not _break_only_8616(body):
        return None
    return condition, node


def pretest_condition_surface_8616(
    loop: CForLoop | CWhileLoop,
) -> PretestConditionSurface8616:
    """Project exact header and leading-break expressions without semantics."""
    leading: object
    conditions: list[CExpression] = []
    if isinstance(loop.condition, CExpression):
        conditions.append(loop.condition)

    leading = _leading_break_condition_8616(
        _first_executable_statement_8616(loop.body)
    )
    guard = leading[1] if leading is not None else None
    if leading is not None and all(leading[0] is not item for item in iter(conditions)):
        conditions.append(leading[0])
    return PretestConditionSurface8616(tuple(conditions), guard)


def block_pretest_guard_8616(
    loop: CForLoop | CWhileLoop,
    key: tuple[cython.longlong, cython.longlong],
    producer_insn: object,
) -> CIfBreak | CIfElse | None:
    """Return the pretest break guard of ``key`` behind its producer's own effects.

    A condition block computes the flag effects of its compare and then
    branches. When those assignments precede the guard, the guard is still the
    loop's pretest. Every statement before it must be an assignment produced by
    the condition's own producer instruction inside the guard's block: a
    compare reads its operands, so its effects cannot define them. Any other
    statement may define what the condition reads and keeps the body guard.
    """
    statement: object
    guard: object
    tags: object
    guard_tags: object
    ins_addr, block_addr = key
    if not isinstance(producer_insn, int):
        return None
    # Statement-list wrappers are transparent; a control node is not.
    pending: list[object] = []
    statements = loop.body.statements if isinstance(loop.body, CStatements) else (loop.body,)
    pending.extend(reversed(tuple(statements)))
    while pending:
        statement = pending.pop()
        if isinstance(statement, CStatements):
            pending.extend(reversed(tuple(statement.statements or ())))
            continue
        if isinstance(statement, CAssignment):
            # Dynamic boundary: angr C nodes carry provenance tags optionally.
            tags = getattr(statement, "tags", None)
            if not isinstance(tags, dict):
                return None
            if operator.ne(tags.get("vex_block_addr"), block_addr) or operator.ne(tags.get("ins_addr"), producer_insn):
                return None
            continue
        if not isinstance(statement, (CIfBreak, CIfElse)):
            return None
        guard = _leading_break_condition_8616(statement)
        if guard is None:
            return None
        # Dynamic boundary: angr C nodes carry provenance tags optionally.
        guard_tags = getattr(statement, "tags", None)
        if isinstance(guard_tags, dict) and isinstance(guard_tags.get("ins_addr"), int):
            return statement if operator.eq(guard_tags["ins_addr"], ins_addr) else None
        return statement if operator.eq(guard[0].tags.get("ins_addr"), ins_addr) else None
    return None
