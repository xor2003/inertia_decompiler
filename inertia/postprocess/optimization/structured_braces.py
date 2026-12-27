# cython: language_level=3, infer_types=True
"""Keep structured C branches unambiguous within DOS compiler parser limits.

Layer: Rewrite/Postprocess cleanup.
Responsibility: Choose braces and transparent grouping for already structured
branches. Preserve statements, conditions, source anchors and their order.
Only a matched inner if may appear without braces before an outer else.
No semantic recovery or inspection of rendered text is permitted here.
"""

from __future__ import annotations

import operator
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CExpressionStatement,
    CIfBreak,
    CIfElse,
    CReturn,
    CStatements,
)

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

__all__ = (
    "StructuredBraceNormalizationStats8616",
    "normalize_multi_statement_braces_8616",
)


class _StructuredBraceCFunction8616(Protocol):
    """Minimal third-party generated C function surface."""

    statements: object


class _StructuredBraceCodegen8616(Protocol):
    """Dynamic angr codegen surface consumed by brace normalization."""

    cfunc: _StructuredBraceCFunction8616
    _inertia_structured_brace_normalization_stats_8616: StructuredBraceNormalizationStats8616


@dataclass(frozen=True)
class StructuredBraceNormalizationStats8616:
    """Closed evidence census for structured brace normalization."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong

    @property
    def changed(self) -> cython.bint:
        """Return whether at least one branch changed its rendering policy."""
        return self.materialized_count > 0

    @property
    def closed(self) -> cython.bint:
        """Return whether every classified branch was materialized."""
        return bool(
            0 <= self.classified_fact_count <= self.normalized_fact_count <= self.raw_fact_count
            and operator.eq(self.classified_fact_count, self.materialized_count + self.failure_count)
        )


class _BracePolicy8616(StrEnum):
    """A rendering decision for a single conditional."""

    KEEP = "keep"
    EXPLICIT = "explicit"
    GROUP_MATCHED = "group_matched"


def _rendered_statements_8616(node: object) -> Iterator[object]:
    """Look through statement lists without discarding their block addresses."""
    if isinstance(node, CStatements):
        for child in node.statements:
            yield from _rendered_statements_8616(child)
    elif node is not None:
        yield node


def _single_leaf_8616(body: object) -> bool:
    """Require a single statement that cannot capture a following else."""
    nodes = tuple(_rendered_statements_8616(body))
    return len(nodes) == 1 and isinstance(nodes[0], (CAssignment, CExpressionStatement, CReturn))


def _nested_guard_policy_8616(branch: CIfElse, body: object, guard: CIfElse) -> _BracePolicy8616:
    """Only group a closed conditional with an independent, simple outer else."""
    if guard.simplify_else_scope or guard.else_node is None:
        return _BracePolicy8616.EXPLICIT
    if not _single_leaf_8616(guard.else_node):
        return _BracePolicy8616.EXPLICIT
    if not isinstance(body, CStatements) or len(body.statements) <= 1:
        return _BracePolicy8616.KEEP
    if branch.simplify_else_scope or not _single_leaf_8616(branch.else_node):
        return _BracePolicy8616.KEEP
    return _BracePolicy8616.GROUP_MATCHED


def _brace_policy_8616(branch: CIfElse) -> _BracePolicy8616:
    """Preserve compound arms and guard against dangling else associations."""
    if len(branch.condition_and_nodes) != 1:
        return _BracePolicy8616.KEEP
    _condition, body = branch.condition_and_nodes[0]
    statements = tuple(_rendered_statements_8616(body))
    if len(statements) != 1:
        return _BracePolicy8616.EXPLICIT
    if branch.else_node is None:
        return _BracePolicy8616.KEEP
    if len(tuple(_rendered_statements_8616(branch.else_node))) != 1:
        return _BracePolicy8616.EXPLICIT
    guard = statements[0]
    if isinstance(guard, CIfBreak):
        return _BracePolicy8616.EXPLICIT
    if isinstance(guard, CIfElse):
        return _nested_guard_policy_8616(branch, body, guard)
    return _BracePolicy8616.KEEP


def normalize_multi_statement_braces_8616(codegen: object) -> cython.bint:
    """Apply the brace policy once per eligible structured conditional."""
    branch: object
    boundary = cast(_StructuredBraceCodegen8616, codegen)
    try:
        root = boundary.cfunc.statements
    except AttributeError:
        return False
    branches = tuple(
        node for node in _iter_c_nodes_deep_8616(root) if isinstance(node, CIfElse)
    )
    normalized = tuple(branch for branch in branches if branch.cstyle_ifs)
    decisions = tuple((branch, _brace_policy_8616(branch)) for branch in normalized)
    classified = tuple((node, policy) for node, policy in decisions if policy is not _BracePolicy8616.KEEP)
    materialized_count = 0
    for branch, policy in classified:
        if policy is _BracePolicy8616.EXPLICIT:
            branch.cstyle_ifs = False
        elif policy is _BracePolicy8616.GROUP_MATCHED:
            # angr checks the direct list length. Keep the zero-statement blocks
            # with the guard while showing the renderer a single child.
            condition, body = branch.condition_and_nodes[0]
            group = CStatements([body], codegen=branch.codegen)
            branch.condition_and_nodes = [(condition, group)]
        materialized_count += 1
    stats = StructuredBraceNormalizationStats8616(
        raw_fact_count=len(branches),
        normalized_fact_count=len(normalized),
        classified_fact_count=len(classified),
        materialized_count=materialized_count,
        failure_count=len(classified) - materialized_count,
    )
    if not stats.closed:
        raise ValueError("structured brace normalization evidence accounting is not closed")
    boundary._inertia_structured_brace_normalization_stats_8616 = stats
    return stats.changed
