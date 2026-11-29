# cython: language_level=3, infer_types=True
"""A register-zeroing self-XOR reads no value: fold it and drop the call capture it kept alive.

Layer: Types/Lowering.
Responsibility: canonicalize ``x ^ x`` to a typed zero when both operands are
the identical expression and neither evaluates a call, an assignment or a
statement sequence; when the folded operand was a register SSA variable and a
direct ``v = f()`` statement is its only remaining definition, that capture
becomes the standalone call ``f()``. Owns that one algebraic identity and its
consequence on the structured C AST. No alias-state ownership, type recovery
from names, or rendered-text matching.
Consumes alias, widening, and typed facts
Do not recover semantics from COD, source, assembly, or rendered C text
"""

from __future__ import annotations

import dataclasses
from enum import StrEnum

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimType, SimTypeShort

from .c_ast_utils import _iter_c_nodes_deep_8616, _replace_c_children_8616, _same_c_expression_8616
from .dead_register_carriers import _register_read_owner_ids_8616, _register_ssa_identity_8616

__all__ = (
    "SelfXorZeroIdentityResult8616",
    "SelfXorZeroIdentityStats8616",
    "SelfXorZeroIdentityVerdict8616",
    "lower_self_xor_zero_identities_8616",
)


class SelfXorZeroIdentityVerdict8616(StrEnum):
    """Typed outcome of self-XOR zero identity lowering."""

    NO_CANDIDATE = "no_candidate"
    MATERIALIZED = "materialized"
    UNKNOWN_REFUSE = "unknown_refuse"


@dataclasses.dataclass()
class SelfXorZeroIdentityStats8616:
    """Closed evidence counters for the identity and for the captures it frees.

    ``raw`` counts every Xor node, ``normalized`` those with identical operands,
    ``classified`` those whose operand evaluates no effect, ``materialized`` those
    replaced in the tree, and ``failure`` the classified ones the tree kept.
    ``capture_*`` count the direct ``v = f()`` statements of a folded register
    operand: seen, unread once the fold removed its only reads, lowered to the
    standalone call, and kept.
    """

    raw_fact_count: int = 0
    normalized_fact_count: int = 0
    classified_fact_count: int = 0
    materialized_count: int = 0
    failure_count: int = 0
    capture_raw_fact_count: int = 0
    capture_normalized_count: int = 0
    capture_materialized_count: int = 0
    capture_failure_count: int = 0


@dataclasses.dataclass(frozen=True, )
class SelfXorZeroIdentityResult8616:
    """Typed result published by the Types/Lowering owner."""

    verdict: SelfXorZeroIdentityVerdict8616
    stats: SelfXorZeroIdentityStats8616

    @property
    def changed(self) -> cython.bint:
        """Return whether the tree lost a self-XOR or a call capture the fold made unread."""
        return bool(self.stats.materialized_count > 0 or self.stats.capture_materialized_count > 0)


_EFFECTFUL_NODES_8616 = (
    structured_c.CFunctionCall,
    structured_c.CAssignment,
    structured_c.CMultiStatementExpression,
)


@cython.ccall
def _evaluates_no_effect_8616(operand: object) -> cython.bint:
    """Return whether ``operand`` only reads values: no call, assignment or statement sequence."""
    node: object
    if isinstance(operand, _EFFECTFUL_NODES_8616):
        return False
    for node in _iter_c_nodes_deep_8616(operand):
        if isinstance(node, _EFFECTFUL_NODES_8616):
            return False
    return True


def _self_xor_replacement_type_8616(node: structured_c.CBinaryOp) -> SimType:
    """Return the Xor's own type, else its operand's, else a plain 16-bit signed integer."""
    if isinstance(node.type, SimType):
        return node.type
    if isinstance(node.lhs.type, SimType):
        return node.lhs.type
    return SimTypeShort(False)


def _classify_self_xors_8616(
    root: object, stats: SelfXorZeroIdentityStats8616, candidates: dict[int, SimType], operands: set[object],
) -> None:
    """Count every Xor and retain each classified self-XOR's zero type and register operand identity."""
    node: object
    identity: object
    for node in _iter_c_nodes_deep_8616(root):
        if not isinstance(node, structured_c.CBinaryOp) or node.op != "Xor":
            continue
        stats.raw_fact_count += 1
        if not _same_c_expression_8616(node.lhs, node.rhs):
            continue
        stats.normalized_fact_count += 1
        if not _evaluates_no_effect_8616(node.lhs):
            continue
        stats.classified_fact_count += 1
        candidates[id(node)] = _self_xor_replacement_type_8616(node)
        identity = _register_ssa_identity_8616(node.lhs)
        if identity is not None:
            operands.add(identity)


def _lower_freed_captures_8616(
    root: object, stats: SelfXorZeroIdentityStats8616, operands: set[object],
) -> None:
    """Turn ``v = f()`` into ``f()`` for each folded register operand ``v`` nothing reads any more.

    Only a statement that directly assigns the call to ``v`` qualifies, and only
    when the fold removed every read of ``v``: the call and its effects stay.
    """
    node: object
    container: object
    # The owner map records every register read; a variable absent from it is
    # only ever assigned.
    read_owners = _register_read_owner_ids_8616(root)
    unread = {identity for identity in operands if identity not in read_owners}
    replacements: dict[int, object] = {}
    for container in _iter_c_nodes_deep_8616(root):
        if not isinstance(container, structured_c.CStatements):
            continue
        for node in container.statements or ():
            if not isinstance(node, structured_c.CAssignment) or not isinstance(node.rhs, structured_c.CFunctionCall):
                continue
            identity = _register_ssa_identity_8616(node.lhs)
            if identity is None or identity not in operands:
                continue
            stats.capture_raw_fact_count += 1
            if identity not in unread:
                continue
            stats.capture_normalized_count += 1
            replacements[id(node)] = structured_c.CExpressionStatement(node.rhs, codegen=node.codegen)
    if not replacements:
        return
    applied: set[int] = set()

    def transform(child: object) -> object:
        """Replace one freed capture by its standalone call."""
        replacement = replacements.get(id(child))
        if replacement is None:
            return child
        applied.add(id(child))
        return replacement

    _replace_c_children_8616(root, transform)
    stats.capture_materialized_count = len(applied)
    stats.capture_failure_count = len(replacements) - len(applied)


def lower_self_xor_zero_identities_8616(codegen: object) -> SelfXorZeroIdentityResult8616:
    """Replace every ``x ^ x`` over an effect-free ``x`` by a zero of the expression's type.

    ``x ^ x`` is zero for every integer ``x``, so the operands need no value;
    replacing the expression keeps every effect ``x`` may have — which is why an
    operand that could call, assign or run statements is refused unchanged. A
    register whose only readers were such operands no longer holds a needed
    value: a call result captured into it becomes the standalone call.
    ``codegen`` and its C AST are dynamic third-party angr boundaries.
    """
    stats = SelfXorZeroIdentityStats8616()
    # Dynamic third-party angr codegen boundary: the C function and its tree are optional attributes.
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if root is None:
        return SelfXorZeroIdentityResult8616(SelfXorZeroIdentityVerdict8616.NO_CANDIDATE, stats)
    candidates: dict[int, SimType] = {}
    operands: set[object] = set()
    _classify_self_xors_8616(root, stats, candidates, operands)
    if not candidates:
        return SelfXorZeroIdentityResult8616(SelfXorZeroIdentityVerdict8616.NO_CANDIDATE, stats)
    applied: set[int] = set()

    def fold(child: object) -> object:
        """Replace one classified self-XOR by a fresh typed zero; never share a node."""
        replacement_type = candidates.get(id(child))
        if replacement_type is None:
            return child
        applied.add(id(child))
        return structured_c.CConstant(0, replacement_type, codegen=codegen)

    _replace_c_children_8616(root, fold)
    stats.materialized_count = len(applied)
    stats.failure_count = len(candidates) - len(applied)
    if not stats.failure_count:
        _lower_freed_captures_8616(root, stats, operands)
    refused = stats.failure_count or stats.capture_failure_count
    verdict = (
        SelfXorZeroIdentityVerdict8616.UNKNOWN_REFUSE
        if refused else SelfXorZeroIdentityVerdict8616.MATERIALIZED
    )
    return SelfXorZeroIdentityResult8616(verdict, stats)
