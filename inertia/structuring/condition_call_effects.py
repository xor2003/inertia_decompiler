# cython: language_level=3, infer_types=True
"""Classify effects that must not be replayed in a structured condition.

Layer: Structuring.
Responsibility: identify completed register updates, semantic calls and
transparent runtime access helpers before rematerializing guard expressions.

Unknown calls remain semantic because no effect-free proof exists. Runtime
segment/pointer access helpers are expression projections rather than machine
calls. The owning Structuring pass decides whether classified evidence blocks
condition rematerialization; this module does not rewrite conditions.

Owns CFG shape, loops, switches, and structured condition lowering from proven IR/semantic evidence.
Do not perform alias-state ownership, widening, type/materialization recovery, rewrite cleanup,
postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import dataclasses
from enum import Enum

import cython
from angr.analyses.decompiler.structured_codegen.c import CFunctionCall, CVariable
from angr.sim_variable import SimRegisterVariable

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

__all__ = [
    "ConditionCallEffectEvidence8616",
    "ConditionCallEffectKind8616",
    "classify_condition_call_effects_8616",
    "condition_reads_stored_assignment_8616",
]

_TRANSPARENT_RUNTIME_CONDITION_HELPERS_8616: frozenset[str] = frozenset(
    {
        "MEM_U8",
        "MEM_U16",
        "MEM_U32",
        "MK_FP",
        "SEG_PTR",
        "SEG_U8",
        "SEG_U16",
        "SEG_U32",
    }
)


class ConditionCallEffectKind8616(Enum):
    """Effect class for calls nested in one structured condition."""

    NO_CALL = "no_call"
    TRANSPARENT_RUNTIME_ACCESS = "transparent_runtime_access"
    SEMANTIC_CALL = "semantic_call"


@dataclasses.dataclass(frozen=True, )
class ConditionCallEffectEvidence8616:
    """Closed evidence for call effects found in one condition expression."""

    kind: ConditionCallEffectKind8616
    raw_call_count: cython.longlong
    transparent_call_count: cython.longlong
    semantic_call_count: cython.longlong

    @property
    def has_semantic_call(self) -> cython.bint:
        """Return whether at least one call lacks transparent-helper proof."""
        return self.kind is ConditionCallEffectKind8616.SEMANTIC_CALL


@cython.ccall
def classify_condition_call_effects_8616(
    condition: object,
) -> ConditionCallEffectEvidence8616:
    """Classify every call nested in a structured condition without guessing."""
    node: object
    raw_call_count = 0
    transparent_call_count = 0
    semantic_call_count = 0
    for node in _iter_c_nodes_deep_8616(condition):
        if not isinstance(node, CFunctionCall):
            continue
        raw_call_count += 1
        callee_target = node.callee_target
        if (
            isinstance(callee_target, str)
            and callee_target in _TRANSPARENT_RUNTIME_CONDITION_HELPERS_8616
        ):
            transparent_call_count += 1
        else:
            semantic_call_count += 1
    if semantic_call_count:
        kind = ConditionCallEffectKind8616.SEMANTIC_CALL
    elif transparent_call_count:
        kind = ConditionCallEffectKind8616.TRANSPARENT_RUNTIME_ACCESS
    else:
        kind = ConditionCallEffectKind8616.NO_CALL
    return ConditionCallEffectEvidence8616(
        kind=kind,
        raw_call_count=raw_call_count,
        transparent_call_count=transparent_call_count,
        semantic_call_count=semantic_call_count,
    )


def condition_reads_stored_assignment_8616(lhs: object, rhs: object) -> bool:
    """A completed call or update of the same mutable local cannot be replayed at a guard.

    The caller must prove the assignment reaches the operand. A register
    number alone cannot identify a local across different SSA versions.
    """
    destination = lhs.variable if isinstance(lhs, CVariable) else None
    for child in _iter_c_nodes_deep_8616(rhs):
        if isinstance(child, CFunctionCall):
            return True
        if not isinstance(destination, SimRegisterVariable) or not isinstance(child, CVariable):
            continue
        if child.variable is destination or (destination.ident is not None and child.variable == destination):
            return True
    return False
