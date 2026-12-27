# cython: language_level=3, infer_types=True
"""Bind block-origin loop guards to authoritative terminal branch identities.

Layer: Structuring.
Responsibility: transport identity from an already-materialized JCC guard when
angr retained its block-start tag rather than the terminal instruction tag.
Owns CFG shape, loops, switches, and structured condition lowering from proven
IR/semantic evidence. Do not perform alias-state ownership, widening,
type/materialization recovery, rewrite cleanup, postprocess, or CLI/reporting
work here. Never infer identity from rendered comparisons or variable names.
"""

from __future__ import annotations

import builtins
import operator
from collections.abc import Mapping, Sequence
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import CConstant

from inertia.ir.condition_ir import ConditionIR


class _TaggedCondition8616(Protocol):
    """Dynamic angr condition tag boundary."""

    tags: object


def is_owned_loop_continuation_8616(condition: object) -> cython.bint:
    """Identify a complete Structuring-owned polarity contract for replay guards."""
    key: object
    try:
        tags = cast(_TaggedCondition8616, condition).tags
    except AttributeError:
        return False
    key = tags.get("inertia_typed_loop_condition_key_8616")
    return (
        isinstance(key, tuple)
        and all(isinstance(address, int) for address in iter(key))
        and operator.eq(key, (tags.get("ins_addr"), tags.get("vex_block_addr")))
        and tags.get("inertia_typed_loop_condition_bound_8616") is True
        and tags.get("inertia_typed_loop_continuation_edge_8616") in ("taken", "fallthrough")
    )


def loop_condition_keys_8616(
    condition: object,
    tagged_keys: object,
    conditions_by_key: Mapping[tuple[cython.longlong, cython.longlong], Sequence[ConditionIR]],
    successors: Mapping[cython.longlong, tuple[cython.longlong, ...]],
) -> object:
    """Prefer exact keys; admit a unique CFG-proven block-origin JCC bridge.

    A constant guard names no typed condition, whatever tags it carries: a
    literal evaluates no JCC, and angr renders every ``while (true)`` loop
    of a function with one shared constant.
    """
    block: object
    cfg_targets: object
    if isinstance(condition, CConstant):
        return frozenset()
    exact = tagged_keys.intersection(conditions_by_key)
    if exact:
        return exact
    try:
        tags = cast(_TaggedCondition8616, condition).tags
    except AttributeError:
        return frozenset()
    block = tags.get("vex_block_addr")
    marked_block_origin = (
        isinstance(block, int)
        and operator.eq(tags.get("ins_addr"), block)
        and tags.get("inertia_jcc_materialized_8616") is True
    )
    if not marked_block_origin:
        return frozenset()
    candidates = [
        (key, fact)
        for key, facts in builtins.iter(conditions_by_key.items())
        if operator.eq(key[1], block)
        for fact in iter(facts)
    ]
    if len(candidates) != 1:
        return frozenset()
    key, fact = candidates[0]
    targets = (fact.taken_target, fact.fallthrough_target)
    cfg_targets = successors.get(key[1], ())
    complete_branch = (
        all(isinstance(target, int) for target in iter(targets))
        and operator.ne(targets[0], targets[1])
        and operator.eq(len(cfg_targets), len(targets))
        and operator.eq(set(cfg_targets), set(targets))
    )
    return frozenset((key,)) if complete_branch else frozenset()



def statement_branch_condition_8616(
    site: int, conditions: Mapping[tuple[int, int], Sequence[ConditionIR]],
    successors: Mapping[int, tuple[int, ...]],
) -> ConditionIR | None:
    """Bind a statement JCC to one typed owner with exactly its two CFG edges."""
    found: ConditionIR | None = None
    for (address, _), candidates in conditions.items():
        if address != site:
            continue
        if found is not None or len(candidates) != 1:
            return None
        found = candidates[0]
    if found is None or not isinstance(found.block_addr, int):
        return None
    targets = successors.get(found.block_addr, ())
    if len(targets) != 2 or targets[0] == targets[1]:
        return None
    if {found.taken_target, found.fallthrough_target} != set(targets):
        return None
    return found
