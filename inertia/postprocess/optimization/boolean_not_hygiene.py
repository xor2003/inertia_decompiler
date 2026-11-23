from __future__ import annotations
import typing
import cython

import operator
import builtins
from dataclasses import replace
from typing import cast

from angr.analyses.decompiler.structured_codegen.c import (
    CBinaryOp,
    CConstant,
    CExpression,
    CUnaryOp,
)

from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616

__all__ = ["normalize_boolean_not_hygiene_8616"]


def _boolean_shaped_8616(expression: object) -> cython.bint:
    """Whether an expression already evaluates to a boolean in C semantics."""
    if isinstance(expression, CBinaryOp):
        op = str(expression.op)
        return op.startswith("Cmp") or op.startswith("Logical")
    if isinstance(expression, CUnaryOp):
        return str(expression.op) == "Not"
    return False


@cython.ccall
def normalize_boolean_not_hygiene_8616(codegen: object) -> cython.bint:
    """Normalize logical Not over value-typed operands to explicit comparisons.

    ``!value`` over a non-boolean operand is a zero-test; gcc rejects the
    shift-bearing forms under -Werror=int-in-bool-context, and the explicit
    comparison renders the same semantics honestly. Boolean-shaped operands
    keep the plain Not.
    """
    boundary = cast("_BooleanNotHygieneCodegen8616", codegen)
    try:
        root = boundary.cfunc.statements
    except AttributeError:
        return False
    if root is None:
        return False
    materialized_count = 0
    for node in builtins.iter(_iter_c_nodes_deep_8616(root)):
        if not (isinstance(node, CUnaryOp) and node.op == "Not"):
            continue
        operand = node.operand
        if operand is None or _boolean_shaped_8616(operand):
            continue
        zero = CConstant(0, getattr(operand, "type", None), codegen=codegen)
        replacement = CBinaryOp(
            "CmpEQ", operand, zero,
            tags=getattr(node, "tags", None), codegen=codegen,
        )
        _replace_child_8616(boundary.cfunc.statements, node, replacement)
        materialized_count += 1
    if materialized_count:
        boundary._inertia_boolean_not_hygiene_stats_8616 = (
            materialized_count,
        )
    return materialized_count > 0


def _replace_child_8616(root: object, old: object, new: object) -> cython.bint:
    """Replace one node reference in the tree (dataclass fields and containers)."""
    replaced = _replace_in_container_8616(root, old, new, set())
    if replaced:
        return True
    return False


def _replace_in_container_8616(node: object, old: object, new: object, seen: set) -> cython.bint:
    """Walk mutable containers and dataclass fields, swapping old for new."""
    marker = id(node)
    if marker in seen:
        return False
    seen.add(marker)
    if isinstance(node, list):
        changed = False
        for index, item in enumerate(builtins.iter(node)):
            if item is old:
                node[index] = new
                changed = True
            else:
                changed = _replace_in_container_8616(item, old, new, seen) or changed
        return changed
    if isinstance(node, tuple):
        changed = False
        for item in builtins.iter(node):
            changed = _replace_in_container_8616(item, old, new, seen) or changed
        return changed
    fields = getattr(node, "__dataclass_fields__", None)
    if isinstance(fields, dict):
        changed = False
        for name in sorted(fields):
            value = getattr(node, name)
            if value is old:
                try:
                    object.__setattr__(node, name, new)
                    changed = True
                except AttributeError:
                    pass
            else:
                changed = _replace_in_container_8616(value, old, new, seen) or changed
        return changed
    return False


class _BooleanNotHygieneCodegen8616(typing.Protocol):
    """Native codegen boundary consumed by the boolean hygiene pass."""

    cfunc: typing.Any
