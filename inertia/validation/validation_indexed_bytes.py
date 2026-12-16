# cython: language_level=3, infer_types=True
"""Identify explicit byte views of addressed scalar storage in generated C.

Layer: Tail validation.
Responsibility: consume typed address-of, pointer-cast and constant-index nodes
without recovering storage from text or changing the AST. The caller must prove
the owner's storage identity and that the byte lies within that owner.

Package ownership contract (canonical inertia/validation package):
Layer: Validation.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
"""

from __future__ import annotations

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CConstant,
    CIndexedVariable,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
)
from angr.sim_type import SimTypeChar, SimTypePointer


@cython.ccall
def indexed_scalar_byte_view_8616(node: object) -> tuple[CVariable | CVariableField, int] | None:
    """Return a scalar owner and exact byte index, refusing indirect pointers."""
    if not isinstance(node, CIndexedVariable) or not isinstance(node.type, SimTypeChar):
        return None
    index = node.index
    if not isinstance(index, CConstant) or type(index.value) is not int or index.value < 0:
        return None
    pointer = node.variable
    if not isinstance(pointer, CTypeCast):
        return None
    pointer_type = pointer.dst_type
    if not isinstance(pointer_type, SimTypePointer) or not isinstance(pointer_type.pts_to, SimTypeChar):
        return None
    reference = pointer.expr
    if not isinstance(reference, CUnaryOp) or reference.op != "Reference":
        return None
    owner = reference.operand
    return (owner, index.value) if isinstance(owner, (CVariable, CVariableField)) else None
