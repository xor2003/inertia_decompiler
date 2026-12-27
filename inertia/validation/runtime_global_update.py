"""Validate direct read-modify-write objects carried by runtime DS accesses.

Layer: Validation.
Responsibility: bind both operands of an update to the original instruction
and its decoded destination, without inferring a fixed entry selector.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, cast

from angr.analyses.decompiler.structured_codegen.c import CAssignment, CBinaryOp, CFunctionCall

from inertia.ir.core import MemSpace
from inertia.lowering.segmented_global_loads import (
    DirectSegmentedGlobalStoreEvidence8616,
    _constant_int_8616,
    _is_ds_segment_expr_8616,
    _segment_load_helper_8616,
)
from inertia.lowering.storage_identity_facts import GlobalStorageIdentityFact8616, StorageIdentityEvidenceKind8616
from inertia.widening.segmented_load_identity import SegmentedLoadIdentity8616, segmented_load_identity_8616


def _matches_operand(
    node: object, project: object, identity: SegmentedLoadIdentity8616, instruction: int,
) -> bool:
    """Recheck the live arguments and helper width independently of retained tags."""
    if not isinstance(node, CFunctionCall) or segmented_load_identity_8616(node) != identity:
        return False
    if not node.tags or node.tags.get("inertia_source_instruction_addrs") != (instruction,):
        return False
    helper = _segment_load_helper_8616(node)
    if helper is None or helper.width != identity.width or len(node.args or ()) != 2:
        return False
    return _is_ds_segment_expr_8616(project, node.args[0]) and _constant_int_8616(node.args[1]) == identity.offset


def has_runtime_global_update_8616(
    codegen: object, nodes: Iterable[object], fact: GlobalStorageIdentityFact8616,
) -> bool:
    """Accept an exact runtime update at its own site only with decoded store evidence."""
    if fact.space is not MemSpace.DS or fact.kind is not StorageIdentityEvidenceKind8616.DIRECT_GLOBAL_UPDATE:
        return False
    # Dynamic boundary: angr codegen only carries store evidence after Lowering runs.
    stores = getattr(codegen, "_inertia_required_direct_segmented_global_stores_8616", ())
    expected = DirectSegmentedGlobalStoreEvidence8616(fact.offset, fact.width, fact.space, fact.evidence_addr, None)
    if not isinstance(stores, tuple) or expected not in stores:
        return False
    owner = cast(Any, codegen)
    region = owner.cfunc.addr
    if not isinstance(region, int):
        return False
    identity = SegmentedLoadIdentity8616(fact.space, fact.offset, fact.width, region)
    for node in nodes:
        if not isinstance(node, CAssignment) or not node.tags or node.tags.get("ins_addr") != fact.evidence_addr:
            continue
        if not isinstance(node.rhs, CBinaryOp) or node.rhs.op != "Add":
            continue
        if _matches_operand(node.lhs, owner.project, identity, fact.evidence_addr) and _matches_operand(
            node.rhs.lhs, owner.project, identity, fact.evidence_addr,
        ):
            return True
    return False
