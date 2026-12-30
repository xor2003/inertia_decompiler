"""Layer: Structuring.
Responsibility: identify the immutable word behind a proven live GP read.
"""

from __future__ import annotations

from itertools import pairwise
from typing import cast

from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CConstruct,
    CLabel,
    CStatements,
    CUnaryOp,
    CVariable,
)
from angr.sim_type import SimTypeInt, SimTypeNum
from angr.sim_variable import SimTemporaryVariable

from inertia.alias.condition_register_definition import resolve_condition_register_storage_8616
from inertia.alias.register_reaching_source import RegisterReachingSourceVerdict8616
from inertia.lowering.c_ast_utils import _iter_c_node_occurrences_8616
from inertia.lowering.gp_register_state import runtime_gp_expression_view_8616
from inertia.lowering.gp_register_versions import _CAPTURE_TAG, _linear_sequence
from inertia.lowering.gp_word_assignment import _word_projection
from inertia.semantics.register_source_block_inventory import RegisterSourceBlockInventory8616


def _immutable(
    nodes: tuple[object, ...], variable: SimTemporaryVariable, definition: CAssignment,
) -> bool:
    """Require one definition and reject collisions, escapes and modifying unary uses."""
    if any(isinstance(n, CVariable) and n.variable is variable for n in _iter_c_node_occurrences_8616(definition.rhs)):
        return False
    for node in nodes:
        if (isinstance(node, CAssignment) and isinstance(node.lhs, CVariable)
                and node.lhs.variable is variable and node is not definition):
            return False
        if (isinstance(node, CVariable) and isinstance(node.variable, SimTemporaryVariable)
                and node.variable.tmp_id == variable.tmp_id and node.variable is not variable):
            return False
        if (isinstance(node, CUnaryOp) and node.op not in {"Neg", "Not", "LogicalNot", "BitwiseNeg"}
                and any(isinstance(n, CVariable) and n.variable is variable for n in _iter_c_node_occurrences_8616(node))):
            return False
    return True


def _published_word(
    capture: CAssignment, publication: CAssignment, view: object,
) -> CVariable | None:
    """Recognize a direct temporary read in the canonical masked word update."""
    if capture.tags.get(_CAPTURE_TAG) is not True:
        return None
    lhs = capture.lhs
    if not isinstance(lhs, CVariable) or not isinstance(lhs.variable, SimTemporaryVariable):
        return None
    if not isinstance(lhs.type, (SimTypeInt, SimTypeNum)) or lhs.type.signed is not False:
        return None
    if lhs.variable.size != 2 or lhs.type.size != 16:
        return None
    if runtime_gp_expression_view_8616(publication.lhs) != view:
        return None
    projection = _word_projection(publication)
    if not isinstance(projection, tuple):
        return None
    value = projection[1]
    if not isinstance(value, CVariable) or value.variable is not lhs.variable or value.type != lhs.type:
        return None
    return value


def _sink_count(nodes: tuple[object, ...], consumer: int) -> int:
    """Count the current branch coordinates, including nested expression tags."""
    return sum(1 for n in nodes if isinstance(n, CConstruct) and n.tags and n.tags.get("ins_addr") == consumer)


def _dominates(
    sequence: tuple[object, ...], index: int, nodes: tuple[object, ...], consumer: int, sinks: int,
) -> bool:
    """Require unique adjacent statements and no jump entry into their suffix."""
    capture = sequence[index]
    publication = sequence[index + 1]
    suffix = tuple(_iter_c_node_occurrences_8616(sequence[index + 2:]))
    return (
        sum(n is capture for n in nodes) == 1
        and sum(n is publication for n in nodes) == 1
        and not any(isinstance(n, CLabel) for n in suffix)
        and _sink_count(suffix, consumer) == sinks
    )


def captured_condition_word_8616(
    root: object, parent: object, inventory: RegisterSourceBlockInventory8616, project: object,
    register: str, bind: int, consumer: int, writes: frozenset[int],
) -> CVariable | None:
    """Refine a live runtime word only when one publication alone reaches the guard.

    The initial storage proof allows joins. Requiring a second proof with
    just this write rejects alternate definitions on any incoming edge.
    The structured suffix must contain the guard with no bypass label.
    """
    view = runtime_gp_expression_view_8616(parent)
    if view is None:
        return None
    nodes = tuple(_iter_c_node_occurrences_8616(root))
    sinks = _sink_count(nodes, consumer)
    if not sinks:
        return None
    for group in (node for node in nodes if isinstance(node, CStatements)):
        sequence = _linear_sequence(group)
        for index, (capture, publication) in enumerate(pairwise(sequence)):
            if not isinstance(capture, CAssignment) or not isinstance(publication, CAssignment):
                continue
            address = capture.tags.get("ins_addr")
            if address not in writes or publication.tags.get("ins_addr") != address:
                continue
            value = _published_word(capture, publication, view)
            if value is None:
                continue
            variable = cast(SimTemporaryVariable, value.variable)
            if not _immutable(nodes, variable, capture) or not _dominates(sequence, index, nodes, consumer, sinks):
                continue
            proof = resolve_condition_register_storage_8616(
                inventory, instruction_addr=bind, consumption_addr=consumer, register=register, size=2,
                materialized_writes=frozenset({address}), storage_project=project,
            )
            if proof.verdict is RegisterReachingSourceVerdict8616.PROVEN:
                return value
    return None
