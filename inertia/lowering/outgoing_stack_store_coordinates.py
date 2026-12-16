"""Keep proven PUSH destinations separate from addressed local objects.

Layer: Types/Lowering.
Responsibility: rebind only the lvalue of an identified argument or register save.
Consumes alias, widening, and typed facts.
Do not recover semantics from COD, source, assembly, or rendered C text.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Protocol, cast

import angr
from angr.analyses.decompiler.structured_codegen import c
from angr.sim_type import SimTypeChar, SimTypeNum
from angr.sim_variable import SimStackVariable

from inertia.alias.outgoing_stack_stores import OutgoingStackStore8616, StackStoreRole8616, outgoing_stack_stores_8616
from inertia.alias.segment_stack_restore import SegmentStackRestoreArtifact8616
from inertia.ir import IRFunctionArtifact
from inertia.ir.flag_store_origins import replay_store_indices_8616
from inertia.ir.status_flag_lift_context import StatusFlagLiftCandidate8616, active_status_flag_lift_artifact_8616
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616, iter_c_direct_children_8616
from inertia.lowering.stack_storage_evidence import proven_bp_entry_sp_delta_8616
from inertia.lowering.stack_variable_coordinates import (
    record_stack_variable_coordinate_projection_8616,
    stack_variable_coordinate_registry_8616,
)
from inertia.semantics.callsite_summary import CallsiteSummary8616, callsite_summary_inventory_8616

# This tag asks DCE to retain the defining byte. It does not certify a
# completed restore, which must check both lanes and their uses on every AST.
REGISTER_SAVE_BYTE_TAG_8616: str = "inertia_x86_16_register_save_byte"


@dataclass(frozen=True, slots=True)
class OutgoingStoreStats8616:
    """Count source lanes, unique C destinations and confirmed projections."""

    raw_fact_count: int
    normalized_fact_count: int
    classified_fact_count: int
    materialized_count: int
    failure_count: int



class _Function(Protocol):
    addr: int
    statements: c.CStatements
    unified_local_vars: dict[object, set[tuple[object, object]]]
    variables_in_use: dict[object, c.CVariable]


class _Codegen(Protocol):
    _inertia_outgoing_store_stats_8616: OutgoingStoreStats8616
    project: angr.Project
    _inertia_vex_ir_artifact: IRFunctionArtifact
    _inertia_stack_register_restore_artifact_8616: SegmentStackRestoreArtifact8616
    cfunc: _Function


def _site(node: c.CAssignment) -> tuple[int | None, int | None, int | None]:
    tags = node.tags
    return tags.get("vex_block_addr"), tags.get("vex_stmt_idx"), tags.get("ins_addr")


def _store_target(
    codegen: _Codegen, node: c.CAssignment, fact: OutgoingStackStore8616,
) -> SimStackVariable | None:
    """Check scalar width and both coordinates before publishing a save pair."""
    variable = node.lhs.variable
    if not isinstance(node.lhs.type, (SimTypeChar, SimTypeNum)) or node.lhs.type.size != 8:
        return None
    if (variable.region != fact.function_addr or variable.base != "bp" or variable.size != 1
            or fact.bp_offset >= 0):
        return None
    function = codegen.cfunc
    registry = stack_variable_coordinate_registry_8616(codegen)
    if registry.for_variable(variable) is not None and variable.offset == fact.entry_sp_offset:
        return None
    prefix = "saved" if fact.role is StackStoreRole8616.REGISTER_SAVE else "outgoing"
    name = f"{prefix}_{-fact.bp_offset:x}"
    target = SimStackVariable(fact.entry_sp_offset, 1, base="bp", region=fact.function_addr, name=name)
    replacement = function.variables_in_use.get(target)
    if replacement is None:
        if any(
            p.bp_offset <= fact.bp_offset < p.bp_offset + p.size
            or p.entry_sp_offset <= fact.entry_sp_offset < p.entry_sp_offset + p.size
            for p in registry.projections
        ):
            return None
        return target
    if replacement.type != node.lhs.type or not isinstance(replacement.variable, SimStackVariable):
        return None
    projection = registry.for_variable(replacement.variable)
    if projection is None or (projection.entry_sp_offset, projection.bp_offset, projection.size) != (fact.entry_sp_offset, fact.bp_offset, 1):
        return None
    return replacement.variable


def _bind_store(codegen: _Codegen, node: c.CAssignment, fact: OutgoingStackStore8616) -> bool:
    """Preserve shared reads and publish the new byte at both coordinates."""
    target = _store_target(codegen, node, fact)
    if target is None:
        return False
    function = codegen.cfunc
    replacement = function.variables_in_use.get(target)
    if replacement is None:
        replacement = c.CVariable(target, variable_type=node.lhs.type, codegen=codegen)
        function.unified_local_vars[target] = {(replacement, replacement.type)}
        function.variables_in_use[target] = replacement
        record_stack_variable_coordinate_projection_8616(
            codegen, variable=target, cvar=replacement, bp_offset=fact.bp_offset,
            entry_sp_offset=fact.entry_sp_offset, size=1, display_name=target.name,
        )
    node.lhs = replacement
    return True


def _owns_byte(codegen: _Codegen, node: c.CAssignment, fact: OutgoingStackStore8616) -> bool:
    """Verify the exact storage and scalar width after publication or replay."""
    variable = node.lhs.variable
    projection = stack_variable_coordinate_registry_8616(codegen).for_variable(variable)
    return (
        projection is not None and projection.size == variable.size == 1
        and variable.region == fact.function_addr and variable.base == "bp"
        and variable.offset == projection.entry_sp_offset == fact.entry_sp_offset
        and projection.bp_offset == fact.bp_offset
        and isinstance(node.lhs.type, (SimTypeChar, SimTypeNum)) and node.lhs.type.size == 8
    )


def _stack_reads(root: c.CStatements) -> tuple[range, ...]:
    """Keep read edges visible even when an LHS shares the same variable node."""
    reads: list[range] = []
    seen: set[int] = set()
    pending: list[c.CConstruct] = [root]
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, c.CAssignment) and isinstance(node.lhs, c.CVariable):
            pending.append(node.rhs)
        elif isinstance(node, c.CVariable) and isinstance(node.variable, SimStackVariable):
            variable = node.variable
            reads.append(range(variable.offset, variable.offset + variable.size))
        else:
            pending.extend(iter_c_direct_children_8616(node))
    return tuple(reads)


def _eligible_save_sites(
    codegen: _Codegen, candidates: list[tuple[c.CAssignment, OutgoingStackStore8616]],
) -> set[int]:
    """Move both lanes together, refusing unresolved reads of the previous storage."""
    saves = [(node, fact) for node, fact in candidates if fact.role is StackStoreRole8616.REGISTER_SAVE]
    if not saves:
        return set()
    reads = _stack_reads(codegen.cfunc.statements)
    ready: Counter[int] = Counter()
    for node, fact in saves:
        can_move = not any(node.lhs.variable.offset in read for read in reads)
        if _owns_byte(codegen, node, fact) or (can_move and _store_target(codegen, node, fact) is not None):
            ready[fact.instruction_addr] += 1
    return {site for site, count in ready.items() if count == 2}


def rebind_outgoing_stores_8616(codegen: object, facts: tuple[OutgoingStackStore8616, ...]) -> bool:
    """Bind unique native byte stores without redirecting another occurrence."""
    boundary = cast(_Codegen, codegen)
    function = boundary.cfunc
    sites = {(f.block_addr, f.statement_index, f.instruction_addr): f for f in facts if f.function_addr == function.addr}
    if not sites or len(sites) != len(facts):
        boundary._inertia_outgoing_store_stats_8616 = OutgoingStoreStats8616(len(facts), 0, 0, 0, len(facts))
        return False
    stores = [
        node for node in _iter_c_nodes_deep_8616(function.statements)
        if isinstance(node, c.CAssignment) and isinstance(node.lhs, c.CVariable)
        and isinstance(node.lhs.variable, SimStackVariable) and _site(node) in sites
    ]
    counts = Counter(_site(node) for node in stores)
    candidates = [(node, sites[cast(tuple[int, int, int], _site(node))]) for node in stores if counts[_site(node)] == 1]
    saves = _eligible_save_sites(boundary, candidates)
    normalized = len(candidates)
    classified = materialized = 0
    changed = False
    for node, fact in candidates:
        if fact.role is StackStoreRole8616.REGISTER_SAVE and fact.instruction_addr not in saves:
            continue
        bound = _bind_store(boundary, node, fact)
        owned = _owns_byte(boundary, node, fact)
        if owned and fact.role is StackStoreRole8616.REGISTER_SAVE:
            # Structured handoff serializes scalar coordinates, never Alias objects.
            origin = (fact.function_addr, fact.instruction_addr, fact.entry_sp_offset)
            node.tags = {**node.tags, REGISTER_SAVE_BYTE_TAG_8616: origin}
        classified += int(bound or owned)
        changed |= bound
        materialized += int(owned)
    boundary._inertia_outgoing_store_stats_8616 = OutgoingStoreStats8616(
        len(facts), normalized, classified, materialized, normalized - materialized,
    )
    if classified > materialized:
        raise RuntimeError("Outgoing store lost its proven stack coordinates during publication")
    return changed


def lower_outgoing_stores_8616(codegen: object) -> bool:
    """Consume current call and frame evidence before local aggregation."""
    summaries = cast(Mapping[int, CallsiteSummary8616], callsite_summary_inventory_8616(codegen))
    boundary = cast(_Codegen, codegen)
    try:
        restores = boundary._inertia_stack_register_restore_artifact_8616
    except AttributeError:
        restores = None
    if not isinstance(restores, SegmentStackRestoreArtifact8616):
        restores = None
    if not summaries and restores is None:
        return False
    try:
        ir = boundary._inertia_vex_ir_artifact
    except AttributeError:
        return False
    if not isinstance(ir, IRFunctionArtifact) or ir.function_addr != boundary.cfunc.addr:
        return False
    delta = proven_bp_entry_sp_delta_8616(codegen)
    if delta is None:
        return False
    facts = outgoing_stack_stores_8616(ir, summaries, frame_delta=delta, restores=restores)
    return rebind_outgoing_stores_8616(codegen, _active_origins(boundary, facts))


def _active_origins(
    boundary: _Codegen, facts: tuple[OutgoingStackStore8616, ...],
) -> tuple[OutgoingStackStore8616, ...]:
    """Reconcile instruction-local stores if flag elision moved VEX indices."""
    policy = active_status_flag_lift_artifact_8616(boundary.cfunc.addr)
    if policy is None or not facts:
        return facts
    changes = {c.instruction_address for c in cast(tuple[StatusFlagLiftCandidate8616, ...], policy.candidates)}
    shifted: dict[int, dict[tuple[int, int], int]] = {}
    active = []
    for fact in facts:
        block = fact.block_addr
        if not any(block <= addr < fact.instruction_addr for addr in changes):
            active.append(fact)
            continue
        if block not in shifted:
            shifted[block] = replay_store_indices_8616(boundary.project, block)
        index = shifted[block].get((fact.instruction_addr, fact.statement_index))
        if index is not None:
            active.append(replace(fact, statement_index=index))
    return tuple(active)
