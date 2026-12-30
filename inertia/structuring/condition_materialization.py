# cython: language_level=3, infer_types=True
"""Structuring-owned condition materialization boundary.

Layer: Structuring.
Responsibility: owns CFG shape, loops, switches, and structured condition lowering from proven
IR/semantic evidence.
Do not perform alias-state ownership, widening, type/materialization recovery,
rewrite cleanup, postprocess, or CLI/reporting work here.

Condition semantics belong before rewrite.  This module is the migration
surface for applying already-proven ``ConditionIR`` facts while the historical
AST consumers still live in ``decompiler_postprocess_*`` compatibility modules.

Allowed work here:
- consume ``ConditionIR`` facts already transferred to codegen;
- orient a structured branch only from target-bearing ``ConditionIR`` and
  exclusive CFG ownership of its body;
- call legacy consumers only as a temporary implementation detail;
- record structured per-consumer materialization status for validation/debugging.

Do not add fresh instruction decoding, operand recovery, condition inference,
or text-based repair here. Branch orientation must consume explicit
``taken_target``/``fallthrough_target`` facts and refuse non-exclusive CFG
ownership. Those facts must be produced by lift/IR, alias/lowering, or
structuring analysis before this materialization boundary. When the legacy
consumers are migrated, keep this API and replace the delegates.
"""

from __future__ import annotations

import builtins
import dataclasses
import logging
import operator
import os
import time
from collections.abc import Callable
from dataclasses import field, replace
from types import SimpleNamespace
from typing import Any, Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CBreak,
    CConstant,
    CContinue,
    CDirtyExpression,
    CDoWhileLoop,
    CExpression,
    CForLoop,
    CFunctionCall,
    CGoto,
    CIfBreak,
    CIfElse,
    CIndexedVariable,
    CLabel,
    CReturn,
    CStatement,
    CStatements,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CWhileLoop,
)
from angr.sim_type import SimType
from angr.sim_variable import SimMemoryVariable, SimRegisterVariable, SimStackVariable

from inertia.alias.condition_register_bindings import condition_operand_storage_binding_8616
from inertia.frontend.x86_16.frontend_function_boundary import partitioned_function_boundary_8616
from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import IRBinaryValue, IRValue, MemSpace
from inertia.ir.function_ssa_registry import registered_function_ssa_artifact_8616
from inertia.ir.ssa_function import SSAFunctionArtifact
from inertia.lowering.c_ast_utils import (
    _iter_c_node_children_8616,
    _iter_c_nodes_deep_8616,
    _same_c_expression_8616,
    _structured_slot_names_8616,
)
from inertia.lowering.call_execution_frame_carriers import (
    CallExecutionFrameCarrierStats8616,
    prune_consumed_call_execution_frame_carriers_8616,
)
from inertia.lowering.call_output_stack_objects import (
    lower_call_output_stack_fields_in_condition_8616,
    lower_wide_call_return_condition_chain_8616,
    prune_materialized_call_output_stack_carriers_8616,
    prune_materialized_wide_condition_call_carrier_8616,
    select_wide_call_return_condition_chain_8616,
)
from inertia.lowering.condition_argument_type_facts import (
    record_wide_condition_argument_type_evidence_8616,
)
from inertia.lowering.condition_operand_views import materialize_condition_operand_views_8616
from inertia.lowering.packed_flags_liveness import (
    PackedFlagsCycleStats8616,
    prune_unobserved_flag_cycles_8616,
)
from inertia.lowering.scalar_return_types import record_scalar_return_type_evidence_8616
from inertia.lowering.structured_tags import copy_structured_tags_8616
from inertia.lowering.wide_call_condition_capture import (
    build_proven_wide_call_condition_8616,
    commit_wide_call_condition_captures_8616,
)
from inertia.lowering.wide_stack_pair_evidence import proven_wide_stack_ir_pair_8616
from inertia.pipeline.errors import PipelineHardError
from inertia.postprocess import decompiler_postprocess_jcc as _legacy_jcc
from inertia.postprocess import decompiler_postprocess_typed_conditions as _legacy_typed_conditions
from inertia.postprocess import flags_cleanup as _flags_cleanup
from inertia.semantics.callsite_summary import callsite_machine_frame_kind_8616
from inertia.structuring.condition_call_effects import classify_condition_call_effects_8616
from inertia.structuring.indexed_word_comparison import materialize_indexed_word_comparison_8616
from inertia.validation.validation_condition_precision import record_condition_precision_evidence_8616

from .branch_return_expressions import (
    binary_return_arm_polarity_8616,
    recover_branch_target_return_expression_8616,
    sole_return_expression_8616,
    sole_return_statement_8616,
)
from .composite_pretest_conditions import CompositePretestStats8616, materialize_composite_pretest_conditions_8616
from .condition_binary_value import materialize_binary_ir_value_8616
from .condition_binding import select_unique_condition_by_expression_8616
from .condition_chain_provenance import (
    bind_condition_chain_provenance_8616,
    condition_chain_provenance_8616,
)
from .condition_evidence_closure import (
    ConditionEvidenceClosure8616,
    classify_condition_evidence_closure_8616,
)
from .condition_exit_normalization import (
    conditional_goto_polarity_8616,
    exact_condition_exit_polarity_8616,
    transparent_condition_exit_8616,
)
from .condition_lowering import (
    SameBlockRegisterAssignmentIndex8616,
    build_same_block_register_assignment_index_8616,
    condition_op_to_structured_kind_8616,
    condition_origin_tags_8616,
    lower_ir_value_to_c_expr_8616,
    materialize_reaching_register_projection_8616,
    materialize_same_block_register_projection_8616,
)
from .condition_ownership import select_composite_preheader_root_8616
from .condition_ownership import structured_node_owns_condition_fact_8616 as _structured_node_owns_condition_fact_8616
from .condition_provenance import (
    StructuredConditionProvenanceStats8616,
    replay_codegen_structured_condition_segment_provenance_8616,
    structured_loop_segment_provenance_surface_8616,
)
from .condition_replay import (
    bind_condition_replay_identity_8616,
    condition_replay_facts_8616,
    record_condition_replay_fact_8616,
    select_condition_replay_fact_8616,
)
from .existing_loop_exit_conditions import ExistingLoopExitStats8616, materialize_existing_loop_exit_conditions_8616
from .local_condition_regions import local_condition_continuations_8616, prove_local_condition_region_8616
from .local_wide_stack_condition_chains import (
    recover_local_wide_stack_condition_chain_8616,
)
from .loop_break_topology import collect_loop_break_topology_8616
from .loop_condition_materialization import (
    LoopConditionMaterializationStats8616,
    materialize_typed_loop_continuation_conditions_8616,
)
from .multi_arm_condition_ownership import (
    first_statement_block_8616,
    ladder_else_entry_8616,
    materialize_multi_arm_condition_owners_8616,
    select_exact_multi_arm_condition_owners_8616,
    select_multi_arm_condition_owners_8616,
)
from .multi_arm_return_chains import (
    MultiArmReturnChainStatus8616,
    is_materialized_multi_arm_return_chain_8616,
    recover_structured_multi_arm_wide_return_chain_8616,
)
from .scalar_return_arm_ownership import select_scalar_return_arm_owners_8616
from .scalar_return_evidence import materialize_complete_scalar_return_leaves_8616
from .single_branch_return_orientation import (
    StructuredBinaryArmOrientationEvidence8616,
    classify_cfg_binary_arm_orientation_8616,
    classify_direct_or_one_hop_target_orientation_8616,
    classify_single_branch_return_orientation_8616,
)
from .tagged_subtree_projection import (
    StructuredSubtreeEntryTagQuerySession8616,
    StructuredSubtreeEntryTagQueryStats8616,
    collect_structured_subtree_entry_tags_8616,
)
from .terminal_loop_exit_conditions import materialize_terminal_loop_exit_conditions_8616
from .total_return_suffixes import (
    TotalReturnSuffixPruneStats8616,
    prune_unreachable_total_return_suffixes_8616,
)
from .wide_call_condition_plan import plan_wide_call_condition_8616
from .wide_call_return_guard_chains import (
    WideCallReturnGuardCollapseStats8616,
    WideCallReturnGuardCollapseStatus8616,
    collapse_wide_call_return_guard_chain_8616,
)
from .wide_stack_condition_chains import recover_wide_stack_condition_chain_8616
from .wide_stack_return_predicates import (
    wide_stack_return_predicate_materialized_8616,
)
from .wide_stack_single_branches import recover_wide_stack_single_body_condition_8616

log: logging.Logger = logging.getLogger(__name__)


@cython.ccall
def _project_condition_registers_8616(
    bound_condition: ConditionIR,
    project: object,
    codegen: object,
    projected_operands: dict[cython.longlong, CExpression],
    *,
    assignment_index: SameBlockRegisterAssignmentIndex8616 | None,
) -> list:
    """Prove a C view for every register operand of one bound condition.

    Operands are taken at the top level and, for a masked operand such as
    ``test reg, mask``, at the leaves of its binary value. Proven views are
    stored by operand identity; the returned list carries the projection stats.
    """
    value: object
    register_operands: list[object] = []
    for value in (bound_condition.lhs, bound_condition.rhs):
        if isinstance(value, IRBinaryValue):
            for leaf in (value.lhs, value.rhs):
                if isinstance(leaf, IRValue):
                    register_operands.append(leaf)
        elif isinstance(value, IRValue):
            register_operands.append(value)
    projection_stats: list = []
    for value in register_operands:
        projection = materialize_same_block_register_projection_8616(
            value, bound_condition, project, codegen, assignment_index=assignment_index,
        )
        projection_stats.append(projection.stats)
        if not isinstance(projection.expression, CExpression):
            # A cross-block reaching definition (e.g. a captured call
            # result) may still prove this operand when no same-block
            # candidate exists; the Alias join remains the sole arbiter.
            projection = materialize_reaching_register_projection_8616(
                value, bound_condition, project, codegen, assignment_index=assignment_index,
            )
            projection_stats.append(projection.stats)
        if isinstance(projection.expression, CExpression):
            projected_operands[id(value)] = projection.expression
    return projection_stats


def materialize_condition_ir_expression_8616(    project: object,
    codegen: object,
    condition: ConditionIR,
    *,
    assignment_index: SameBlockRegisterAssignmentIndex8616 | None = None,
) -> CExpression | None:
    """Lower one proven ConditionIR through the Structuring-owned boundary.

    The historical expression builder remains a compatibility implementation
    detail while its register-expression lookup moves into Structuring. Callers
    must provide the exact typed condition selected from CFG ownership; this
    function performs no condition discovery or instruction decoding. A
    register leaf of a masked operand (``test reg, mask``) takes the same
    projection as a top-level operand: its definitions may join on one storage.
    """
    bound_condition = replace(
        condition,
        lhs=condition_operand_storage_binding_8616(condition, condition.lhs),
        rhs=condition_operand_storage_binding_8616(condition, condition.rhs),
    )
    projected_operands: dict[cython.longlong, CExpression] = {}
    projection_stats = _project_condition_registers_8616(
        bound_condition, project, codegen, projected_operands, assignment_index=assignment_index,
    )

    def build_operand(value: object) -> object | None:
        """Use a proven view before attempting the general register binding."""
        projected: object
        projected = projected_operands.get(id(value))
        if projected is not None:
            return cast(object, projected)
        if isinstance(value, IRBinaryValue):
            return materialize_binary_ir_value_8616(value, codegen, build_operand)
        expression: object | None = _legacy_typed_conditions._build_c_expr_for_operand(
            project, value, codegen, bound_condition,
        )
        return expression

    expression = (
        _legacy_typed_conditions._build_c_condition_expr(
            project, bound_condition, codegen, operand_builder=build_operand,
        )
        if projected_operands
        else _legacy_typed_conditions._build_c_condition_expr(project, bound_condition, codegen)
    )
    if isinstance(expression, CExpression):
        expression = materialize_condition_operand_views_8616(expression, condition)
    if isinstance(expression, CExpression):
        bind_condition_replay_identity_8616(expression, condition)
    if os.environ.get("INERTIA_DEBUG_CONDITION_MATERIALIZATION") == "1":
        _debug_condition_chain_8616(
            "lowered-expression",
            condition=condition,
            expression_tree=_condition_debug_tree_8616(expression),
            register_projection_stats=tuple(projection_stats),
        )
    return expression if isinstance(expression, CExpression) else None


def _semantic_arm_stamp_fact_8616(
    semantic_condition: object, key: object, semantic_root_fact: object,
    conditions_by_src: object,
) -> object:
    """Select the typed fact whose jcc this preserved condition materializes.

    An exact tag match wins. Otherwise the condition's tagged instruction is
    the comparison PRODUCER (not the jcc), so the unique typed fact whose
    ``producer_insn`` equals that tag identifies the surface; an ambiguous or
    absent census refuses to stamp (never a guess).
    """
    tagged_ins = None if key is None else key[0]
    if semantic_root_fact is not None and operator.eq(
        key, (semantic_root_fact.src_insn, semantic_root_fact.block_addr)
    ):
        return semantic_root_fact
    if not isinstance(tagged_ins, int) or not isinstance(conditions_by_src, dict):
        return None
    matches = tuple(
        fact
        for fact in builtins.iter(conditions_by_src.values())
        if isinstance(fact, ConditionIR)
        and operator.eq(fact.producer_insn, tagged_ins)
    )
    if len(matches) == 1:
        return matches[0]
    return None


def _debug_condition_chain_8616(event: object, **fields: object) -> None:
    """Log one structuring condition-chain decision when diagnostics are enabled."""
    if os.environ.get("INERTIA_DEBUG_CONDITION_MATERIALIZATION") != "1":
        return
    details = " ".join(f"{key}={value!r}" for key, value in builtins.iter(sorted(fields.items())))
    log.warning("[condition-materialization] event=%s %s", event, details)


class _ConditionMaterializationCodegen8616(Protocol):
    """Dynamic codegen metadata slots written by structuring condition materialization."""

    _inertia_indexed_word_comparison_8616: Callable[..., object] | None
    _inertia_structuring_condition_materialization_8616: object
    _inertia_structuring_condition_materialization_result_8616: StructuringConditionMaterializationResult8616
    _inertia_structuring_condition_replay_cleanup_8616: object
    _inertia_structuring_dead_flag_cleanup_8616: object
    _inertia_packed_flags_cycle_stats_8616: PackedFlagsCycleStats8616
    _inertia_packed_flags_live_in_expiry_stats_8616: object
    _inertia_condition_materialization_structuring_pass_ran_8616: cython.bint
    _inertia_structuring_condition_chain_stats_8616: StructuringConditionChainStats8616
    _inertia_structuring_condition_evidence_closure_8616: ConditionEvidenceClosure8616
    _inertia_typed_loop_condition_stats_8616: LoopConditionMaterializationStats8616
    _inertia_composite_pretest_condition_stats_8616: CompositePretestStats8616
    _inertia_existing_loop_exit_condition_stats_8616: ExistingLoopExitStats8616
    _inertia_terminal_loop_exit_condition_stats_8616: ExistingLoopExitStats8616
    _inertia_structured_condition_provenance_stats_8616: StructuredConditionProvenanceStats8616
    _inertia_same_block_condition_register_projection_stats_8616: SameBlockConditionRegisterProjectionStats8616
    _inertia_multi_arm_return_chain_materialized_8616: cython.bint
    _inertia_multi_arm_return_expressions_8616: object
    _inertia_return_expr_chain_materialized_8616: cython.bint
    _inertia_total_return_suffix_prune_stats_8616: TotalReturnSuffixPruneStats8616
    _inertia_wide_call_return_guard_collapse_stats_8616: WideCallReturnGuardCollapseStats8616
    _inertia_call_execution_frame_carrier_stats_8616: CallExecutionFrameCarrierStats8616
    _inertia_structured_subtree_entry_tag_query_stats_8616: StructuredSubtreeEntryTagQueryStats8616
    _inertia_typed_conditions: object
    cfunc: object


class _ConditionMaterializationProject8616(Protocol):
    """Project diagnostics written while condition consumers run."""

    _inertia_decompiler_stage: object
    kb: _ConditionMaterializationKnowledgeBase8616


class _ConditionMaterializationCFunction8616(Protocol):
    """Dynamic angr CFunction fields consumed at the structuring boundary."""

    addr: cython.longlong
    statements: object


class _ConditionMaterializationKnowledgeBase8616(Protocol):
    """Dynamic angr knowledge-base fields consumed at the structuring boundary."""

    functions: _ConditionMaterializationFunctionManager8616


class _ConditionMaterializationFunctionManager8616(Protocol):
    """Dynamic angr function lookup used by structuring condition chains."""

    def function(self, *, addr: cython.longlong, create: cython.bint) -> object | None:
        """Return one function without creating it."""


class _ConditionMaterializationFunction8616(Protocol):
    """Dynamic angr Function fields consumed by CFG condition materialization."""

    transition_graph: object
    block_addrs_set: object


@dataclasses.dataclass(frozen=True, )
class SameBlockConditionRegisterProjectionStats8616:
    """Account for exact same-block subregister projections in conditions."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    changed_count: cython.longlong = 0


class _ConditionMaterializationGraph8616(Protocol):
    """Minimal networkx-compatible graph contract used by structuring."""

    nodes: object

    def successors(self, node: object) -> object:
        """Return graph successors for one node."""


class _ConditionMaterializationGraphNode8616(Protocol):
    """Dynamic angr CFG node address."""

    addr: cython.longlong


class _ConditionMaterializationTaggedNode8616(Protocol):
    """Dynamic angr C-AST tag dictionary."""

    tags: object


class _StructuredSubtreeEntryTagsBoundary8616(Protocol):
    """Typed boundary for immutable subtree-entry tag projections."""

    first_instruction_addr: int | None
    block_addrs: object
    first_block_addr: int | None


@dataclasses.dataclass(frozen=True, )
class StructuringConditionChainStats8616:
    """Evidence accounting for CFG-proven short-circuit condition chains."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    preserved_side_effect_count: cython.longlong = 0


@dataclasses.dataclass(frozen=True, )
class StructuringConditionMaterializationResult8616:
    """Structured result for condition materialization during structuring."""

    typed_conditions_changed: cython.bint
    condition_chains_changed: cython.bint
    decoded_jcc_changed: cython.bint
    loop_conditions_changed: cython.bint
    segment_access_provenance_changed: cython.bint
    condition_evidence_complete: cython.bint = True

    @property
    def changed(self) -> cython.bint:
        """Return True when any delegated materializer changed the AST."""
        return (
            self.typed_conditions_changed
            or self.condition_chains_changed
            or self.decoded_jcc_changed
            or self.loop_conditions_changed
            or self.segment_access_provenance_changed
        )


@dataclasses.dataclass(frozen=True, )
class StructuringConditionReplayCleanupResult8616:
    """Structured result for late condition replay cleanup."""

    materialization: StructuringConditionMaterializationResult8616
    flag_condition_pairs_changed: cython.bint
    flag_bit_values_changed: cython.bint
    interval_guards_changed: cython.bint
    unused_flag_assignments_pruned: cython.bint
    overwritten_flag_assignments_pruned: cython.bint

    @property
    def changed(self) -> cython.bint:
        """Return True when materialization or cleanup changed the AST."""
        return (
            self.materialization.changed
            or self.flag_condition_pairs_changed
            or self.flag_bit_values_changed
            or self.interval_guards_changed
            or self.unused_flag_assignments_pruned
            or self.overwritten_flag_assignments_pruned
        )


@dataclasses.dataclass(frozen=True, )
class StructuringDeadFlagCleanupResult8616:
    """Typed result for final proven-dead flag-assignment cleanup."""

    overwritten_flag_assignments_pruned: cython.bint
    unused_flag_assignments_pruned: cython.bint

    @property
    def changed(self) -> cython.bint:
        """Return whether the final Structuring cleanup changed the AST."""
        return self.overwritten_flag_assignments_pruned or self.unused_flag_assignments_pruned


@dataclasses.dataclass(frozen=True, )
class _AssignmentDiamond8616:
    """One CFG-proven conditional assignment diamond ready for structuring."""

    condition: CExpression
    true_assignment: CAssignment
    false_assignment: CAssignment
    true_target: cython.longlong
    false_target: cython.longlong


@cython.ccall
def _cfg_node_addr_8616(node: object) -> int | None:
    """Return one address from a dynamic angr CFG node."""
    if isinstance(node, int):
        return node
    boundary = cast(_ConditionMaterializationGraphNode8616, node)
    try:
        return boundary.addr if isinstance(boundary.addr, int) else None
    except AttributeError:
        return None


def condition_chain_successors_8616(project: object, codegen: object) -> object:
    """Consume the authenticated function's in-region CFG, including private KBs."""
    resolved: object
    node: object
    from inertia.ir.vex_import import codegen_function_8616

    try:
        resolved = codegen_function_8616(project, codegen)
        if resolved is None:
            return {}
        partition = partitioned_function_boundary_8616(project, resolved[0], resolved[1])
        if partition is not None:
            return partition.successors_by_block
        function = cast(_ConditionMaterializationFunction8616, resolved[0])
        graph = cast(_ConditionMaterializationGraph8616, function.transition_graph)
        block_addrs = set(function.block_addrs_set)
    except (AttributeError, TypeError):
        return {}
    successors: dict[cython.longlong, tuple[cython.longlong, ...]] = {}
    try:
        nodes = tuple(cast(Any, graph.nodes))
    except (AttributeError, TypeError):
        return {}
    for node in nodes:
        addr = _cfg_node_addr_8616(node)
        if addr not in block_addrs:
            continue
        try:
            target_addrs = tuple(
                target_addr
                for successor in builtins.iter(cast(Any, graph.successors(node)))
                if (target_addr := _cfg_node_addr_8616(successor)) in block_addrs
            )
        except (AttributeError, TypeError):
            continue
        successors[addr] = tuple(dict.fromkeys(target_addrs))
    return successors


@cython.ccall
def _first_tagged_ins_addr_8616(node: object) -> int | None:
    """Return the first binary instruction tag in one structured C subtree."""
    return cast(
        _StructuredSubtreeEntryTagsBoundary8616,
        collect_structured_subtree_entry_tags_8616(node),
    ).first_instruction_addr


@cython.ccall
def _tagged_block_addrs_8616(
    node: object,
    session: StructuredSubtreeEntryTagQuerySession8616 | None = None,
) -> object:
    """Return every VEX block tag in one structured C subtree."""
    if session is not None:
        return cast(_StructuredSubtreeEntryTagsBoundary8616, session.current(node)).block_addrs
    return cast(
        _StructuredSubtreeEntryTagsBoundary8616,
        collect_structured_subtree_entry_tags_8616(node),
    ).block_addrs


@cython.ccall
def _first_tagged_block_addr_8616(node: object) -> int | None:
    """Return the first VEX block tag in one structured C subtree."""
    return cast(
        _StructuredSubtreeEntryTagsBoundary8616,
        collect_structured_subtree_entry_tags_8616(node),
    ).first_block_addr


@cython.ccall
def _first_tagged_cfg_target_8616(node: object) -> int | None:
    """Return the first executed statement's exact CFG block identity.

    A subtree's lowest address may belong to a later statement or an operand
    definition. Neither proves its entry, especially for backward dispatch.
    Keep subtree tag inventories for membership queries, not execution order.
    """
    block: object
    # A tagged arm container retains its entry even after its body is folded
    # into a return. Do not replace that explicit identity with a child tag.
    block = _copied_condition_tags_8616(node).get("vex_block_addr")
    if isinstance(block, int) and not isinstance(block, bool):
        return block
    return first_statement_block_8616(node)


@cython.ccall
def _cfg_reaches_address_8616(
    successors: object,
    start: cython.longlong,
    target: cython.longlong,
    *,
    stop_at: int | None = None,
) -> cython.bint:
    """Return whether a bounded CFG path reaches ``target`` before ``stop_at``."""
    address: object
    pending = [start]
    visited: set[cython.longlong] = set()
    while pending and len(visited) < 64:
        address = pending.pop()
        if operator.eq(address, target):
            return True
        if operator.eq(address, stop_at):
            continue
        if address in visited:
            continue
        visited.add(address)
        pending.extend(successors.get(address, ()))
    return False


@cython.ccall
def condition_key_from_tags_8616(node: object) -> object:
    """Return the first complete instruction/block tag pair in a C expression."""
    block_addr: object
    copied_tags: object
    ins_addr: object
    current: object
    for current in _iter_c_nodes_deep_8616(node):
        boundary = cast(_ConditionMaterializationTaggedNode8616, current)
        try:
            tags = boundary.tags
        except AttributeError:
            continue
        copied_tags = copy_structured_tags_8616(tags)
        if copied_tags is None:
            continue
        ins_addr = copied_tags.get("ins_addr")
        block_addr = copied_tags.get("vex_block_addr")
        if isinstance(ins_addr, int) and isinstance(block_addr, int):
            return ins_addr, block_addr
    return None


@cython.dataclasses.dataclass()
class _ProjectionNodeDelta8616:
    """Stat deltas from projecting one comparison node."""

    raw: cython.longlong = 0
    normalized: cython.longlong = 0
    classified: cython.longlong = 0
    materialized: cython.longlong = 0
    failure: cython.longlong = 0
    changed: cython.longlong = 0


@cython.ccall
def _project_binary_condition_node_8616(
    node: CBinaryOp,
    condition: ConditionIR,
    tags: object,
    project: object,
    codegen: object,
    assignment_index: SameBlockRegisterAssignmentIndex8616 | None,
) -> _ProjectionNodeDelta8616:
    """Apply one matched condition's projections to a comparison node."""
    side: object
    value: object
    delta = _ProjectionNodeDelta8616()
    bound_lhs = condition_operand_storage_binding_8616(condition, condition.lhs)
    bound_rhs = condition_operand_storage_binding_8616(condition, condition.rhs)
    if operator.ne(bound_lhs, condition.lhs) or operator.ne(bound_rhs, condition.rhs):
        lowered = materialize_condition_ir_expression_8616(
            project,
            codegen,
            condition,
            assignment_index=assignment_index,
        )
        delta.raw += 1
        delta.normalized += 1
        if not isinstance(lowered, CBinaryOp) or operator.ne(lowered.op, node.op):
            delta.failure += 1
            return delta
        delta.classified += 1
        delta.materialized += 1
        if not _same_c_expression_8616(node, lowered):
            node.lhs = lowered.lhs
            node.rhs = lowered.rhs
            delta.changed += 1
        node.tags = {
            **tags,
            **condition_origin_tags_8616(condition),
        }
        return delta
    projected = False
    for side, value in (("lhs", condition.lhs), ("rhs", condition.rhs)):
        if not isinstance(value, IRValue) or value.space is not MemSpace.REG:
            continue
        result = materialize_same_block_register_projection_8616(
            value,
            condition,
            project,
            codegen,
            assignment_index=assignment_index,
        )
        delta.raw += result.stats.raw_fact_count
        delta.normalized += result.stats.normalized_fact_count
        delta.classified += result.stats.classified_fact_count
        delta.materialized += result.stats.materialized_count
        delta.failure += result.stats.failure_count
        replacement = result.expression
        current = node.lhs if side == "lhs" else node.rhs
        if not isinstance(replacement, CExpression) or _same_c_expression_8616(
            current,
            replacement,
        ):
            continue
        if side == "lhs":
            node.lhs = replacement
        else:
            node.rhs = replacement
        delta.changed += 1
        projected = True
    if not projected:
        # The matched comparison needed no operand projection (a storage or
        # constant operand has no register to project). It is still the final
        # surface of its typed fact: count it and record the origin, or
        # condition coverage cannot find the JCC's owner.
        delta.raw += 1
        delta.normalized += 1
        delta.classified += 1
        delta.materialized += 1
    node.tags = {
        **tags,
        **condition_origin_tags_8616(condition),
    }
    return delta


@cython.ccall
def _matching_conditions_for_node_8616(
    node: CBinaryOp,
    conditions_by_key: object,
    conditions_by_block: object,
) -> tuple[tuple[ConditionIR, ...], dict[str, object] | None]:
    """Return candidate conditions and tags for one comparison node."""
    key: object
    if not str(node.op).startswith("Cmp"):
        return (), None
    tags = _copied_condition_tags_8616(node)
    key = condition_key_from_tags_8616(node)
    _debug_condition_chain_8616(
        "register-projection-candidate",
        key=key,
        op=node.op,
        typed=tags.get("typed_condition"),
    )
    if key is None:
        return (), None
    matching = tuple(conditions_by_key.get(key, ()))
    if not matching and operator.eq(key[0], key[1]):
        matching = tuple(conditions_by_block.get(key[1], ()))
    return matching, tags


#: Status-flag bits of the x86 FLAGS word: CF, PF, AF, ZF, SF and OF.
_STATUS_FLAG_BITS_8616: frozenset[int] = frozenset({0x1, 0x4, 0x10, 0x40, 0x80, 0x800})

#: Status-flag bits the taken-sense predicate of a JCC family reads.
_JCC_FLAG_BITS_8616: dict[str, frozenset[int]] = {
    "eq": frozenset({0x40}),  # ZF == 1
    "ne": frozenset({0x40}),  # ZF == 0
    "ult": frozenset({0x1}),  # CF == 1
    "uge": frozenset({0x1}),  # CF == 0
    "ugt": frozenset({0x1, 0x40}),  # CF == 0 && ZF == 0
    "ule": frozenset({0x1, 0x40}),  # CF == 1 || ZF == 1
    "slt": frozenset({0x80, 0x800}),  # SF != OF
    "sge": frozenset({0x80, 0x800}),  # SF == OF
    "sgt": frozenset({0x40, 0x80, 0x800}),  # ZF == 0 && SF == OF
    "sle": frozenset({0x40, 0x80, 0x800}),  # ZF == 1 || SF != OF
}

#: The logical operator that combines the two flag tests of a JCC family.
_JCC_COMBINATION_OP_8616: dict[str, str] = {"ugt": "And", "sgt": "And", "ule": "Or", "sle": "Or"}

#: Operators under which the flag tests of one JCC combine.
_FLAG_TEST_COMBINATION_OPS_8616 = frozenset({"And", "Or", "LogicalAnd", "LogicalOr"})


@cython.ccall
def _flags_mask_8616(node: object) -> tuple:
    """Return the status-flag bit and the flags variable of `flags & bit`, or an empty tuple."""
    if not isinstance(node, CBinaryOp) or str(node.op) != "And":
        return ()
    bit: object = None
    flags: object = None
    operand: object
    for operand in (node.lhs, node.rhs):
        while isinstance(operand, CTypeCast):
            operand = operand.expr
        if isinstance(operand, CConstant):
            bit = operand
        elif isinstance(operand, CVariable):
            flags = operand
    if bit is None or flags is None:
        return ()
    value = bit.value
    if not isinstance(value, int) or value not in _STATUS_FLAG_BITS_8616:
        return ()
    return value, flags.variable


@cython.ccall
def _flag_test_bits_8616(node: object, bits: set, flags_variable: list) -> cython.bint:
    """Add the status-flag bits a boolean flag test reads; return False for anything else.

    A flag test is a packed-flags mask, a constant, a negation, a truth-value
    choice or a comparison of flag tests and constants, or a logical
    combination of them. ``flags_variable`` holds the one packed-flags
    variable every mask reads, from the first mask on; a mask of another
    word ends the proof.
    """
    while isinstance(node, CTypeCast):
        node = node.expr
    if isinstance(node, CConstant):
        return True
    if isinstance(node, CUnaryOp):
        return str(node.op) == "Not" and _flag_test_bits_8616(node.operand, bits, flags_variable)
    if isinstance(node, CITE):
        return bool(
            isinstance(node.iftrue, CConstant)
            and isinstance(node.iffalse, CConstant)
            and _flag_test_bits_8616(node.cond, bits, flags_variable)
        )
    if not isinstance(node, CBinaryOp):
        return False
    mask = _flags_mask_8616(node)
    if mask:
        if not flags_variable:
            flags_variable.append(mask[1])
        elif flags_variable[0] is not mask[1]:
            return False
        bits.add(mask[0])
        return True
    op = str(node.op)
    if op.startswith("Cmp") or op in _FLAG_TEST_COMBINATION_OPS_8616:
        return bool(
            _flag_test_bits_8616(node.lhs, bits, flags_variable)
            and _flag_test_bits_8616(node.rhs, bits, flags_variable)
        )
    return False


@cython.ccall
def _flag_predicate_bits_8616(node: object) -> object:
    """Return the frozenset of status-flag bits a predicate reads, or None for anything else."""
    bits: set = set()
    flags_variable: list = []
    if not _flag_test_bits_8616(node, bits, flags_variable):
        return None
    return frozenset(bits)


@cython.ccall
def _flag_test_predicate_node_8616(root: object, comparisons: list) -> object:
    """Return the lowest node that holds every comparison node, or None.

    Every node is entered: the flag tests of one predicate nest, as in
    `SF == OF` written as the equality of two nonzero tests. A comparison
    that is not under the root, or that sits under it more than once,
    proves no single predicate.
    """
    wanted: dict[cython.longlong, int] = {}
    for node in comparisons:
        wanted[id(node)] = 0
    paths: list[list] = []
    pending: list[tuple[object, list]] = [(root, [])]
    while pending:
        node, ancestors = pending.pop()
        here = [*ancestors, node]
        if id(node) in wanted:
            wanted[id(node)] += 1
            paths.append(here)
        for attr in _structured_slot_names_8616(node):
            try:
                # Dynamic third-party angr boundary: child slots vary by node class.
                value = getattr(node, attr)
            except AttributeError:
                continue
            for child in _iter_c_node_children_8616(value):
                pending.append((child, here))
    for count in wanted.values():
        if operator.ne(count, 1):
            return None
    return _lowest_common_node_8616(paths)


@cython.ccall
def _lowest_common_node_8616(paths: list) -> object:
    """Return the last node of the longest common prefix of root-to-node paths, or None."""
    common = paths[0]
    for path in paths[1:]:
        limit = 0
        while limit < len(common) and common[limit] is path[limit]:
            limit += 1
        common = common[:limit]
    return common[-1] if common else None


@cython.ccall
def _holds_only_comparisons_8616(node: object, comparisons: list) -> cython.bint:
    """Return whether every comparison under a node is one of the given nodes."""
    wanted: set[cython.longlong] = set()
    for item in comparisons:
        wanted.add(id(item))
    for current in _iter_c_nodes_deep_8616(node):
        if isinstance(current, CBinaryOp) and str(current.op).startswith("Cmp") and id(current) not in wanted:
            return False
    return True


@cython.ccall
def _add_condition_node_ids_8616(condition: object, ids: set) -> None:
    """Add the identities of every node under one structured condition."""
    for current in _iter_c_nodes_deep_8616(condition):
        ids.add(id(current))


@cython.ccall
def _structured_condition_node_ids_8616(root: object) -> set:
    """Return the identities of every node under a structured branch or loop condition."""
    ids: set[cython.longlong] = set()
    condition: object
    for node in _iter_c_nodes_deep_8616(root):
        if isinstance(node, CIfElse):
            for condition, _body in node.condition_and_nodes:
                _add_condition_node_ids_8616(condition, ids)
        elif isinstance(node, (CIfBreak, CForLoop, CWhileLoop, CDoWhileLoop)):
            _add_condition_node_ids_8616(node.condition, ids)
    return ids


@cython.ccall
def _combination_matches_family_8616(predicate: object, nodes: list, op: str) -> cython.bint:
    """Return whether a node combines the flag tests of a two-test JCC family."""
    expected = _JCC_COMBINATION_OP_8616.get(op)
    if expected is None or not isinstance(predicate, CBinaryOp):
        return False
    actual = str(predicate.op)
    if actual != expected and actual != "Logical" + expected:
        return False
    return _holds_only_comparisons_8616(predicate, nodes)


@cython.ccall
def _hex_bits_8616(bits: object) -> object:
    """Return the sorted hexadecimal names of a frozenset of flag bits, or None."""
    if not isinstance(bits, frozenset):
        return None
    names: list[str] = []
    for item in bits:
        names.append(hex(item))
    names.sort()
    return names


@cython.ccall
def _classify_flag_test_predicate_8616(
    root: object,
    condition: ConditionIR,
    all_nodes: list,
    condition_ids: set,
) -> tuple:
    """Find and prove the predicate of one fact under the structured conditions.

    Return the predicate node (None when none is proved), whether it is the
    one comparison of a one-test family and whether it is the combination of
    a two-test family. The predicate must read exactly the status flags its
    family reads.
    """
    nodes: list[CBinaryOp] = []
    for item in all_nodes:
        if id(item) in condition_ids:
            nodes.append(item)
    predicate = _flag_test_predicate_node_8616(root, nodes) if nodes else None
    op = str(condition.op)
    family = _JCC_FLAG_BITS_8616.get(op)
    bits = _flag_predicate_bits_8616(predicate) if predicate is not None else None
    single = False
    if predicate is not None and op not in _JCC_COMBINATION_OP_8616:
        for item in nodes:
            if predicate is item:
                single = True
    combination = bool(predicate is not None and _combination_matches_family_8616(predicate, nodes, op))
    ops: list[str] = []
    for item in all_nodes:
        ops.append(str(item.op))
    _debug_condition_chain_8616(
        "flag-test-predicate",
        fact_src=condition.src_insn,
        comparisons=ops,
        in_condition=len(nodes),
        predicate=None if predicate is None else type(predicate).__name__,
        predicate_op=str(predicate.op) if isinstance(predicate, CBinaryOp) else None,
        single=single,
        combination=combination,
        bits=_hex_bits_8616(bits),
        family=_hex_bits_8616(family),
    )
    if family is None or bits is None or operator.ne(bits, family) or not isinstance(predicate, CBinaryOp):
        return None, False, False
    return predicate, single, combination


@cython.ccall
def _retype_flag_tests_8616(
    root: object,
    flag_tests: list[tuple[CBinaryOp, ConditionIR, dict[str, object]]],
    fact_nodes: dict[cython.longlong, list[CBinaryOp]],
    project: object,
    codegen: object,
    assignment_index: SameBlockRegisterAssignmentIndex8616 | None,
) -> _ProjectionNodeDelta8616:
    """Retype every deferred flag test whose predicate is one node of the tree.

    A JCC's predicate lives under a structured branch or loop condition. Of
    the comparison nodes that resolve to its fact, the ones there are the
    predicate's parts, and the lowest node that holds them is the
    predicate: that one comparison for a one-test family, or a logical
    combination holding no other comparison for a two-test family. The
    predicate must read exactly the status flags its family reads.
    """
    total = _ProjectionNodeDelta8616()
    condition_ids = _structured_condition_node_ids_8616(root)
    seen: set[cython.longlong] = set()
    for _node, condition, tags in flag_tests:
        fact_id = id(condition)
        if fact_id in seen:
            continue
        seen.add(fact_id)
        predicate, single, combination = _classify_flag_test_predicate_8616(
            root,
            condition,
            fact_nodes.get(fact_id, []),
            condition_ids,
        )
        if not isinstance(predicate, CBinaryOp) or not (single or combination):
            continue
        base_tags = tags
        if combination:
            copied = _copied_condition_tags_8616(predicate)
            if not isinstance(copied, dict):
                continue
            base_tags = copied
        delta = _retype_flag_test_node_8616(
            predicate,
            condition,
            base_tags,
            project,
            codegen,
            assignment_index,
        )
        total.raw += delta.raw
        total.normalized += delta.normalized
        total.classified += delta.classified
        total.materialized += delta.materialized
        total.failure += delta.failure
        total.changed += delta.changed
    return total


@cython.ccall
def _retype_flag_test_node_8616(
    node: CBinaryOp,
    condition: ConditionIR,
    tags: dict[str, object],
    project: object,
    codegen: object,
    assignment_index: SameBlockRegisterAssignmentIndex8616 | None,
) -> _ProjectionNodeDelta8616:
    """Give a JCC's flag-test predicate node its typed taken condition.

    A node that carries the JCC's key without the fact's operator is the
    packed-flags test a JCC leaves when its predicate was not typed (Borland
    `cmp hi; jl; jne`: the `jne` opens its own block and shares the
    producer with the `jl`; a signed predicate combines two flag tests).
    The typed fact is the branch meaning, so the node takes the lowered
    expression's operator, operands and origin tags and keeps its identity.
    """
    delta = _ProjectionNodeDelta8616()
    lowered = materialize_condition_ir_expression_8616(
        project,
        codegen,
        condition,
        assignment_index=assignment_index,
    )
    if not isinstance(lowered, CBinaryOp):
        return delta
    delta.raw += 1
    delta.normalized += 1
    delta.classified += 1
    node.op = lowered.op
    node.lhs = lowered.lhs
    node.rhs = lowered.rhs
    origin = condition_origin_tags_8616(condition)
    if not isinstance(origin, dict):
        raise TypeError("condition origin tags are not a mapping")
    merged = dict(tags)
    merged.update(origin)
    node.tags = merged
    delta.materialized += 1
    delta.changed += 1
    return delta


@cython.ccall
def materialize_same_block_condition_register_projections_8616(
    root: object,
    project: object,
    codegen: object,
    conditions: object,
) -> SameBlockConditionRegisterProjectionStats8616:
    """Replay exact same-block register projections into typed comparisons.

    A comparison node that carries a JCC's exact key under another operator is
    the JCC's flag test; it takes the typed condition in taken sense.
    """
    tags: object
    condition: object
    node: object
    assignment_index = build_same_block_register_assignment_index_8616(codegen)
    conditions_by_key: dict[tuple[cython.longlong, cython.longlong], list[ConditionIR]] = {}
    conditions_by_block: dict[cython.longlong, list[ConditionIR]] = {}
    for condition in conditions:
        if isinstance(condition.src_insn, int) and isinstance(condition.block_addr, int):
            conditions_by_key.setdefault(
                (condition.src_insn, condition.block_addr),
                [],
            ).append(condition)
            conditions_by_block.setdefault(condition.block_addr, []).append(condition)
    raw_count = normalized_count = classified_count = 0
    materialized_count = failure_count = changed_count = 0
    seen_nodes: set[cython.longlong] = set()
    fact_nodes: dict[cython.longlong, list[CBinaryOp]] = {}
    flag_tests: list[tuple[CBinaryOp, ConditionIR, dict[str, object]]] = []
    for node in _iter_c_nodes_deep_8616(root):
        if id(node) in seen_nodes or not isinstance(node, CBinaryOp):
            continue
        seen_nodes.add(id(node))
        matching, tags = _matching_conditions_for_node_8616(
            node, conditions_by_key, conditions_by_block
        )
        if tags is None:
            continue
        if len(matching) != 1:
            if matching:
                raw_count += len(matching)
                failure_count += 1
            continue
        condition = matching[0]
        fact_nodes.setdefault(id(condition), []).append(node)
        if operator.ne(node.op, condition_op_to_structured_kind_8616(condition.op)):
            flag_tests.append((node, condition, tags))
            continue
        delta = _project_binary_condition_node_8616(
            node,
            condition,
            tags,
            project,
            codegen,
            assignment_index,
        )
        raw_count += delta.raw
        normalized_count += delta.normalized
        classified_count += delta.classified
        materialized_count += delta.materialized
        failure_count += delta.failure
        changed_count += delta.changed
    # The flag tests wait for the whole walk: a JCC's predicate is the lowest
    # node that holds every comparison resolving to its fact.
    deferred = _retype_flag_tests_8616(
        root,
        flag_tests,
        fact_nodes,
        project,
        codegen,
        assignment_index,
    )
    raw_count += deferred.raw
    normalized_count += deferred.normalized
    classified_count += deferred.classified
    materialized_count += deferred.materialized
    failure_count += deferred.failure
    changed_count += deferred.changed

    stats = SameBlockConditionRegisterProjectionStats8616(
        raw_fact_count=raw_count,
        normalized_fact_count=normalized_count,
        classified_fact_count=classified_count,
        materialized_count=materialized_count,
        failure_count=failure_count,
        changed_count=changed_count,
    )
    metadata_codegen = cast(_ConditionMaterializationCodegen8616, codegen)
    metadata_codegen._inertia_same_block_condition_register_projection_stats_8616 = stats
    _debug_condition_chain_8616("register-projection-stats", stats=stats)
    if stats.classified_fact_count > 0 and stats.materialized_count == 0:
        raise PipelineHardError(
            "classified same-block condition register projection was not materialized"
        )
    return stats


@cython.ccall
def _direct_tagged_ins_addr_8616(node: object) -> int | None:
    """Return the instruction tag owned directly by one structured node."""
    copied_tags: object
    ins_addr: object
    boundary = cast(_ConditionMaterializationTaggedNode8616, node)
    try:
        tags = boundary.tags
    except AttributeError:
        return None
    copied_tags = copy_structured_tags_8616(tags)
    if copied_tags is None:
        return None
    ins_addr = copied_tags.get("ins_addr")
    return ins_addr if isinstance(ins_addr, int) else None


@cython.ccall
def _copied_condition_tags_8616(node: object) -> object:
    """Copy C-expression tags at the dynamic angr boundary."""
    boundary = cast(_ConditionMaterializationTaggedNode8616, node)
    try:
        tags = boundary.tags
    except AttributeError:
        return {}
    return copy_structured_tags_8616(tags) or {}


@cython.ccall
def _condition_structure_token_8616(
    condition: object,
    *,
    depth: cython.longlong = 0,
) -> tuple[object, ...]:
    """Return a bounded identity-sensitive token for one structured condition."""
    if depth >= 8:
        return ("depth-limit", type(condition).__name__, id(condition))
    if isinstance(condition, CUnaryOp):
        return (
            "unary",
            condition.op,
            id(condition),
            _condition_structure_token_8616(
                condition.operand,
                depth=depth + 1,
            ),
        )
    if isinstance(condition, CBinaryOp):
        return (
            "binary",
            condition.op,
            id(condition),
            _condition_structure_token_8616(
                condition.lhs,
                depth=depth + 1,
            ),
            _condition_structure_token_8616(
                condition.rhs,
                depth=depth + 1,
            ),
        )
    return (type(condition).__name__, id(condition))


@cython.ccall
def _condition_debug_tree_8616(condition: object, *, depth: cython.longlong = 0) -> tuple[object, ...]:
    """Return a bounded operator tree for opt-in condition diagnostics."""
    if depth >= 8:
        return ("depth-limit",)
    if isinstance(condition, CUnaryOp):
        return (
            "unary",
            condition.op,
            _condition_debug_tree_8616(condition.operand, depth=depth + 1),
        )
    if isinstance(condition, CBinaryOp):
        return (
            "binary",
            condition.op,
            _condition_debug_tree_8616(condition.lhs, depth=depth + 1),
            _condition_debug_tree_8616(condition.rhs, depth=depth + 1),
        )
    if isinstance(condition, CVariable) and isinstance(condition.variable, SimStackVariable):
        variable = condition.variable
        return ("stack-variable", variable.base, variable.offset, variable.size, tuple(sorted(condition.tags)))
    return (type(condition).__name__,)


@cython.ccall
def structuring_condition_surface_token_8616(codegen: object) -> tuple[tuple[object, ...], ...]:
    """Describe branch ownership so later AST mutation invalidates materialization."""
    body: object
    condition: object
    node: object
    try:
        cfunc = cast(
            _ConditionMaterializationCFunction8616,
            cast(_ConditionMaterializationCodegen8616, codegen).cfunc,
        )
        statements = cfunc.statements
    except AttributeError:
        return ()
    surface: list[tuple[object, ...]] = []
    for node in _iter_c_nodes_deep_8616(statements):
        if isinstance(node, (CForLoop, CWhileLoop, CDoWhileLoop)):
            condition = node.condition
            tags = _copied_condition_tags_8616(condition)
            body_entry_tags = collect_structured_subtree_entry_tags_8616(node.body)
            surface.append(
                (
                    "loop",
                    type(node).__name__,
                    id(condition),
                    condition_key_from_tags_8616(condition),
                    _condition_structure_token_8616(condition),
                    body_entry_tags.first_block_addr,
                    body_entry_tags.first_instruction_addr,
                    tags.get("inertia_jcc_polarity_evidence_8616"),
                    tags.get(
                        "inertia_structuring_condition_cfg_materialized_8616"
                    )
                    is True,
                )
            )
            continue
        if not isinstance(node, CIfElse):
            continue
        pairs = tuple(node.condition_and_nodes)
        for condition, body in pairs:
            tags = _copied_condition_tags_8616(condition)
            body_entry_tags = collect_structured_subtree_entry_tags_8616(body)
            else_entry_tags = collect_structured_subtree_entry_tags_8616(
                node.else_node
            )
            surface.append(
                (
                    "ifelse",
                    id(condition),
                    condition_key_from_tags_8616(condition),
                    _condition_structure_token_8616(condition),
                    len(pairs),
                    node.else_node is not None,
                    body_entry_tags.first_block_addr,
                    body_entry_tags.first_instruction_addr,
                    else_entry_tags.first_block_addr,
                    else_entry_tags.first_instruction_addr,
                    tags.get("inertia_jcc_polarity_evidence_8616"),
                    tags.get("inertia_structuring_condition_cfg_materialized_8616") is True,
                )
            )
    return tuple(surface)


def _boolean_shaped_8616(expression: object) -> cython.bint:
    """Whether an expression already evaluates to a boolean in C semantics."""
    if isinstance(expression, CBinaryOp):
        op = str(expression.op)
        return op.startswith(("Cmp", "Logical"))
    if isinstance(expression, CUnaryOp):
        return str(expression.op) == "Not"
    return False


@cython.ccall
def invert_structured_condition_8616(condition: CExpression, codegen: object) -> CExpression:
    """Invert one materialized comparison without recovering new semantics."""
    inverted_ops = {
        "CmpEQ": "CmpNE",
        "CmpNE": "CmpEQ",
        "CmpLT": "CmpGE",
        "CmpLE": "CmpGT",
        "CmpGT": "CmpLE",
        "CmpGE": "CmpLT",
    }
    if isinstance(condition, CBinaryOp) and condition.op in inverted_ops:
        result = CBinaryOp(inverted_ops[condition.op], condition.lhs, condition.rhs, codegen=codegen)
    elif isinstance(condition, CUnaryOp) and condition.op == "Not":
        result = condition.operand
    elif _boolean_shaped_8616(condition):
        result = CUnaryOp("Not", condition, codegen=codegen)
    else:
        # A value-typed operand under logical inversion is a zero-test: the
        # explicit comparison keeps the rendered C honest (and gcc's
        # -Werror=int-in-bool-context clean) instead of `!value`.
        result = CBinaryOp(
            "CmpEQ", condition, CConstant(0, condition.type, codegen=codegen),
            codegen=codegen,
        )
    result.tags = {**_copied_condition_tags_8616(result), **_copied_condition_tags_8616(condition)}
    return result


@cython.ccall
def _combine_condition_outcomes_8616(
    condition: CExpression,
    taken: CExpression | bool,
    fallthrough: CExpression | bool,
    codegen: object,
) -> CExpression | bool:
    """Build the predicate that reaches the selected CFG leaf."""
    if isinstance(taken, bool) and isinstance(fallthrough, bool):
        if taken == fallthrough:
            return taken
        return condition if taken else invert_structured_condition_8616(condition, codegen)
    if taken is True:
        return CBinaryOp("LogicalOr", condition, cast(CExpression, fallthrough), codegen=codegen)
    if fallthrough is True:
        return CBinaryOp(
            "LogicalOr",
            invert_structured_condition_8616(condition, codegen),
            cast(CExpression, taken),
            codegen=codegen,
        )
    if taken is False:
        return CBinaryOp(
            "LogicalAnd",
            invert_structured_condition_8616(condition, codegen),
            cast(CExpression, fallthrough),
            codegen=codegen,
        )
    if fallthrough is False:
        return CBinaryOp("LogicalAnd", condition, cast(CExpression, taken), codegen=codegen)
    return CBinaryOp(
        "LogicalOr",
        CBinaryOp("LogicalAnd", condition, cast(CExpression, taken), codegen=codegen),
        CBinaryOp(
            "LogicalAnd",
            invert_structured_condition_8616(condition, codegen),
            cast(CExpression, fallthrough),
            codegen=codegen,
        ),
        codegen=codegen,
    )


@cython.dataclasses.dataclass()
class _CfgChainBuilder8616:
    """Cycle-guarded predicate builder over typed CFG conditions."""

    project: object
    codegen: object
    conditions_by_block: object
    successors: object
    true_target: cython.longlong
    false_target: cython.longlong
    assignment_index: SameBlockRegisterAssignmentIndex8616 | None
    consumed_conditions: object = field(default_factory=list)
    materialized_by_address: object = field(default_factory=dict)
    active_addresses: object = field(default_factory=set)

    @cython.ccall
    def prove_wide_pair(self, high_value: IRValue, low_value: IRValue) -> cython.bint:
        """Prove one high/low stack pair lowers to a wide proven value."""
        high_expression = lower_ir_value_to_c_expr_8616(high_value, self.project, self.codegen)
        low_expression = lower_ir_value_to_c_expr_8616(low_value, self.project, self.codegen)
        return bool(proven_wide_stack_ir_pair_8616(
            high_value,
            low_value,
            high_expression,
            low_expression,
        ))

    @cython.ccall
    def build_from_address(self, address: cython.longlong) -> CExpression | bool | None:
        """Build one acyclic CFG suffix once and reuse its identical predicate."""
        cached: object
        condition: object
        next_addrs: object
        result: object
        if operator.eq(address, self.true_target):
            return True
        if operator.eq(address, self.false_target):
            return False
        cached = self.materialized_by_address.get(address)
        if cached is not None:
            return cached
        if address in self.active_addresses:
            _debug_condition_chain_8616(
                "cfg-chain-address-cycle",
                address=address,
                visited=tuple(sorted(self.active_addresses)),
            )
            return None
        self.active_addresses.add(address)
        try:
            condition = self.conditions_by_block.get(address)
            if condition is not None:
                result = self.build_from_condition(condition)
            else:
                next_addrs = self.successors.get(address, ())
                if len(next_addrs) != 1:
                    _debug_condition_chain_8616(
                        "cfg-chain-successor-refused",
                        address=address,
                        successors=next_addrs,
                        visited=tuple(sorted(self.active_addresses)),
                    )
                    return None
                result = self.build_from_address(next_addrs[0])
        finally:
            self.active_addresses.remove(address)
        if result is not None:
            self.materialized_by_address[address] = result
        return result

    @cython.ccall
    def _build_local_wide_8616(self, condition: ConditionIR) -> CExpression | bool | None:
        """Build the predicate for one locally proven wide chain."""
        fallthrough: object
        materialized_wide: object
        taken: object
        consumed: object
        local_wide = recover_local_wide_stack_condition_chain_8616(
            condition,
            self.conditions_by_block,
            self.successors,
            self.prove_wide_pair,
        )
        if not (
            local_wide.condition is not None
            and isinstance(local_wide.true_target, int)
            and isinstance(local_wide.false_target, int)
        ):
            return None
        for consumed in local_wide.consumed_conditions:
            if consumed not in self.consumed_conditions:
                self.consumed_conditions.append(consumed)
        materialized_wide = materialize_condition_ir_expression_8616(
            self.project,
            self.codegen,
            local_wide.condition,
            assignment_index=self.assignment_index,
        )
        if materialized_wide is None:
            return None
        record_wide_condition_argument_type_evidence_8616(
            self.codegen,
            local_wide.condition,
        )
        consumed_addrs = {
            consumed.block_addr
            for consumed in iter(local_wide.consumed_conditions)
            if isinstance(consumed.block_addr, int)
        }
        newly_active = consumed_addrs - self.active_addresses
        self.active_addresses.update(newly_active)
        try:
            taken = self.build_from_address(local_wide.true_target)
            fallthrough = self.build_from_address(local_wide.false_target)
        finally:
            self.active_addresses.difference_update(newly_active)
        if taken is None or fallthrough is None:
            return None
        return _combine_condition_outcomes_8616(
            materialized_wide,
            taken,
            fallthrough,
            self.codegen,
        )

    @cython.ccall
    def build_from_condition(self, condition: ConditionIR) -> CExpression | bool | None:
        """Materialize one typed branch after its owning address is cycle-guarded."""
        fallthrough: object
        materialized: object
        taken: object
        wide_result: object
        if not isinstance(condition.taken_target, int) or not isinstance(condition.fallthrough_target, int):
            _debug_condition_chain_8616(
                "cfg-chain-target-refused",
                block_addr=condition.block_addr,
                src_insn=condition.src_insn,
                taken_target=condition.taken_target,
                fallthrough_target=condition.fallthrough_target,
            )
            return None
        wide_result = self._build_local_wide_8616(condition)
        if wide_result is not None:
            return wide_result
        if condition not in self.consumed_conditions:
            self.consumed_conditions.append(condition)
        materialized = materialize_condition_ir_expression_8616(
            self.project,
            self.codegen,
            condition,
            assignment_index=self.assignment_index,
        )
        if materialized is None:
            _debug_condition_chain_8616(
                "cfg-chain-expression-refused",
                block_addr=condition.block_addr,
                src_insn=condition.src_insn,
            )
            return None
        taken = self.build_from_address(condition.taken_target)
        fallthrough = self.build_from_address(condition.fallthrough_target)
        if taken is None or fallthrough is None:
            _debug_condition_chain_8616(
                "cfg-chain-outcome-refused",
                block_addr=condition.block_addr,
                src_insn=condition.src_insn,
                taken_available=taken is not None,
                fallthrough_available=fallthrough is not None,
            )
            return None
        return _combine_condition_outcomes_8616(materialized, taken, fallthrough, self.codegen)


def _proven_call_chain_expression_8616(
    codegen: object,
    root_condition: ConditionIR,
    conditions_by_block: object,
    successors: object,
    true_target: cython.longlong,
    false_target: cython.longlong,
    *,
    condition_ssa: SSAFunctionArtifact | None,
    required_conditions: object,
) -> CExpression | None:
    """Build the proven wide-call predicate covering every required condition."""
    call_expression: object
    call_plan: object
    call_plan = plan_wide_call_condition_8616(
        root_condition, conditions_by_block, successors, true_target, false_target,
        artifact=condition_ssa,
    )
    if call_plan is None or not all(
        condition in call_plan.conditions for condition in iter(required_conditions)
    ):
        return None
    call_expression = build_proven_wide_call_condition_8616(
        codegen, call_plan.conditions, call_plan.low_stack, call_plan.operator,
    )
    if call_expression is None:
        return None
    bind_condition_chain_provenance_8616(call_expression, call_plan.conditions)
    return call_expression


def _materialize_cfg_condition_chain_expr_8616(
    project: object,
    codegen: object,
    root_condition: ConditionIR,
    conditions_by_block: object,
    successors: object,
    true_target: cython.longlong,
    false_target: cython.longlong,
    *,
    required_conditions: object = (),
) -> CExpression | None:
    """Materialize one target-directed predicate from typed conditions and CFG."""
    call_expression: object
    wide_expression: object
    metadata = cast(_ConditionMaterializationCodegen8616, codegen)
    try:
        function_addr = cast(_ConditionMaterializationCFunction8616, metadata.cfunc).addr
    except AttributeError:
        function_addr = None
    condition_ssa = None
    if isinstance(function_addr, int):
        resolution = registered_function_ssa_artifact_8616(project, function_addr)
        condition_ssa = resolution.artifact
        false_target = transparent_condition_exit_8616(
            resolution.artifact, false_target, successors, stop_at=true_target
        )
    assignment_index = build_same_block_register_assignment_index_8616(codegen)
    builder = _CfgChainBuilder8616(
        project=project,
        codegen=codegen,
        conditions_by_block=conditions_by_block,
        successors=successors,
        true_target=true_target,
        false_target=false_target,
        assignment_index=assignment_index,
    )
    call_expression = _proven_call_chain_expression_8616(
        codegen,
        root_condition,
        conditions_by_block,
        successors,
        true_target,
        false_target,
        condition_ssa=condition_ssa,
        required_conditions=required_conditions,
    )
    if call_expression is not None:
        return call_expression

    wide_result = recover_wide_stack_condition_chain_8616(
        root_condition,
        conditions_by_block,
        successors,
        true_target,
        false_target,
        builder.prove_wide_pair,
    )
    if wide_result.condition is not None:
        wide_expression = materialize_condition_ir_expression_8616(
            project,
            codegen,
            wide_result.condition,
            assignment_index=assignment_index,
        )
        if wide_expression is not None:
            record_wide_condition_argument_type_evidence_8616(codegen, wide_result.condition)
            # Like the generic chain below, the wide comparison owns every JCC
            # it consumed; without their provenance the second word comparison
            # of an equality stays a required condition without a surface.
            bind_condition_chain_provenance_8616(wide_expression, wide_result.consumed_conditions)
            return wide_expression


    root_addr = root_condition.block_addr
    root_added = isinstance(root_addr, int) and root_addr not in builder.active_addresses
    if root_added and isinstance(root_addr, int):
        builder.active_addresses.add(root_addr)
    try:
        result = builder.build_from_condition(root_condition)
    finally:
        if root_added:
            builder.active_addresses.remove(cast(int, root_addr))
    if not isinstance(result, CExpression):
        _debug_condition_chain_8616(
            "cfg-chain-result-refused",
            result_type=type(result).__name__,
            root_block=root_condition.block_addr,
            root_src=root_condition.src_insn,
        )
        return None
    consumed_conditions = builder.consumed_conditions
    if any(
        all(consumed is not required for consumed in iter(consumed_conditions))
        for required in iter(required_conditions)
    ):
        _debug_condition_chain_8616(
            "cfg-chain-required-condition-refused",
            consumed_sources=tuple(condition.src_insn for condition in iter(consumed_conditions)),
            required_sources=tuple(condition.src_insn for condition in iter(required_conditions)),
        )
        return None
    lowering = lower_call_output_stack_fields_in_condition_8616(codegen, result, tuple(consumed_conditions))
    bind_condition_chain_provenance_8616(
        lowering.expression,
        tuple(consumed_conditions),
    )
    return lowering.expression


@cython.ccall
def _tagged_statement_block_addr_8616(node: object) -> int | None:
    """Return the exact CFG block tag attached to one structured statement."""
    value: object
    boundary = cast(_ConditionMaterializationTaggedNode8616, node)
    try:
        value = boundary.tags.get("vex_block_addr")
    except AttributeError:
        return None
    return value if isinstance(value, int) else None


def _assignment_diamond_nested_conditions_8616(
    node: CIfElse,
    root_condition: ConditionIR,
    conditions_by_src: object,
) -> object:
    """Collect every typed guard represented by one nested conditional subtree."""
    condition: object
    current: object
    conditions: list[ConditionIR] = [root_condition]
    for current in _iter_c_nodes_deep_8616(node):
        if not isinstance(current, CIfElse) or current is node:
            continue
        source = _direct_tagged_ins_addr_8616(current)
        condition = conditions_by_src.get(source) if isinstance(source, int) else None
        if condition is None:
            return None
        if all(existing is not condition for existing in iter(conditions)):
            conditions.append(condition)
    return tuple(conditions) if len(conditions) > 1 else None


@cython.ccall
def _diamond_scaffolding_node_ok_8616(
    current: object,
    leaf_ids: object,
    condition_blocks: object,
    leaf_targets: object,
) -> cython.bint:
    """Check whether one discarded node is pure control scaffolding."""
    if isinstance(current, CFunctionCall):
        return False
    if isinstance(current, CAssignment):
        if id(current) in leaf_ids:
            return True
        block_addr = _tagged_statement_block_addr_8616(current)
        return block_addr in condition_blocks and isinstance(current.lhs, CDirtyExpression)
    if isinstance(current, CGoto):
        return isinstance(current.target, int) and current.target in leaf_targets
    if isinstance(current, CLabel):
        return _first_tagged_ins_addr_8616(current) in leaf_targets
    return not isinstance(current, CStatement) or isinstance(current, (CIfElse, CStatements))


@cython.ccall
def _assignment_diamond_scaffolding_is_safe_8616(
    node: CIfElse,
    *,
    condition_blocks: object,
    leaf_assignments: object,
    leaf_targets: object,
) -> cython.bint:
    """Refuse a malformed diamond unless discarded nodes are control-only scaffolding."""
    current: object
    leaf_ids = {id(assignment) for assignment in iter(leaf_assignments)}
    for current in _iter_c_nodes_deep_8616(node):
        if not _diamond_scaffolding_node_ok_8616(
            current, leaf_ids, condition_blocks, leaf_targets
        ):
            return False
    return True


def _materialize_cfg_assignment_diamond_8616(
    project: object,
    codegen: object,
    node: CIfElse,
    root_condition: ConditionIR,
    conditions_by_src: object,
    conditions_by_block: object,
    successors: object,
) -> _AssignmentDiamond8616 | None:
    """Collapse one nested-goto assignment diamond from typed CFG evidence."""
    false_successors: object
    replacement: object
    required_conditions: object
    true_successors: object
    required_conditions = _assignment_diamond_nested_conditions_8616(
        node,
        root_condition,
        conditions_by_src,
    )
    if required_conditions is None:
        return None
    condition_blocks = frozenset(
        condition.block_addr
        for condition in iter(required_conditions)
        if isinstance(condition.block_addr, int)
    )
    leaf_candidates = tuple(
        (block_addr, current)
        for current in builtins.iter(_iter_c_nodes_deep_8616(node))
        if isinstance(current, CAssignment)
        and isinstance(block_addr := _tagged_statement_block_addr_8616(current), int)
        and block_addr not in condition_blocks
    )
    if len(leaf_candidates) != 2:
        return None
    ordered_candidates = tuple(sorted(leaf_candidates, key=lambda candidate: candidate[0]))
    (true_target, true_assignment), (false_target, false_assignment) = ordered_candidates
    if true_target == false_target or not _same_c_expression_8616(
        true_assignment.lhs,
        false_assignment.lhs,
    ):
        return None
    true_successors = successors.get(true_target, ())
    false_successors = successors.get(false_target, ())
    if (
        len(true_successors) != 1
        or len(false_successors) != 1
        or operator.ne(true_successors[0], false_successors[0])
    ):
        return None
    root_block = root_condition.block_addr
    if not isinstance(root_block, int):
        return None
    if not _cfg_reaches_address_8616(successors, root_block, true_target):
        return None
    if not _cfg_reaches_address_8616(successors, root_block, false_target):
        return None
    leaf_assignments = (true_assignment, false_assignment)
    leaf_targets = frozenset((true_target, false_target))
    if not _assignment_diamond_scaffolding_is_safe_8616(
        node,
        condition_blocks=condition_blocks,
        leaf_assignments=leaf_assignments,
        leaf_targets=leaf_targets,
    ):
        return None
    replacement = _materialize_cfg_condition_chain_expr_8616(
        project,
        codegen,
        root_condition,
        conditions_by_block,
        successors,
        true_target,
        false_target,
        required_conditions=required_conditions,
    )
    if replacement is None:
        return None
    return _AssignmentDiamond8616(
        condition=replacement,
        true_assignment=true_assignment,
        false_assignment=false_assignment,
        true_target=true_target,
        false_target=false_target,
    )


@cython.dataclasses.dataclass()
class _SharedBodyBuilder8616:
    """Cycle-guarded builder for shared-body condition-chain predicates."""

    project: object
    codegen: object
    conditions_by_block: object
    successors: object
    body_target: cython.longlong
    consumed_conditions: object = field(default_factory=list)

    @cython.ccall
    def build_from_address(self, address: cython.longlong, visited: object) -> CExpression | bool | None:
        """Build the predicate for one CFG address inside the visited bound."""
        condition: object
        next_addrs: object
        if operator.eq(address, self.body_target):
            return True
        if address in visited or len(visited) >= 24:
            return False
        condition = self.conditions_by_block.get(address)
        if condition is not None:
            return self.build_from_condition(condition, visited | {address})
        next_addrs = self.successors.get(address, ())
        if not next_addrs:
            return False
        if len(next_addrs) != 1:
            return None
        return self.build_from_address(next_addrs[0], visited | {address})

    def build_from_condition(
        self, condition: ConditionIR, visited: object
    ) -> CExpression | bool | None:
        """Materialize one typed branch and its two outcome predicates."""
        fallthrough: object
        taken: object
        if not isinstance(condition.taken_target, int) or not isinstance(condition.fallthrough_target, int):
            return None
        if all(existing is not condition for existing in iter(self.consumed_conditions)):
            self.consumed_conditions.append(condition)
        materialized = materialize_condition_ir_expression_8616(self.project, self.codegen, condition)
        if not isinstance(materialized, CExpression):
            return None
        taken = self.build_from_address(condition.taken_target, visited)
        fallthrough = self.build_from_address(condition.fallthrough_target, visited)
        if taken is None or fallthrough is None:
            return None
        return _combine_condition_outcomes_8616(materialized, taken, fallthrough, self.codegen)


def _materialize_cfg_shared_body_condition_chain_expr_8616(
    project: object,
    codegen: object,
    root_condition: ConditionIR,
    required_conditions: object,
    conditions_by_block: object,
    successors: object,
    body_target: cython.longlong,
) -> CExpression | None:
    """Build the predicate that reaches one body before repeating the condition chain.

    A repeated CFG address is the outer control-flow backedge for this
    structured decision, so it means that the shared body is not reached by
    the current evaluation. Unknown untyped forks remain a refusal.
    """
    builder = _SharedBodyBuilder8616(
        project=project,
        codegen=codegen,
        conditions_by_block=conditions_by_block,
        successors=successors,
        body_target=body_target,
    )
    initial_visited = (
        frozenset({root_condition.block_addr})
        if isinstance(root_condition.block_addr, int)
        else frozenset()
    )
    result = builder.build_from_condition(root_condition, initial_visited)
    if not isinstance(result, CExpression):
        return None
    consumed_conditions = builder.consumed_conditions
    if any(
        all(consumed is not required for consumed in iter(consumed_conditions))
        for required in iter(required_conditions)
    ):
        return None
    _debug_condition_chain_8616(
        "shared-body-expression-built",
        conditions=tuple(
            (
                condition.src_insn,
                condition.op,
                condition.lhs,
                condition.rhs,
                condition.taken_target,
                condition.fallthrough_target,
            )
            for condition in iter(consumed_conditions)
        ),
        consumed_sources=tuple(condition.src_insn for condition in iter(consumed_conditions)),
        expression_tree=_condition_debug_tree_8616(result),
    )
    # The CFG shape is owned here; the typed DX:AX join remains Lowering-owned.
    consumed = tuple(consumed_conditions)
    lowering = lower_call_output_stack_fields_in_condition_8616(codegen, result, consumed)
    try:
        wide_lowering = lower_wide_call_return_condition_chain_8616(
            codegen,
            lowering.expression,
            consumed,
        )
    except Exception:
        if os.environ.get("INERTIA_DEBUG_CONDITION_MATERIALIZATION") == "1":
            log.exception("wide call-return condition lowering failed")
        raise
    _debug_condition_chain_8616(
        "shared-body-expression-lowered",
        expression_tree=_condition_debug_tree_8616(wide_lowering.expression),
        lowering_stats=lowering.stats,
        wide_lowering_stats=wide_lowering.stats,
    )
    wide_stats = wide_lowering.stats
    if (
        wide_stats.raw_fact_count != 1
        or wide_stats.normalized_fact_count != 1
        or wide_stats.classified_fact_count != 1
        or wide_stats.materialized_count != 1
        or wide_stats.failure_count != 0
    ):
        _debug_condition_chain_8616(
            "shared-body-wide-proof-refused",
            wide_lowering_stats=wide_stats,
        )
        return None
    if wide_lowering.consumed_call is not None:
        prune_materialized_wide_condition_call_carrier_8616(codegen, wide_lowering.consumed_call)
    return wide_lowering.expression


def _shared_body_target_8616(
    condition_and_nodes: object,
) -> int | None:
    """Return one exact CFG entry shared by every structured branch body."""
    target: object
    _condition: object
    body: object
    targets: list[cython.longlong] = []
    for _condition, body in condition_and_nodes:
        target = _first_tagged_block_addr_8616(body)
        if target is None:
            target = _first_tagged_ins_addr_8616(body)
        if target is None:
            return None
        targets.append(target)
    return targets[0] if targets and all(operator.eq(target, targets[0]) for target in iter(targets)) else None


def _return_exit_classifier_8616(
    exit_expressions: object,
) -> Callable[[int, CExpression], bool | None]:
    """Return a target classifier bound to recovered exit expressions."""

    def classify_return_exit(target: cython.longlong, candidate: CExpression) -> bool | None:
        """Classify one target against the active return candidate."""
        recovered: object
        recovered = exit_expressions.get(target)
        if recovered is None:
            return None
        return bool(_same_c_expression_8616(recovered, candidate))

    return classify_return_exit


@cython.ccall
def _prove_wide_pair_8616(project: object, codegen: object, high_value: IRValue, low_value: IRValue) -> cython.bint:
    """Require active stack-object evidence for one high/low pair."""
    high_expression = lower_ir_value_to_c_expr_8616(high_value, project, codegen)
    low_expression = lower_ir_value_to_c_expr_8616(low_value, project, codegen)
    return bool(
        proven_wide_stack_ir_pair_8616(
            high_value, low_value, high_expression, low_expression
        )
    )


@dataclasses.dataclass(frozen=True, )
class _SingleReturnProof8616:
    """Outcome of return-orientation proof: materialized expression or polarity."""

    expression: CExpression | None = None
    orientation: bool | None = None


def _single_return_proofs_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    candidate_returns: object,
    exit_expressions: object,
    conditions_by_block: object,
    successors: object,
    root_orientation: bool | None,
) -> object:
    """Collect the unique wide-chain proofs matching return candidates."""
    candidate_return: object
    classify_return_exit = _return_exit_classifier_8616(exit_expressions)
    proofs: list[tuple[ConditionIR, tuple[ConditionIR, ...], CExpression]] = []
    for candidate_return in candidate_returns:

        def classify_bound_exit_8616(target: cython.longlong, candidate: CExpression = candidate_return) -> bool | None:
            """Classify one target against the bound return candidate."""
            return classify_return_exit(target, candidate)

        wide_result = recover_wide_stack_single_body_condition_8616(
            condition,
            conditions_by_block,
            successors,
            lambda high_value, low_value: _prove_wide_pair_8616(project, codegen, high_value, low_value),
            classify_bound_exit_8616,
            required_root_outcome=root_orientation,
        )
        if wide_result.condition is not None:
            proofs.append((wide_result.condition, wide_result.consumed_conditions, candidate_return))
    return proofs


def _collect_return_exit_candidates_8616(
    project: object,
    codegen: object,
    successors: object,
    expected_return: object,
) -> tuple[dict[cython.longlong, CExpression | None], list[CExpression], tuple[CExpression, ...]]:
    """Recover per-target return expressions and unique return candidates."""
    recovered: object
    target: object
    exit_expressions: dict[cython.longlong, CExpression | None] = {}
    candidate_returns: list[CExpression] = []
    cfg_addresses = set(successors)
    cfg_addresses.update(target for targets in builtins.iter(successors.values()) for target in iter(targets))
    for target in sorted(cfg_addresses):
        recovered = recover_branch_target_return_expression_8616(
            project, codegen, target
        )
        exit_expressions[target] = recovered
        if recovered is not None and not any(
            _same_c_expression_8616(recovered, existing)
            for existing in iter(candidate_returns)
        ):
            candidate_returns.append(recovered)
    recovered_returns = tuple(candidate_returns)
    if expected_return is not None:
        candidate_returns = [
            candidate
            for candidate in iter(candidate_returns)
            if _same_c_expression_8616(candidate, expected_return)
        ]
    return exit_expressions, candidate_returns, recovered_returns


def _proven_single_return_orientation_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    structured_condition: CExpression,
    body_return: CReturn,
    expected_return: object,
    conditions_by_block: object,
    successors: object,
    materialize_return: cython.bint,
) -> _SingleReturnProof8616:
    """Prove branch orientation from recovered per-target return expressions."""
    materialized_wide: object
    root_expression: object
    root_expression = materialize_condition_ir_expression_8616(project, codegen, condition)
    root_orientation: bool | None = None
    if root_expression is not None:
        if _same_c_expression_8616(structured_condition, root_expression):
            root_orientation = True
        elif _same_c_expression_8616(
            structured_condition,
            invert_structured_condition_8616(root_expression, codegen),
        ):
            root_orientation = False

    exit_expressions, candidate_returns, recovered_returns = _collect_return_exit_candidates_8616(
        project, codegen, successors, expected_return
    )
    proofs = _single_return_proofs_8616(
        project,
        codegen,
        condition,
        candidate_returns,
        exit_expressions,
        conditions_by_block,
        successors,
        root_orientation,
    )
    _debug_condition_chain_8616(
        "single-return-wide-proof",
        exit_tokens=tuple(
            (target, _condition_structure_token_8616(expression))
            for target, expression in builtins.iter(sorted(exit_expressions.items()))
            if expression is not None
        ),
        expected_token=(
            _condition_structure_token_8616(expected_return)
            if expected_return is not None
            else None
        ),
        proof_count=len(proofs),
        root_block=condition.block_addr,
        root_orientation=root_orientation,
        root_token=(
            _condition_structure_token_8616(root_expression)
            if root_expression is not None
            else None
        ),
        structured_token=_condition_structure_token_8616(structured_condition),
    )
    if len(proofs) == 1:
        wide_condition, consumed_conditions, recovered_return = proofs[0]
        materialized_wide = materialize_condition_ir_expression_8616(
            project, codegen, wide_condition
        )
        if materialized_wide is not None:
            if materialize_return:
                if body_return.retval is None or _same_c_expression_8616(
                    body_return.retval, recovered_return
                ):
                    body_return.retval = recovered_return
                metadata_codegen = cast(_ConditionMaterializationCodegen8616, codegen)
                cfunc = cast(_ConditionMaterializationCFunction8616, metadata_codegen.cfunc)
                record_scalar_return_type_evidence_8616(
                    project, cfunc.addr, recovered_returns
                )
            lowering = lower_call_output_stack_fields_in_condition_8616(
                codegen, materialized_wide, (wide_condition,)
            )
            # The wide comparison owns every JCC it consumed; without their
            # provenance the second word comparison of an equality that
            # guards a return stays a required condition without a surface.
            bind_condition_chain_provenance_8616(lowering.expression, consumed_conditions)
            return _SingleReturnProof8616(expression=lowering.expression)
    if expected_return is None:
        return _SingleReturnProof8616()
    orientation_evidence = classify_single_branch_return_orientation_8616(
        condition,
        expected_return,
        exit_expressions,
        successors,
        _same_c_expression_8616,
        _single_branch_orientation_8616,
    )
    _debug_condition_chain_8616(
        "single-return-orientation",
        evidence=orientation_evidence,
    )
    return _SingleReturnProof8616(orientation=orientation_evidence.orientation.as_taken_polarity())


@cython.ccall
def _single_branch_early_expr_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    body: object,
    continuation: object,
    conditions_by_block: object,
    successors: object,
) -> CExpression | None:
    """Try goto-polarity and local-region proofs before orientation analysis."""
    early: object
    artifact = None
    if continuation is not None:
        metadata = cast(_ConditionMaterializationCodegen8616, codegen)
        function = cast(_ConditionMaterializationCFunction8616, metadata.cfunc)
        artifact = registered_function_ssa_artifact_8616(project, function.addr).artifact
    early = _single_branch_goto_polarity_expr_8616(
        project, codegen, condition, body, artifact, continuation, successors
    )
    if early is not None:
        return early
    return _single_branch_region_expr_8616(
        project, codegen, condition, body, artifact, continuation,
        conditions_by_block, successors,
    )


@cython.ccall
def _single_branch_goto_polarity_expr_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    body: object,
    artifact: SSAFunctionArtifact | None,
    continuation: int | None,
    successors: object,
) -> CExpression | None:
    """Materialize the branch when a conditional-goto polarity is proven."""
    goto_polarity: object
    replacement: object
    goto_polarity = conditional_goto_polarity_8616(body, artifact, condition, continuation, successors)
    if goto_polarity is None:
        return None
    replacement = materialize_condition_ir_expression_8616(project, codegen, condition)
    if replacement is None:
        return None
    return replacement if goto_polarity else invert_structured_condition_8616(replacement, codegen)


@cython.ccall
def _single_branch_region_expr_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    body: object,
    artifact: SSAFunctionArtifact | None,
    continuation: object,
    conditions_by_block: object,
    successors: object,
) -> CExpression | None:
    """Materialize the branch when a local condition region is proven."""
    body_target: object
    region: object
    replacement: object
    body_target = first_statement_block_8616(body)
    if continuation is None or body_target is None:
        return None
    region = prove_local_condition_region_8616(
        condition, body_target, continuation, conditions_by_block, successors, artifact,
    )
    if region is None:
        return None
    replacement = _materialize_cfg_condition_chain_expr_8616(
        project, codegen, condition, conditions_by_block, successors,
        region.body_target, region.continuation, required_conditions=region.conditions,
    )
    if replacement is None:
        return None
    record_condition_replay_fact_8616(codegen, condition, region.body_target, region.continuation)
    return replacement


@cython.ccall
def _single_branch_body_chain_expr_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    body: object,
    orientation: cython.bint,
    body_orientation: bool | None,
    false_target: int | None,
    conditions_by_block: object,
    successors: object,
    *,
    structured_condition: CExpression,
    continuation: int | None,
) -> tuple[CExpression | None, int | None, object]:
    """Extend the true-target chain through the structured body on match.

    Behind a compound guard the root's other edge is not the node's false
    side: further guards there may still reach the body, so a chain that
    stopped at that edge proves the root alone. Such a chain is asked again
    with the node's continuation as the false side; without a proven wider
    chain nothing is returned and the caller keeps the structured guard.
    """
    body_target: object
    replacement: object
    wider: object
    if body_orientation != orientation or not isinstance(false_target, int):
        return None, None, false_target
    for body_target in (
        _first_tagged_ins_addr_8616(body),
        _first_tagged_block_addr_8616(body),
    ):
        if (
            body_target is None
            or operator.eq(body_target, condition.block_addr)
            or operator.ne(_single_branch_orientation_8616(
                condition,
                body_target,
                successors,
            ), orientation)
        ):
            continue
        replacement = _materialize_cfg_condition_chain_expr_8616(
            project,
            codegen,
            condition,
            conditions_by_block,
            successors,
            body_target,
            false_target,
        )
        if replacement is None:
            continue
        if not (
            _compound_boolean_guard_8616(structured_condition)
            and _root_only_chain_8616(replacement, condition)
        ):
            return replacement, body_target, false_target
        wider = (
            _materialize_cfg_condition_chain_expr_8616(
                project,
                codegen,
                condition,
                conditions_by_block,
                successors,
                body_target,
                continuation,
            )
            if isinstance(continuation, int)
            else None
        )
        return wider, body_target, continuation
    return None, None, false_target


@cython.ccall
def _strict_sim_type_identity_8616(lhs: object, rhs: object) -> cython.bint:
    """Compare SimType width and signedness across the dynamic angr boundary."""
    left_size: object
    if lhs is rhs:
        return True
    if not isinstance(lhs, SimType) or not isinstance(rhs, SimType) or type(lhs) is not type(rhs):
        return False
    try:
        left_size, right_size = lhs.size, rhs.size
    except ValueError:
        # angr cannot resolve architecture-dependent C widths before binding.
        return False
    return left_size is not None and operator.eq(left_size, right_size) and lhs == rhs


@cython.ccall
def _strict_guard_variable_identity_8616(lhs: CVariable, rhs: CVariable) -> cython.bint:
    """Require one captured value identity, not a physical-register spelling."""
    if not _strict_sim_type_identity_8616(lhs.variable_type, rhs.variable_type):
        return False
    lvar = lhs.variable
    rvar = rhs.variable
    if type(lvar) is not type(rvar):
        return False
    # ``unified_variable`` is angr's dynamic codegen boundary; differing
    # unification views cannot prove one captured definition.
    if lhs.unified_variable is not rhs.unified_variable:
        return False
    if lvar is rvar:
        return True
    if isinstance(lvar, SimRegisterVariable):
        rhs_register = cast(SimRegisterVariable, rvar)
        return bool(
            operator.eq(lvar.reg, rhs_register.reg)
            and operator.eq(lvar.size, rhs_register.size)
            and operator.eq(lvar.region, rhs_register.region)
            and lvar.ident is not None
            and operator.eq(lvar.ident, rhs_register.ident)
        )
    if isinstance(lvar, SimStackVariable):
        rhs_stack = cast(SimStackVariable, rvar)
        return bool(
            operator.eq(lvar.offset, rhs_stack.offset) and operator.eq(lvar.size, rhs_stack.size)
            and operator.eq(lvar.base, rhs_stack.base) and operator.eq(lvar.region, rhs_stack.region)
            and lvar.ident is not None and operator.eq(lvar.ident, rhs_stack.ident)
        )
    if isinstance(lvar, SimMemoryVariable):
        rhs_memory = cast(SimMemoryVariable, rvar)
        return bool(
            operator.eq(lvar.addr, rhs_memory.addr) and operator.eq(lvar.size, rhs_memory.size)
            and operator.eq(lvar.region, rhs_memory.region)
            and lvar.ident is not None and operator.eq(lvar.ident, rhs_memory.ident)
        )
    return False


@cython.ccall
def _strict_guard_expression_identity_8616(lhs: object, rhs: object) -> cython.bint:
    """Compare guard expressions with exact capture, cast and width identity."""
    if type(lhs) is not type(rhs):
        return False
    if isinstance(lhs, CTypeCast):
        rhs_cast = cast(CTypeCast, rhs)
        return (
            _strict_sim_type_identity_8616(lhs.src_type, rhs_cast.src_type)
            and _strict_sim_type_identity_8616(lhs.dst_type, rhs_cast.dst_type)
            and _strict_guard_expression_identity_8616(lhs.expr, rhs_cast.expr)
        )
    if isinstance(lhs, CUnaryOp):
        rhs_unary = cast(CUnaryOp, rhs)
        return operator.eq(lhs.op, rhs_unary.op) and _strict_guard_expression_identity_8616(
            lhs.operand, rhs_unary.operand
        )
    if isinstance(lhs, CBinaryOp):
        rhs_binary = cast(CBinaryOp, rhs)
        return (
            operator.eq(lhs.op, rhs_binary.op)
            and _strict_guard_expression_identity_8616(lhs.lhs, rhs_binary.lhs)
            and _strict_guard_expression_identity_8616(lhs.rhs, rhs_binary.rhs)
        )
    if isinstance(lhs, CITE):
        rhs_ite = cast(CITE, rhs)
        return (
            _strict_guard_expression_identity_8616(lhs.cond, rhs_ite.cond)
            and _strict_guard_expression_identity_8616(lhs.iftrue, rhs_ite.iftrue)
            and _strict_guard_expression_identity_8616(lhs.iffalse, rhs_ite.iffalse)
        )
    if isinstance(lhs, CIndexedVariable):
        rhs_indexed = cast(CIndexedVariable, rhs)
        return _strict_guard_expression_identity_8616(
            lhs.variable, rhs_indexed.variable
        ) and _strict_guard_expression_identity_8616(lhs.index, rhs_indexed.index)
    if isinstance(lhs, CVariable):
        return _strict_guard_variable_identity_8616(lhs, cast(CVariable, rhs))
    if isinstance(lhs, CConstant):
        rhs_constant = cast(CConstant, rhs)
        return operator.eq(lhs.value, rhs_constant.value) and _strict_sim_type_identity_8616(
            lhs.type, rhs_constant.type
        )
    # Distinct calls/dirty nodes can read different state despite equal syntax.
    return lhs is rhs


@cython.ccall
def _shared_guard_identity_orientation_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    structured_condition: CExpression,
    body: object,
    conditions_by_block: object,
    successors: object,
) -> bool | None:
    """Orient one branch from strict guard identity and corroborated edges.

    The normalized structured guard must carry the typed fact's exact captured
    value identity (or its inversion), its owner tag must match the condition
    source, the body's provenance must corroborate the claimed edge, and the
    opposite continuation must exist. Any missing or contradictory evidence
    yields ``None``: this certificate only adds orientation proof and never
    vetoes evidence from other domains, since body tags can be stale. Guard
    identity alone never claims exclusive ownership of a shared return target.
    """
    root_expression: object
    taken = condition.taken_target
    fallthrough = condition.fallthrough_target
    if (
        not isinstance(taken, int)
        or not isinstance(fallthrough, int)
        or taken == fallthrough
    ):
        return None
    # Deferred import: boolean_condition_ites already imports this module's
    # inverter, so a module-level import would be circular.
    from .boolean_condition_ites import _normalize_boolean_ite_8616

    normalized, _disposition = _normalize_boolean_ite_8616(
        structured_condition, codegen
    )
    owner_addr = _direct_tagged_ins_addr_8616(normalized)
    if not isinstance(owner_addr, int) or operator.ne(owner_addr, condition.src_insn):
        return None
    root_expression = materialize_condition_ir_expression_8616(
        project, codegen, condition
    )
    if root_expression is None:
        return None
    if _strict_guard_expression_identity_8616(normalized, root_expression):
        claimed = True
    elif _strict_guard_expression_identity_8616(
        normalized, invert_structured_condition_8616(root_expression, codegen)
    ):
        claimed = False
    else:
        return None
    true_target = taken if claimed else fallthrough
    false_target = fallthrough if claimed else taken
    body_targets = {
        target
        for target in iter((
            _first_tagged_ins_addr_8616(body),
            _first_tagged_block_addr_8616(body),
        ))
        if target is not None
    }
    if (
        not body_targets
        or true_target not in body_targets
        or false_target in body_targets
        or (
            false_target not in successors
            and false_target not in conditions_by_block
        )
    ):
        return None
    return claimed


@cython.ccall
def _materialize_cfg_single_branch_expr_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    structured_condition: CExpression,
    body: object,
    conditions_by_block: object,
    successors: object,
    *,
    materialize_return: cython.bint = True,
    continuation: int | None = None,
) -> CExpression | None:
    """Orient one no-else branch from typed targets and exclusive CFG reachability."""
    body_return: object
    chained_target: object
    early: object
    expected_return: object
    guard_orientation: object
    orientation: object
    proven_return_orientation: object
    replacement: object
    early = _single_branch_early_expr_8616(
        project, codegen, condition, body, continuation,
        conditions_by_block, successors,
    )
    if early is not None:
        return early
    proven_return_orientation = None
    body_return = sole_return_statement_8616(body)
    expected_return = sole_return_expression_8616(body)
    if body_return is not None and (expected_return is not None or body_return.retval is None):
        proof = _proven_single_return_orientation_8616(
            project,
            codegen,
            condition,
            structured_condition,
            body_return,
            expected_return,
            conditions_by_block,
            successors,
            materialize_return,
        )
        if proof.expression is not None:
            return proof.expression
        proven_return_orientation = proof.orientation
    body_orientation = _single_branch_body_orientation_8616(
        condition,
        body,
        successors,
    )
    orientation = (
        proven_return_orientation
        if proven_return_orientation is not None
        else body_orientation
    )
    guard_orientation = _shared_guard_identity_orientation_8616(
        project,
        codegen,
        condition,
        structured_condition,
        body,
        conditions_by_block,
        successors,
    )
    if guard_orientation is not None and orientation is not None and operator.ne(orientation, guard_orientation):
        return None
    orientation = guard_orientation if guard_orientation is not None else orientation
    if orientation is None:
        return None
    true_target = condition.taken_target if orientation else condition.fallthrough_target
    false_target = condition.fallthrough_target if orientation else condition.taken_target
    replacement, chained_target, false_target = _single_branch_body_chain_expr_8616(
        project,
        codegen,
        condition,
        body,
        orientation,
        body_orientation,
        false_target,
        conditions_by_block,
        successors,
        structured_condition=structured_condition,
        continuation=continuation,
    )
    if chained_target is not None:
        true_target = chained_target
    if replacement is None:
        replacement = _single_branch_fallback_expr_8616(
            project, codegen, condition, structured_condition, orientation
        )
        if replacement is None:
            return None
    if isinstance(true_target, int) and isinstance(false_target, int):
        record_condition_replay_fact_8616(codegen, condition, true_target, false_target)
    return replacement


@cython.ccall
def _compound_boolean_guard_8616(structured_condition: CExpression) -> cython.bint:
    """Return whether one structured guard joins several guards with a boolean operator."""
    node: object
    for node in builtins.iter(_iter_c_nodes_deep_8616(structured_condition)):
        if isinstance(node, CBinaryOp) and node.op in {"LogicalAnd", "LogicalOr"}:
            return True
    return False


@cython.ccall
def _root_only_chain_8616(expression: CExpression, condition: ConditionIR) -> cython.bint:
    """Return whether one built chain predicate proves its root guard alone.

    Only a chain that carries provenance is judged: a wide pair lowers through
    its own owner and binds none, so it is never read as root-only here.
    """
    provenance = condition_chain_provenance_8616(expression)
    return provenance is not None and tuple(provenance.jcc_addrs) == (condition.src_insn,)


def _single_branch_fallback_expr_8616(
    project: object,
    codegen: object,
    condition: ConditionIR,
    structured_condition: CExpression,
    orientation: cython.bint,
) -> CExpression | None:
    """Materialize the lone root guard when no body chain was proven."""
    materialized: object
    # Root-edge orientation does not prove every guard in a compound body.
    if _compound_boolean_guard_8616(structured_condition):
        return None
    materialized = materialize_condition_ir_expression_8616(
        project,
        codegen,
        condition,
    )
    if materialized is None:
        return None
    oriented = (
        materialized
        if orientation
        else invert_structured_condition_8616(materialized, codegen)
    )
    return lower_call_output_stack_fields_in_condition_8616(
        codegen,
        oriented,
        (condition,),
    ).expression


@cython.ccall
def _single_branch_orientation_8616(
    condition: ConditionIR,
    body_target: cython.longlong,
    successors: object,
) -> bool | None:
    """Return whether the taken side uniquely owns one structured body."""
    direct_orientation = classify_direct_or_one_hop_target_orientation_8616(
        condition,
        body_target,
        successors,
    )
    if isinstance(direct_orientation, bool):
        return direct_orientation
    if not isinstance(condition.taken_target, int) or not isinstance(condition.fallthrough_target, int):
        return None
    taken_reaches = _cfg_reaches_address_8616(
        successors,
        condition.taken_target,
        body_target,
        stop_at=condition.block_addr,
    )
    fallthrough_reaches = _cfg_reaches_address_8616(
        successors,
        condition.fallthrough_target,
        body_target,
        stop_at=condition.block_addr,
    )
    if taken_reaches == fallthrough_reaches:
        return None
    return taken_reaches


@cython.ccall
def _single_branch_body_orientation_8616(
    condition: ConditionIR,
    body: object,
    successors: object,
) -> bool | None:
    """Resolve body ownership; loop-jump origins cannot prove their destinations."""
    broad_target: object
    exact_target: object
    orientation: object
    terminal = body
    while isinstance(terminal, CStatements) and len(terminal.statements) == 1:
        terminal = terminal.statements[0]
    if isinstance(terminal, (CBreak, CContinue)):
        # Their tags identify source instructions, not loop exit/header targets.
        return None
    exact_target = _first_tagged_ins_addr_8616(body)
    if exact_target is not None:
        orientation = _single_branch_orientation_8616(condition, exact_target, successors)
        if orientation is not None:
            return orientation
    broad_target = _first_tagged_block_addr_8616(body)
    if broad_target is None or operator.eq(broad_target, exact_target):
        return None
    return _single_branch_orientation_8616(condition, broad_target, successors)


def _select_single_branch_condition_8616(
    preferred: object,
    conditions: object,
    body: object,
    successors: object,
) -> ConditionIR | None:
    """Preserve a tagged owner, or infer one from exclusive CFG body ownership."""
    if preferred is not None:
        return preferred
    owners = tuple(
        condition
        for condition in iter(conditions)
        if _single_branch_body_orientation_8616(condition, body, successors) is not None
    )
    return owners[0] if len(owners) == 1 else None


def _wide_condition_chain_cfg_connected_8616(
    chain: object,
    successors: object,
) -> cython.bint:
    """Return whether each typed wide-condition stage reaches the next stage."""

    def reaches_next(condition: ConditionIR, target_block: cython.longlong) -> cython.bint:
        """Check both explicit condition outcomes for bounded CFG reachability."""
        return any(
            _cfg_reaches_address_8616(successors, start, target_block)
            for start in iter((condition.taken_target, condition.fallthrough_target))
            if isinstance(start, int)
        )

    root, high_ge, low_le = chain
    return (
        isinstance(high_ge.block_addr, int)
        and isinstance(low_le.block_addr, int)
        and reaches_next(root, high_ge.block_addr)
        and reaches_next(high_ge, low_le.block_addr)
    )


@cython.dataclasses.dataclass()
class _WideReturnPairDelta8616:
    """Stat deltas and pair replacement for one condition-and-node entry."""

    raw: cython.longlong = 0
    normalized: cython.longlong = 0
    classified: cython.longlong = 0
    materialized: cython.longlong = 0
    failure: cython.longlong = 0
    changed: cython.bint = False
    pair: object = None


def _lower_wide_call_return_pair_8616(
    codegen: object,
    node: CIfElse,
    expression: CExpression,
    body: CStatement | None,
    targeted: object,
    conditions_by_src: object,
    successors: object,
    pending_execution_frames: object,
) -> tuple[_WideReturnPairDelta8616, WideCallReturnGuardCollapseStats8616]:
    """Lower one branch expression through its wide call-return chain."""
    chain: object
    frame_kind: object
    key: object
    root_condition: object
    delta = _WideReturnPairDelta8616(pair=(expression, body))
    collapse_stats = WideCallReturnGuardCollapseStats8616()
    tags = _copied_condition_tags_8616(expression)
    if tags.get("inertia_structuring_wide_call_return_condition_materialized_8616") is True:
        return delta, collapse_stats
    key = condition_key_from_tags_8616(expression)
    root_condition = conditions_by_src.get(key[0]) if key is not None else None
    if (
        root_condition is None
        or key is None
        or operator.ne(root_condition.block_addr, key[1])
    ):
        return delta, collapse_stats
    chain = select_wide_call_return_condition_chain_8616(root_condition, targeted)
    if chain is None or not _wide_condition_chain_cfg_connected_8616(chain, successors):
        return delta, collapse_stats
    delta.raw += 1
    lowering = lower_wide_call_return_condition_chain_8616(
        codegen,
        expression,
        chain,
    )
    delta.normalized += lowering.stats.normalized_fact_count
    delta.classified += lowering.stats.classified_fact_count
    if lowering.stats.materialized_count != 1:
        delta.failure += 1
        return delta, collapse_stats
    replacement = lowering.expression
    guard_collapse = collapse_wide_call_return_guard_chain_8616(
        node,
        chain,
        _direct_tagged_ins_addr_8616,
        _same_c_expression_8616,
    )
    collapse_stats = collapse_stats.merged(guard_collapse.stats)
    _debug_condition_chain_8616(
        "wide-call-return-guard-collapse",
        chain_sources=tuple(condition.src_insn for condition in iter(chain)),
        reason=guard_collapse.reason,
        stats=guard_collapse.stats,
        status=guard_collapse.status,
    )
    if guard_collapse.status is WideCallReturnGuardCollapseStatus8616.REFUSED:
        delta.failure += 1
        return delta, collapse_stats
    replacement.tags = {**_copied_condition_tags_8616(replacement), **tags}
    replacement.tags["inertia_structuring_condition_cfg_materialized_8616"] = True
    replacement.tags["inertia_structuring_wide_call_return_condition_materialized_8616"] = True
    delta.pair = (replacement, body)
    delta.changed = True
    delta.materialized += 1
    if lowering.consumed_call is not None:
        prune_materialized_wide_condition_call_carrier_8616(
            codegen,
            lowering.consumed_call,
        )
        if lowering.consumed_callsite is not None:
            frame_kind = callsite_machine_frame_kind_8616(
                lowering.consumed_callsite
            )
            if frame_kind is not None:
                pending_execution_frames.append(
                    (
                        lowering.consumed_call,
                        lowering.consumed_callsite.callsite_addr,
                        frame_kind.return_frame_width,
                    )
                )
    prune_materialized_call_output_stack_carriers_8616(codegen)
    return delta, collapse_stats


@cython.ccall
def _materialize_existing_wide_call_return_conditions_8616(
    codegen: object,
    targeted: object,
    conditions_by_src: object,
    successors: object,
) -> tuple[cython.bint, StructuringConditionChainStats8616]:
    """Lower already-structured split DX:AX predicates from typed IR and CFG."""
    body: object
    call: object
    callsite_addr: object
    expression: object
    node: object
    return_frame_width: object
    metadata_codegen = cast(_ConditionMaterializationCodegen8616, codegen)
    try:
        root = cast(_ConditionMaterializationCFunction8616, metadata_codegen.cfunc).statements
    except AttributeError:
        return False, StructuringConditionChainStats8616()
    raw_count = 0
    normalized_count = 0
    classified_count = 0
    materialized_count = 0
    failure_count = 0
    guard_collapse_stats = WideCallReturnGuardCollapseStats8616()
    execution_frame_stats = CallExecutionFrameCarrierStats8616()
    pending_execution_frames: list[tuple[CFunctionCall, cython.longlong, cython.longlong]] = []
    changed = False
    for node in _iter_c_nodes_deep_8616(root):
        if not isinstance(node, CIfElse):
            continue
        replacement_pairs: list[tuple[CExpression, CStatement | None]] = []
        pair_changed = False
        for expression, body in tuple(node.condition_and_nodes):
            delta, collapse_stats = _lower_wide_call_return_pair_8616(
                codegen,
                node,
                expression,
                body,
                targeted,
                conditions_by_src,
                successors,
                pending_execution_frames,
            )
            guard_collapse_stats = guard_collapse_stats.merged(collapse_stats)
            raw_count += delta.raw
            normalized_count += delta.normalized
            classified_count += delta.classified
            materialized_count += delta.materialized
            failure_count += delta.failure
            pair_changed |= delta.changed
            changed |= delta.changed
            replacement_pairs.append(
                cast(tuple[CExpression, CStatement | None], delta.pair)
            )
        if pair_changed:
            node.condition_and_nodes = replacement_pairs
    seen_frame_calls: set[cython.longlong] = set()
    for call, callsite_addr, return_frame_width in pending_execution_frames:
        if id(call) in seen_frame_calls:
            continue
        seen_frame_calls.add(id(call))
        frame_result = prune_consumed_call_execution_frame_carriers_8616(
            codegen,
            call,
            callsite_addr=callsite_addr,
            return_frame_width=return_frame_width,
        )
        execution_frame_stats = execution_frame_stats.merged(frame_result.stats)
        changed |= frame_result.stats.materialized_count > 0
    metadata_codegen._inertia_wide_call_return_guard_collapse_stats_8616 = (
        guard_collapse_stats
    )
    metadata_codegen._inertia_call_execution_frame_carrier_stats_8616 = (
        execution_frame_stats
    )
    stats = StructuringConditionChainStats8616(
        raw_fact_count=raw_count,
        normalized_fact_count=normalized_count,
        classified_fact_count=classified_count,
        materialized_count=materialized_count,
        failure_count=failure_count,
    )
    return changed, stats


@cython.dataclasses.dataclass()
class _SingleArm8616:
    """Per-node state while materializing a single-arm structured branch."""

    node: CIfElse
    condition: CExpression
    body: object
    node_ins_addr: int | None
    condition_ins_addr: int | None
    condition_fact: ConditionIR | None = None
    node_fact: ConditionIR | None = None
    root_fact: ConditionIR | None = None
    node_owner_overrode_condition_origin: cython.bint = False
    composite_root_selected: cython.bint = False
    semantic_owner_proven: cython.bint = False
    tags: object = field(default_factory=dict)


@dataclasses.dataclass(frozen=True, )
class _ArmReplacement8616:
    """One materialized arm replacement, or a logged refusal."""

    replacement: CExpression | None
    marker: str = ""
    prune_call_output_carriers: cython.bint = True
    refused: cython.bint = False


@cython.dataclasses.dataclass()
class _ConditionChainRun8616:
    """Shared evidence and counters for one condition-chain pass."""

    project: object
    codegen: object
    metadata_codegen: _ConditionMaterializationCodegen8616
    cfunc: _ConditionMaterializationCFunction8616
    targeted: object
    successors: object
    conditions_by_src: dict[cython.longlong, ConditionIR]
    conditions_by_block: dict[cython.longlong, ConditionIR]
    condition_blocks: object
    tag_session: StructuredSubtreeEntryTagQuerySession8616
    local_continuations: object
    typed_surface_ids_by_key: object
    raw_count: cython.longlong = 0
    classified_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    preserved_side_effect_count: cython.longlong = 0
    changed: cython.bint = False

    def process_node_8616(self, node: CIfElse) -> None:
        """Dispatch one structured branch to its materialization arm."""
        call_effects = tuple(
            classify_condition_call_effects_8616(condition)
            for condition, _body in iter(node.condition_and_nodes)
        )
        semantic_call_count = sum(
            evidence.semantic_call_count for evidence in iter(call_effects)
        )
        if semantic_call_count:
            self._semantic_call_arm_8616(node, semantic_call_count)
            return
        if len(node.condition_and_nodes) != 1:
            self._multi_arm_node_8616(node)
            return
        self._single_arm_node_8616(node)

    @cython.ccall
    def _semantic_call_arm_8616(self, node: CIfElse, semantic_call_count: cython.longlong) -> None:
        """Preserve a guard containing semantic calls as already materialized."""
        key: object
        semantic_root_fact: object
        self.raw_count += semantic_call_count
        self.classified_count += semantic_call_count
        self.materialized_count += semantic_call_count
        self.preserved_side_effect_count += semantic_call_count
        replay_evidence = None
        # Stamp every arm of a preserved call-condition ladder: else-if chains
        # arrive as ONE CIfElse with several condition_and_nodes pairs, and the
        # one-arm stamping below covered only single-arm nodes.
        for semantic_condition, _semantic_body in builtins.iter(tuple(node.condition_and_nodes)):
            arm_key = condition_key_from_tags_8616(semantic_condition)
            arm_fact = self.conditions_by_src.get(arm_key[0]) if arm_key is not None else None
            stamped_arm_fact = _semantic_arm_stamp_fact_8616(
                semantic_condition, arm_key, arm_fact, self.conditions_by_src,
            )
            if stamped_arm_fact is not None:
                arm_tags = copy_structured_tags_8616(getattr(semantic_condition, "tags", None))
                if isinstance(arm_tags, dict):
                    arm_tags["ins_addr"] = stamped_arm_fact.src_insn
                    arm_tags["vex_block_addr"] = stamped_arm_fact.block_addr
                    arm_tags["inertia_structuring_condition_cfg_materialized_8616"] = True
                    semantic_condition.tags = arm_tags
        if len(node.condition_and_nodes) == 1:
            semantic_condition, semantic_body = node.condition_and_nodes[0]
            key = condition_key_from_tags_8616(semantic_condition)
            semantic_root_fact = self.conditions_by_src.get(key[0]) if key is not None else None
            if (
                semantic_root_fact is not None
                and isinstance(semantic_root_fact.taken_target, int)
                and isinstance(semantic_root_fact.fallthrough_target, int)
                and operator.eq(key, (semantic_root_fact.src_insn, semantic_root_fact.block_addr))
                and node.else_node is not None
            ):
                replay_evidence = classify_cfg_binary_arm_orientation_8616(
                    semantic_root_fact,
                    _tagged_block_addrs_8616(semantic_body, self.tag_session),
                    _tagged_block_addrs_8616(node.else_node, self.tag_session),
                    self.successors,
                )
                if replay_evidence.is_complementary:
                    true_polarity = replay_evidence.true_polarity
                    record_condition_replay_fact_8616(
                        self.codegen,
                        semantic_root_fact,
                        semantic_root_fact.taken_target
                        if true_polarity
                        else semantic_root_fact.fallthrough_target,
                        semantic_root_fact.fallthrough_target
                        if true_polarity
                        else semantic_root_fact.taken_target,
                    )
            stamped_fact = _semantic_arm_stamp_fact_8616(
                semantic_condition, key, semantic_root_fact, self.conditions_by_src,
            )
            if stamped_fact is not None:
                # The preserved condition IS the materialized surface for this
                # jcc: stamp the cfg-materialized marker so the evidence-closure
                # classifier counts the key (it demands the marker plus the
                # exact ins/block tags the stamp carries).
                tags = copy_structured_tags_8616(getattr(semantic_condition, "tags", None))
                if isinstance(tags, dict):
                    tags["ins_addr"] = stamped_fact.src_insn
                    tags["vex_block_addr"] = stamped_fact.block_addr
                    tags["inertia_structuring_condition_cfg_materialized_8616"] = True
                    semantic_condition.tags = tags
        _debug_condition_chain_8616(
            "semantic-call-condition-preserved",
            replay_evidence=replay_evidence,
            replay_facts=condition_replay_facts_8616(self.codegen),
            semantic_call_count=semantic_call_count,
        )

    def _multi_arm_node_8616(self, node: CIfElse) -> None:
        """Materialize or refuse one multi-arm condition ladder."""
        root_source_fact: object
        condition_and_nodes = tuple(node.condition_and_nodes)
        if is_materialized_multi_arm_return_chain_8616(
            cast(tuple[tuple[CExpression, object], ...], condition_and_nodes),
            node.else_node,
        ):
            self.raw_count += len(condition_and_nodes)
            self.classified_count += len(condition_and_nodes)
            self.materialized_count += len(condition_and_nodes)
            return
        keys = tuple(condition_key_from_tags_8616(condition) for condition, _body in iter(condition_and_nodes))
        source_facts = tuple(
            self.conditions_by_src.get(key[0]) if key is not None else None
            for key in iter(keys)
        )
        # These subtree inventories serve only the diagnostic record. Avoid
        # constructing them when its logger would immediately discard them.
        if os.environ.get("INERTIA_DEBUG_CONDITION_MATERIALIZATION") == "1":
            _debug_condition_chain_8616(
                "multi-arm-candidate",
                arm_count=len(condition_and_nodes),
                arm_condition_addrs=keys,
                arm_body_addrs=tuple(
                    _first_tagged_ins_addr_8616(arm_body)
                    for _condition, arm_body in iter(condition_and_nodes)
                ),
                arm_body_types=tuple(
                    tuple(type(child).__name__ for child in builtins.iter(_iter_c_nodes_deep_8616(arm_body)))
                    for _condition, arm_body in iter(condition_and_nodes)
                ),
                else_body_addr=_first_tagged_ins_addr_8616(node.else_node),
                else_body_types=tuple(
                    type(child).__name__
                    for child in builtins.iter(_iter_c_nodes_deep_8616(node.else_node))
                ),
            )
        if not any(fact is not None for fact in iter(source_facts)):
            return
        exact_facts = tuple(
            fact
            if fact is not None
            and key is not None
            and operator.eq(fact.src_insn, key[0])
            and operator.eq(fact.block_addr, key[1])
            else None
            for key, fact in builtins.iter(zip(keys, source_facts, strict=True))
        )
        candidate_raw_count = (
            len(condition_and_nodes) if node.else_node is not None else 1
        )
        duplicate_origins = all(key is not None for key in iter(keys)) and len(
            set(keys)
        ) < len(keys)
        root_source_fact = source_facts[0] if source_facts else None
        node_ins_addr = _direct_tagged_ins_addr_8616(node)
        if (
            duplicate_origins
            and root_source_fact is not None
            and self.successors
            and _structured_node_owns_condition_fact_8616(
                node_ins_addr,
                root_source_fact,
                self.successors,
                self.condition_blocks,
            )
        ):
            self._multi_arm_duplicate_owners_8616(
                node, condition_and_nodes, root_source_fact
            )
            return
        if not self.successors or any(fact is None for fact in iter(exact_facts)):
            self.raw_count += candidate_raw_count
            _debug_condition_chain_8616(
                "multi-arm-proof-refused",
                else_present=node.else_node is not None,
                exact_fact_count=sum(fact is not None for fact in iter(exact_facts)),
                successor_count=len(self.successors),
            )
            self.failure_count += 1
            return
        proven_facts = cast(tuple[ConditionIR, ...], exact_facts)
        multi_arm_root_fact = proven_facts[0]
        if not _structured_node_owns_condition_fact_8616(
            node_ins_addr,
            multi_arm_root_fact,
            self.successors,
            self.condition_blocks,
        ):
            _debug_condition_chain_8616(
                "multi-arm-owner-mismatch",
                fact_block=multi_arm_root_fact.block_addr,
                fact_src=multi_arm_root_fact.src_insn,
                node_ins_addr=node_ins_addr,
            )
            self.raw_count += candidate_raw_count
            self.failure_count += 1
            return
        if node.else_node is not None:
            if self._multi_arm_exact_else_8616(node, proven_facts, condition_and_nodes):
                return
            self._multi_arm_wide_return_8616(node, proven_facts, condition_and_nodes)
            return
        self._multi_arm_shared_body_8616(
            node, proven_facts, multi_arm_root_fact, condition_and_nodes
        )

    def _multi_arm_duplicate_owners_8616(
        self,
        node: CIfElse,
        condition_and_nodes: object,
        root_source_fact: ConditionIR,
    ) -> None:
        """Materialize a duplicate-origin ladder when ownership selects arms."""
        _body: object
        _replacement_body: object
        after: object
        before: object
        ownership = select_multi_arm_condition_owners_8616(
            tuple(
                _first_tagged_ins_addr_8616(body)
                for _condition, body in iter(condition_and_nodes)
            ),
            self.targeted,
            root=root_source_fact,
            successors=self.successors,
        )
        if not ownership.selected:
            return
        owned_arms = materialize_multi_arm_condition_owners_8616(
            condition_and_nodes,
            ownership,
            lambda fact: materialize_condition_ir_expression_8616(
                self.project,
                self.codegen,
                fact,
            ),
        )
        self.raw_count += owned_arms.raw_fact_count
        self.classified_count += owned_arms.classified_fact_count
        self.materialized_count += owned_arms.materialized_count
        self.failure_count += owned_arms.failure_count
        if owned_arms.materialized_count:
            for (before, _body), (after, _replacement_body) in zip(
                condition_and_nodes,
                owned_arms.condition_and_nodes,
                strict=True,
            ):
                record_condition_precision_evidence_8616(
                    self.project,
                    self.codegen,
                    before,
                    after,
                )
            node.condition_and_nodes = list(
                owned_arms.condition_and_nodes
            )
            self.tag_session.record_mutation()
            self.changed = True
            _debug_condition_chain_8616(
                "multi-arm-owner-materialized",
                arm_count=owned_arms.materialized_count,
                fact_sources=tuple(
                    fact.src_insn for fact in iter(ownership.facts)
                ),
            )
        else:
            _debug_condition_chain_8616(
                "multi-arm-owner-materialization-refused",
                fact_sources=tuple(
                    fact.src_insn for fact in iter(ownership.facts)
                ),
            )

    def _multi_arm_exact_else_8616(
        self,
        node: CIfElse,
        proven_facts: object,
        condition_and_nodes: object,
    ) -> cython.bint:
        """Materialize an exact-owned else ladder; False falls through."""
        fallthrough_target: object
        taken_target: object
        _: object
        _body: object
        after: object
        before: object
        fact: object
        taken: object
        artifact = registered_function_ssa_artifact_8616(self.project, self.cfunc.addr).artifact
        exact_ownership = select_exact_multi_arm_condition_owners_8616(
            tuple(first_statement_block_8616(body) for _condition, body in iter(condition_and_nodes)),
            proven_facts, else_target=ladder_else_entry_8616(
                node.else_node,
                by_source=self.conditions_by_src,
                by_block=self.conditions_by_block,
                successors=self.successors,
            ),
            successors=self.successors,
            artifact=artifact,
        )
        if not exact_ownership.selected:
            # Cloned shared-epilogue returns collapse every statement target;
            # prove ownership from CFG continuations plus native return leaves.
            exact_ownership = select_scalar_return_arm_owners_8616(
                tuple(body for _condition, body in iter(condition_and_nodes)),
                node.else_node,
                proven_facts,
                successors=self.successors,
                artifact=artifact,
                recover_return=lambda target: recover_branch_target_return_expression_8616(
                    self.project, self.codegen, target
                ),
            )
        if not exact_ownership.selected:
            return False
        owned = materialize_multi_arm_condition_owners_8616(
            condition_and_nodes, exact_ownership,
            lambda fact: materialize_condition_ir_expression_8616(self.project, self.codegen, fact),
            invert=lambda expression: invert_structured_condition_8616(expression, self.codegen),
        )
        self.raw_count += owned.raw_fact_count
        self.classified_count += owned.classified_fact_count
        self.materialized_count += owned.materialized_count
        self.failure_count += owned.failure_count
        if owned.materialized_count:
            for (before, _body), (after, _), fact, taken in zip(
                condition_and_nodes, owned.condition_and_nodes,
                proven_facts, exact_ownership.taken_polarities, strict=True,
            ):
                taken_target = fact.taken_target
                fallthrough_target = fact.fallthrough_target
                # Exact ladder selection proves two concrete CFG edges.
                assert taken_target is not None and fallthrough_target is not None
                record_condition_precision_evidence_8616(self.project, self.codegen, before, after)
                record_condition_replay_fact_8616(
                    self.codegen, fact,
                    taken_target if taken else fallthrough_target,
                    fallthrough_target if taken else taken_target,
                )
            node.condition_and_nodes = list(owned.condition_and_nodes)
            self.tag_session.record_mutation()
            self.changed = True
        return True

    def _multi_arm_wide_return_8616(
        self,
        node: CIfElse,
        proven_facts: object,
        condition_and_nodes: object,
    ) -> None:
        """Recover a wide-return chain spanning the ladder's else arm."""
        _after_body: object
        _before_body: object
        after: object
        before: object
        multi_arm = recover_structured_multi_arm_wide_return_chain_8616(
            self.codegen,
            condition_and_nodes,
            proven_facts,
            node.else_node,
            _first_tagged_ins_addr_8616,
            lambda fact, true_target, false_target: (
                _materialize_cfg_condition_chain_expr_8616(
                    self.project,
                    self.codegen,
                    fact,
                    self.conditions_by_block,
                    self.successors,
                    true_target,
                    false_target,
                )
            ),
            lambda target: recover_branch_target_return_expression_8616(
                self.project, self.codegen, target
            ),
        )
        self.raw_count += multi_arm.stats.raw_fact_count
        self.classified_count += multi_arm.stats.classified_fact_count
        self.materialized_count += multi_arm.stats.materialized_count
        self.failure_count += multi_arm.stats.failure_count
        if (
            multi_arm.status is MultiArmReturnChainStatus8616.MATERIALIZED
            and multi_arm.else_node is not None
        ):
            for (before, _before_body), (after, _after_body) in zip(
                condition_and_nodes,
                multi_arm.condition_and_nodes,
                strict=True,
            ):
                record_condition_precision_evidence_8616(
                    self.project, self.codegen, before, after
                )
            node.condition_and_nodes = list(multi_arm.condition_and_nodes)
            node.else_node = multi_arm.else_node
            self.tag_session.record_mutation()
            self.metadata_codegen._inertia_multi_arm_return_chain_materialized_8616 = True
            self.metadata_codegen._inertia_multi_arm_return_expressions_8616 = (
                multi_arm.return_expressions
            )
            record_scalar_return_type_evidence_8616(
                self.project, self.cfunc.addr, multi_arm.return_expressions
            )
            self.metadata_codegen._inertia_return_expr_chain_materialized_8616 = True
            prune_materialized_call_output_stack_carriers_8616(self.codegen)
            self.changed = True
            _debug_condition_chain_8616(
                "multi-arm-return-chain-materialized",
                arm_count=len(multi_arm.condition_and_nodes),
                fact_sources=tuple(fact.src_insn for fact in iter(proven_facts)),
            )
        else:
            # A scalar-return ladder refuses the WIDE-register chain, yet each
            # arm's condition exactly matches its proven fact (exact_facts
            # proved above): the preserved conditions ARE the materialized
            # surfaces for those jccs. Stamp the cfg-materialized identity so
            # the evidence closure counts every key — the same contract the
            # wide chain itself would stamp.
            for (condition, _body), fact in builtins.iter(zip(
                tuple(condition_and_nodes), tuple(proven_facts), strict=True,
            )):
                arm_tags = copy_structured_tags_8616(getattr(condition, "tags", None))
                if not isinstance(arm_tags, dict):
                    continue
                arm_tags["ins_addr"] = fact.src_insn
                arm_tags["vex_block_addr"] = fact.block_addr
                if isinstance(fact.producer_insn, int):
                    arm_tags["condition_producer_insn"] = fact.producer_insn
                arm_tags["inertia_structuring_condition_cfg_materialized_8616"] = True
                condition.tags = arm_tags
            self.raw_count += multi_arm.stats.raw_fact_count
            self.classified_count += len(proven_facts)
            self.materialized_count += len(proven_facts)
            _debug_condition_chain_8616(
                "multi-arm-return-chain-refused",
                fact_sources=tuple(fact.src_insn for fact in iter(proven_facts)),
                stats=multi_arm.stats,
            )

    @cython.ccall
    def _multi_arm_shared_body_8616(
        self,
        node: CIfElse,
        proven_facts: object,
        multi_arm_root_fact: ConditionIR,
        condition_and_nodes: object,
    ) -> None:
        """Materialize a no-else ladder through its shared body target."""
        body_target: object
        replacement: object
        self.raw_count += 1
        body_target = _shared_body_target_8616(condition_and_nodes)
        if body_target is None:
            _debug_condition_chain_8616(
                "multi-arm-proof-refused",
                body_target=body_target,
                else_present=False,
                exact_fact_count=len(proven_facts),
                successor_count=len(self.successors),
            )
            self.failure_count += 1
            return
        first_condition, first_body = condition_and_nodes[0]
        replacement = _materialize_cfg_shared_body_condition_chain_expr_8616(
            self.project,
            self.codegen,
            multi_arm_root_fact,
            proven_facts,
            self.conditions_by_block,
            self.successors,
            body_target,
        )
        if replacement is None:
            _debug_condition_chain_8616(
                "multi-arm-replacement-refused",
                body_target=body_target,
                fact_block=multi_arm_root_fact.block_addr,
                fact_src=multi_arm_root_fact.src_insn,
            )
            self.failure_count += 1
            return
        self.classified_count += 1
        tags = _copied_condition_tags_8616(first_condition)
        if isinstance(multi_arm_root_fact.src_insn, int):
            tags["ins_addr"] = multi_arm_root_fact.src_insn
        if isinstance(multi_arm_root_fact.block_addr, int):
            tags["vex_block_addr"] = multi_arm_root_fact.block_addr
        if isinstance(multi_arm_root_fact.producer_insn, int):
            tags["condition_producer_insn"] = (
                multi_arm_root_fact.producer_insn
            )
        tags["inertia_structuring_condition_cfg_materialized_8616"] = True
        tags["inertia_structuring_shared_body_condition_chain_materialized_8616"] = True
        tags["inertia_structuring_shared_body_target_8616"] = body_target
        replacement.tags = {**_copied_condition_tags_8616(replacement), **tags}
        record_condition_precision_evidence_8616(
            self.project, self.codegen, first_condition, replacement
        )
        node.condition_and_nodes = [(replacement, first_body)]
        prune_materialized_call_output_stack_carriers_8616(self.codegen)
        self.tag_session.record_mutation()
        self.materialized_count += 1
        self.changed = True
        _debug_condition_chain_8616(
            "multi-arm-materialized",
            body_target=body_target,
            fact_block=multi_arm_root_fact.block_addr,
            fact_src=multi_arm_root_fact.src_insn,
        )


    @cython.ccall
    def _single_arm_node_8616(self, node: CIfElse) -> None:
        """Materialize or refuse a single-condition structured branch."""
        key: object
        root_fact: object
        shared_body_target: object
        condition, body = node.condition_and_nodes[0]
        condition_tags = _copied_condition_tags_8616(condition)
        shared_body_target = condition_tags.get(
            "inertia_structuring_shared_body_target_8616"
        )
        if (
            condition_tags.get(
                "inertia_structuring_shared_body_condition_chain_materialized_8616"
            )
            is True
            and isinstance(shared_body_target, int)
            and operator.eq(_first_tagged_cfg_target_8616(body), shared_body_target)
        ):
            self.raw_count += 1
            self.classified_count += 1
            self.materialized_count += 1
            return
        key = condition_key_from_tags_8616(condition)
        node_ins_addr = _direct_tagged_ins_addr_8616(node)
        condition_ins_addr = key[0] if key is not None else None
        typed_surface_ids = self.typed_surface_ids_by_key.get(key, set()) if key is not None else set()
        if len(typed_surface_ids) == 1 and id(condition) not in typed_surface_ids:
            _debug_condition_chain_8616(
                "noncanonical-duplicate-surface-preserved",
                condition_key=key,
                node_ins_addr=node_ins_addr,
            )
            return
        arm = _SingleArm8616(
            node=node,
            condition=cast(CExpression, condition),
            body=body,
            node_ins_addr=node_ins_addr,
            condition_ins_addr=condition_ins_addr,
        )
        if not self._select_single_root_fact_8616(arm):
            return
        root_fact = arm.root_fact
        assert root_fact is not None
        self.raw_count += 1
        if not arm.semantic_owner_proven and not _structured_node_owns_condition_fact_8616(
            arm.node_ins_addr, root_fact, self.successors, self.condition_blocks
        ):
            _debug_condition_chain_8616(
                "owner-mismatch",
                fact_block=root_fact.block_addr,
                fact_src=root_fact.src_insn,
                node_ins_addr=arm.node_ins_addr,
            )
            self.failure_count += 1
            return
        if (
            arm.condition_ins_addr is not None
            and operator.ne(root_fact.src_insn, arm.condition_ins_addr)
            and not arm.node_owner_overrode_condition_origin
        ):
            _debug_condition_chain_8616(
                "condition-origin-mismatch",
                condition_ins_addr=arm.condition_ins_addr,
                fact_src=root_fact.src_insn,
            )
            self.failure_count += 1
            return
        arm.tags = _copied_condition_tags_8616(condition)
        if not self.successors:
            _debug_condition_chain_8616("no-successors", fact_src=root_fact.src_insn)
            self.failure_count += 1
            return
        if self._apply_assignment_diamond_8616(arm):
            return
        outcome = self._arm_replacement_8616(arm)
        if outcome.refused:
            self.failure_count += 1
            return
        if outcome.replacement is None:
            _debug_condition_chain_8616(
                "replacement-refused",
                else_present=node.else_node is not None,
                fact_block=root_fact.block_addr,
                fact_src=root_fact.src_insn,
                false_target=(
                    _first_tagged_ins_addr_8616(node.else_node)
                    if node.else_node is not None
                    else None
                ),
                true_target=_first_tagged_ins_addr_8616(body),
            )
            self.failure_count += 1
            return
        self._apply_single_replacement_8616(arm, outcome)

    @cython.ccall
    def _select_single_root_fact_8616(self, arm: _SingleArm8616) -> cython.bint:
        """Select the owning typed condition for a single-arm branch."""
        composite_root: object
        node_fact: object
        condition_fact = (
            self.conditions_by_src.get(arm.condition_ins_addr)
            if arm.condition_ins_addr is not None else None
        )
        node_fact = (
            self.conditions_by_src.get(arm.node_ins_addr)
            if arm.node_ins_addr is not None else None
        )
        arm.condition_fact = condition_fact
        arm.node_fact = node_fact
        if node_fact is not None and node_fact is not condition_fact:
            arm.node_owner_overrode_condition_origin = True
            arm.root_fact = node_fact
            _debug_condition_chain_8616(
                "node-owner-overrode-condition-origin",
                condition_ins_addr=arm.condition_ins_addr,
                fact_block=node_fact.block_addr,
                fact_src=node_fact.src_insn,
                node_ins_addr=arm.node_ins_addr,
            )
        else:
            arm.root_fact = condition_fact or node_fact
        if arm.node.else_node is not None:
            composite_root = select_composite_preheader_root_8616(
                arm.node_ins_addr, arm.condition, arm.root_fact, self.targeted, self.successors,
            )
            if composite_root is not None:
                arm.root_fact = composite_root
                arm.composite_root_selected = True
                arm.node_owner_overrode_condition_origin = True
        if arm.node.else_node is None and not self._untagged_root_fallback_8616(arm):
            return False
        if arm.root_fact is None:
            _debug_condition_chain_8616(
                "no-root-fact",
                condition_ins_addr=arm.condition_ins_addr,
                node_ins_addr=arm.node_ins_addr,
            )
            return False
        return True

    def _untagged_root_fallback_8616(self, arm: _SingleArm8616) -> cython.bint:
        """Recover the root fact for an untagged no-else branch."""
        candidate_replacement: object
        tagged_fact: object
        candidate: object
        tagged_fact = arm.root_fact
        has_tagged_owner = arm.condition_ins_addr is not None or arm.node_ins_addr is not None
        if arm.root_fact is None and not has_tagged_owner:
            arm.root_fact = select_unique_condition_by_expression_8616(
                arm.condition,
                self.targeted,
                lambda candidate: materialize_condition_ir_expression_8616(self.project, self.codegen, candidate),
                _same_c_expression_8616,
            )
        if arm.root_fact is None and not has_tagged_owner:
            arm.root_fact = _select_single_branch_condition_8616(
                None,
                self.targeted,
                arm.body,
                self.successors,
            )
        if arm.root_fact is None and not has_tagged_owner:
            semantic_candidates: list[tuple[ConditionIR, CExpression]] = []
            for candidate in self.targeted:
                candidate_replacement = _materialize_cfg_single_branch_expr_8616(
                    self.project,
                    self.codegen,
                    candidate,
                    arm.condition,
                    arm.body,
                    self.conditions_by_block,
                    self.successors,
                    materialize_return=False,
                )
                if candidate_replacement is not None:
                    semantic_candidates.append((candidate, candidate_replacement))
            if len(semantic_candidates) == 1:
                arm.root_fact = semantic_candidates[0][0]
                arm.semantic_owner_proven = True
                _debug_condition_chain_8616(
                    "single-return-semantic-owner",
                    fact_block=arm.root_fact.block_addr,
                    fact_src=arm.root_fact.src_insn,
                )
        if arm.root_fact is None and tagged_fact is not None:
            self.raw_count += 1
            self.failure_count += 1
            return False
        return True

    @cython.ccall
    def _apply_assignment_diamond_8616(self, arm: _SingleArm8616) -> cython.bint:
        """Collapse a nested-goto diamond when the arm is a binary scaffold."""
        assignment_diamond: object
        root_fact: object
        root_fact = arm.root_fact
        assert root_fact is not None
        assignment_diamond = (
            _materialize_cfg_assignment_diamond_8616(
                self.project,
                self.codegen,
                arm.node,
                root_fact,
                self.conditions_by_src,
                self.conditions_by_block,
                self.successors,
            )
            if arm.node.else_node is not None
            else None
        )
        if assignment_diamond is None:
            return False
        self.classified_count += 1
        if isinstance(root_fact.src_insn, int):
            arm.tags["ins_addr"] = root_fact.src_insn
        if isinstance(root_fact.block_addr, int):
            arm.tags["vex_block_addr"] = root_fact.block_addr
        if isinstance(root_fact.producer_insn, int):
            arm.tags["condition_producer_insn"] = root_fact.producer_insn
        arm.tags["inertia_structuring_condition_cfg_materialized_8616"] = True
        arm.tags["inertia_structuring_assignment_diamond_materialized_8616"] = True
        assignment_diamond.condition.tags = arm.tags
        record_condition_precision_evidence_8616(
            self.project, self.codegen, arm.condition, assignment_diamond.condition
        )
        record_condition_replay_fact_8616(
            self.codegen,
            root_fact,
            assignment_diamond.true_target,
            assignment_diamond.false_target,
        )
        true_body: CStatement = CStatements(
            [assignment_diamond.true_assignment],
            codegen=self.codegen,
        )
        arm.node.condition_and_nodes = [
            (
                assignment_diamond.condition,
                true_body,
            )
        ]
        arm.node.else_node = CStatements(
            [assignment_diamond.false_assignment],
            codegen=self.codegen,
        )
        prune_materialized_call_output_stack_carriers_8616(self.codegen)
        self.tag_session.record_mutation()
        self.materialized_count += 1
        self.changed = True
        _debug_condition_chain_8616(
            "assignment-diamond-materialized",
            false_target=assignment_diamond.false_target,
            fact_block=root_fact.block_addr,
            fact_src=root_fact.src_insn,
            true_target=assignment_diamond.true_target,
        )
        return True

    @cython.ccall
    def _arm_replacement_8616(self, arm: _SingleArm8616) -> _ArmReplacement8616:
        """Materialize the branch replacement via single-branch or binary arms."""
        replacement: object
        replay: object
        root_fact: object
        root_fact = arm.root_fact
        assert root_fact is not None
        if arm.node.else_node is None:
            replacement = _materialize_cfg_single_branch_expr_8616(
                self.project,
                self.codegen,
                root_fact,
                arm.condition,
                arm.body,
                self.conditions_by_block,
                self.successors,
                continuation=self.local_continuations.get(id(arm.node)),
            )
            if replacement is None:
                replay = select_condition_replay_fact_8616(
                    root_fact, condition_replay_facts_8616(self.codegen)
                )
                if replay is not None:
                    replacement = _materialize_cfg_condition_chain_expr_8616(
                        self.project,
                        self.codegen,
                        root_fact,
                        self.conditions_by_block,
                        self.successors,
                        replay.true_target,
                        replay.false_target,
                    )
            return _ArmReplacement8616(
                replacement=replacement,
                marker="inertia_structuring_single_branch_materialized_8616",
            )
        assignment_replay_required = (
            arm.tags.get("inertia_structuring_assignment_diamond_materialized_8616") is True
        )
        replay = select_condition_replay_fact_8616(
            root_fact,
            condition_replay_facts_8616(self.codegen),
        )
        if assignment_replay_required and replay is None:
            _debug_condition_chain_8616(
                "assignment-diamond-replay-fact-refused",
                fact_block=root_fact.block_addr,
                fact_src=root_fact.src_insn,
            )
            return _ArmReplacement8616(replacement=None, refused=True)
        return self._else_arm_replacement_8616(arm, replay, assignment_replay_required)

    def _else_arm_polarity_8616(
        self, arm: _SingleArm8616
    ) -> tuple[StructuredBinaryArmOrientationEvidence8616, bool | None, tuple[int | None, int | None], cython.bint]:
        """Resolve arm orientation evidence and proven taken polarity."""
        exact_polarity: object
        return_polarity: object
        root_fact: object
        root_fact = arm.root_fact
        assert root_fact is not None
        arm_orientation = classify_cfg_binary_arm_orientation_8616(
            root_fact,
            _tagged_block_addrs_8616(arm.body, self.tag_session),
            _tagged_block_addrs_8616(arm.node.else_node, self.tag_session),
            self.successors,
        )
        true_target = _first_tagged_cfg_target_8616(arm.body)
        false_target = _first_tagged_cfg_target_8616(arm.node.else_node)
        exact_polarity = exact_condition_exit_polarity_8616(
            registered_function_ssa_artifact_8616(self.project, self.cfunc.addr).artifact,
            root_fact, true_target, false_target, self.successors,
        )
        direct_complementary_arms = exact_polarity is not None
        true_polarity = arm_orientation.true_polarity
        if exact_polarity is not None:
            true_polarity = exact_polarity
        if not direct_complementary_arms:
            return_polarity = binary_return_arm_polarity_8616(
                root_fact, arm.body, arm.node.else_node,
                lambda target: recover_branch_target_return_expression_8616(self.project, self.codegen, target),
            )
            if return_polarity is not None:
                true_polarity = return_polarity
                direct_complementary_arms = True
        return arm_orientation, true_polarity, (true_target, false_target), direct_complementary_arms

    @cython.ccall
    def _else_arm_replacement_8616(
        self,
        arm: _SingleArm8616,
        replay: object,
        assignment_replay_required: cython.bint,
    ) -> _ArmReplacement8616:
        """Materialize the replacement for a two-arm structured branch."""
        materialized: object
        replacement: object
        replay_false_target: object
        replay_true_target: object
        root_fact: object
        root_fact = arm.root_fact
        assert root_fact is not None
        arm_orientation, true_polarity, arm_targets, direct_complementary_arms = (
            self._else_arm_polarity_8616(arm)
        )
        true_target, false_target = arm_targets
        true_orientation = arm_orientation.true_arm
        false_orientation = arm_orientation.false_arm
        replay_true_target = replay.true_target if replay is not None else true_target
        replay_false_target = replay.false_target if replay is not None else false_target
        replacement = None
        prune_call_output_carriers = True
        if (
            replay is not None
            and replay_true_target is not None
            and replay_false_target is not None
        ):
            replacement = _materialize_cfg_condition_chain_expr_8616(
                self.project,
                self.codegen,
                root_fact,
                self.conditions_by_block,
                self.successors,
                replay_true_target,
                replay_false_target,
            )
        if assignment_replay_required and replacement is None:
            _debug_condition_chain_8616(
                "assignment-diamond-replay-materialization-refused",
                fact_block=root_fact.block_addr,
                fact_src=root_fact.src_insn,
            )
            return _ArmReplacement8616(replacement=None, refused=True)
        if replacement is None and direct_complementary_arms and not arm.composite_root_selected:
            materialized = materialize_condition_ir_expression_8616(self.project, self.codegen, root_fact)
            if materialized is not None:
                replacement = materialized if true_polarity else invert_structured_condition_8616(
                    materialized,
                    self.codegen,
                )
                prune_call_output_carriers = False
                replay_true_target = (
                    root_fact.taken_target if true_polarity else root_fact.fallthrough_target
                )
                replay_false_target = (
                    root_fact.fallthrough_target if true_polarity else root_fact.taken_target
                )
        if (
            replacement is None
            and replay is None
            and replay_true_target is not None
            and replay_false_target is not None
        ):
            replacement = _materialize_cfg_condition_chain_expr_8616(
                self.project,
                self.codegen,
                root_fact,
                self.conditions_by_block,
                self.successors,
                replay_true_target,
                replay_false_target,
                required_conditions=(
                    (arm.condition_fact,)
                    if arm.composite_root_selected and arm.condition_fact is not None
                    else ()
                ),
            )
        if replacement is not None:
            if replay_true_target is not None and replay_false_target is not None:
                record_condition_replay_fact_8616(
                    self.codegen,
                    root_fact,
                    replay_true_target,
                    replay_false_target,
                )
            _debug_condition_chain_8616(
                "if-else-arm-ownership-materialized",
                false_evidence=false_orientation,
                true_evidence=true_orientation,
            )
        return _ArmReplacement8616(
            replacement=replacement,
            marker="inertia_structuring_condition_chain_materialized_8616",
            prune_call_output_carriers=prune_call_output_carriers,
        )

    @cython.ccall
    def _apply_single_replacement_8616(
        self, arm: _SingleArm8616, outcome: _ArmReplacement8616
    ) -> None:
        """Install a materialized replacement on the structured branch."""
        replacement: object
        root_fact: object
        root_fact = arm.root_fact
        assert root_fact is not None
        replacement = outcome.replacement
        assert replacement is not None
        self.classified_count += 1
        if (
            arm.tags.get("inertia_structuring_condition_cfg_materialized_8616") is True
            and _same_c_expression_8616(arm.condition, replacement)
        ):
            self.materialized_count += 1
            return
        if arm.tags.get("inertia_structuring_condition_cfg_materialized_8616") is True:
            _debug_condition_chain_8616(
                "tagged-condition-drift-rematerialized",
                fact_block=root_fact.block_addr,
                fact_src=root_fact.src_insn,
            )
        if isinstance(root_fact.src_insn, int):
            arm.tags["ins_addr"] = root_fact.src_insn
        if isinstance(root_fact.block_addr, int):
            arm.tags["vex_block_addr"] = root_fact.block_addr
        if isinstance(root_fact.producer_insn, int):
            arm.tags["condition_producer_insn"] = root_fact.producer_insn
        arm.tags["inertia_structuring_condition_cfg_materialized_8616"] = True
        arm.tags[outcome.marker] = True
        replacement.tags = {**_copied_condition_tags_8616(replacement), **arm.tags}
        record_condition_precision_evidence_8616(
            self.project, self.codegen, arm.condition, replacement
        )
        arm.node.condition_and_nodes = [(replacement, arm.body)]
        if outcome.prune_call_output_carriers:
            prune_materialized_call_output_stack_carriers_8616(self.codegen)
        self.tag_session.record_mutation()
        self.materialized_count += 1
        self.changed = True
        _debug_condition_chain_8616(
            "materialized",
            body_target=_first_tagged_ins_addr_8616(arm.body),
            condition_tags=arm.tags,
            fact_block=root_fact.block_addr,
            fact_src=root_fact.src_insn,
            marker=outcome.marker,
            node_ins_addr=arm.node_ins_addr,
        )


@cython.ccall
def _typed_surface_ids_by_key_8616(root: object) -> object:
    """Index typed-condition surface expression identities by provenance key."""
    candidate_key: object
    _candidate_body: object
    candidate_condition: object
    candidate_node: object
    typed_surface_ids_by_key: dict[tuple[cython.longlong, cython.longlong], set[cython.longlong]] = {}
    for candidate_node in _iter_c_nodes_deep_8616(root):
        if not isinstance(candidate_node, CIfElse):
            continue
        for candidate_condition, _candidate_body in candidate_node.condition_and_nodes:
            candidate_tags = _copied_condition_tags_8616(candidate_condition)
            candidate_key = condition_key_from_tags_8616(candidate_condition)
            if candidate_key is not None and candidate_tags.get("typed_condition") is True:
                typed_surface_ids_by_key.setdefault(candidate_key, set()).add(
                    id(candidate_condition)
                )
    return typed_surface_ids_by_key


@cython.ccall
def _condition_chain_indexes_8616(
    targeted: object,
) -> tuple[dict[cython.longlong, ConditionIR], dict[cython.longlong, ConditionIR]]:
    """Index targeted conditions by source instruction and unique block."""
    item: object
    conditions_by_src = {
        item.src_insn: item
        for item in iter(targeted)
        if isinstance(item.src_insn, int)
    }
    conditions_by_block_candidates: dict[cython.longlong, list[ConditionIR]] = {}
    for item in targeted:
        if isinstance(item.block_addr, int):
            conditions_by_block_candidates.setdefault(item.block_addr, []).append(item)
    conditions_by_block = {
        block_addr: candidates[0]
        for block_addr, candidates in builtins.iter(conditions_by_block_candidates.items())
        if len(candidates) == 1
    }
    return conditions_by_src, conditions_by_block


def materialize_structuring_condition_chains_8616(project: object, codegen: object) -> cython.bint:
    """Materialize CFG-proven branch predicates from target-bearing ConditionIR."""
    node: object
    metadata_codegen = cast(_ConditionMaterializationCodegen8616, codegen)
    try:
        conditions_value = metadata_codegen._inertia_typed_conditions
        cfunc = cast(_ConditionMaterializationCFunction8616, metadata_codegen.cfunc)
        root = cfunc.statements
    except AttributeError:
        return False
    try:
        conditions = tuple(item for item in builtins.iter(cast(Any, conditions_value)) if isinstance(item, ConditionIR))
    except TypeError:
        return False
    targeted = tuple(
        item
        for item in iter(conditions)
        if isinstance(item.src_insn, int)
        and isinstance(item.block_addr, int)
        and isinstance(item.taken_target, int)
        and isinstance(item.fallthrough_target, int)
    )
    successors = condition_chain_successors_8616(project, codegen)
    _debug_condition_chain_8616(
        "typed-cfg-surface",
        conditions=tuple(
            (
                item.block_addr,
                item.src_insn,
                item.taken_target,
                item.fallthrough_target,
                item.op,
                item.producer_insn,
            )
            for item in iter(targeted)
        ),
        successors=tuple(sorted(successors.items())),
    )
    conditions_by_src, conditions_by_block = _condition_chain_indexes_8616(targeted)
    condition_blocks = frozenset(
        item.block_addr for item in iter(targeted) if isinstance(item.block_addr, int)
    )
    raw_count = 0
    classified_count = 0
    materialized_count = 0
    failure_count = 0
    preserved_side_effect_count = 0
    changed = False
    tag_session = StructuredSubtreeEntryTagQuerySession8616(root)
    local_continuations = local_condition_continuations_8616(
        _iter_c_nodes_deep_8616(root), conditions_by_src,
    )
    typed_surface_ids_by_key = _typed_surface_ids_by_key_8616(root)
    run = _ConditionChainRun8616(
        project=project,
        codegen=codegen,
        metadata_codegen=metadata_codegen,
        cfunc=cfunc,
        targeted=targeted,
        successors=successors,
        conditions_by_src=conditions_by_src,
        conditions_by_block=conditions_by_block,
        condition_blocks=condition_blocks,
        tag_session=tag_session,
        local_continuations=local_continuations,
        typed_surface_ids_by_key=typed_surface_ids_by_key,
    )
    for node in _iter_c_nodes_deep_8616(root):
        if not isinstance(node, CIfElse):
            continue
        run.process_node_8616(node)
    raw_count = run.raw_count
    classified_count = run.classified_count
    materialized_count = run.materialized_count
    failure_count = run.failure_count
    preserved_side_effect_count = run.preserved_side_effect_count
    changed = run.changed
    scalar_returns = materialize_complete_scalar_return_leaves_8616(
        tuple(node for node in builtins.iter(_iter_c_nodes_deep_8616(root)) if isinstance(node, CReturn)),
        set(successors).union(
            target for targets in builtins.iter(successors.values()) for target in iter(targets)
        ),
        lambda target: recover_branch_target_return_expression_8616(
            project, codegen, target
        ),
    )
    if scalar_returns.complete:
        record_scalar_return_type_evidence_8616(
            project, cfunc.addr, scalar_returns.expressions
        )
        changed = scalar_returns.changed or changed
    pruning_closure = classify_condition_evidence_closure_8616(
        root,
        targeted,
        successors,
    )
    if failure_count or not pruning_closure.complete:
        metadata_codegen._inertia_total_return_suffix_prune_stats_8616 = (
            TotalReturnSuffixPruneStats8616(failure_count=1)
        )
    else:
        suffix_prune = prune_unreachable_total_return_suffixes_8616(root)
        metadata_codegen._inertia_total_return_suffix_prune_stats_8616 = (
            suffix_prune.stats
        )
        changed = bool(suffix_prune.removed_statement_count) or changed
    changed = bool(commit_wide_call_condition_captures_8616(codegen)) or changed
    wide_changed, wide_stats = _materialize_existing_wide_call_return_conditions_8616(
        codegen,
        targeted,
        conditions_by_src,
        successors,
    )
    changed = wide_changed or changed
    stats = StructuringConditionChainStats8616(
        raw_fact_count=raw_count + wide_stats.raw_fact_count,
        normalized_fact_count=raw_count + wide_stats.normalized_fact_count,
        classified_fact_count=classified_count + wide_stats.classified_fact_count,
        materialized_count=materialized_count + wide_stats.materialized_count,
        failure_count=failure_count + wide_stats.failure_count,
        preserved_side_effect_count=preserved_side_effect_count,
    )
    metadata_codegen._inertia_structuring_condition_chain_stats_8616 = stats
    metadata_codegen._inertia_structured_subtree_entry_tag_query_stats_8616 = (
        tag_session.stats()
    )
    _debug_condition_chain_8616("stats", stats=stats)
    if stats.classified_fact_count > 0 and stats.materialized_count == 0:
        raise PipelineHardError("classified structuring condition chain was not materialized")
    return changed


def _record_condition_timing_8616(phase: str) -> None:
    """Append the phase timestamp only when pass timing was requested."""
    path = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
    if path:
        with open(path, "a") as timings:
            timings.write(f"[pass] CM {phase} wall={time.perf_counter():.2f}\n")


def materialize_structuring_conditions_8616(
    project: object,
    codegen: object,
) -> StructuringConditionMaterializationResult8616:
    """Apply already-proven condition facts at the structuring boundary."""
    root: object
    legacy_project = cast(SimpleNamespace, project)
    legacy_codegen = cast(SimpleNamespace, codegen)
    metadata_codegen = cast(_ConditionMaterializationCodegen8616, codegen)
    stage_project = cast(_ConditionMaterializationProject8616, project)
    try:
        root = cast(
            _ConditionMaterializationCFunction8616,
            metadata_codegen.cfunc,
        ).statements
    except AttributeError:
        root = None
    try:
        raw_typed_conditions = metadata_codegen._inertia_typed_conditions
    except AttributeError:
        raw_typed_conditions = ()
    typed_conditions = (
        tuple(condition for condition in iter(raw_typed_conditions) if isinstance(condition, ConditionIR))
        if isinstance(raw_typed_conditions, (list, tuple))
        else ()
    )
    if wide_stack_return_predicate_materialized_8616(codegen):
        chains_changed = typed_changed = jcc_changed = False
        metadata_codegen._inertia_same_block_condition_register_projection_stats_8616 = (
            SameBlockConditionRegisterProjectionStats8616()
        )
    else:
        stage_project._inertia_decompiler_stage = "structuring:condition_materialization:typed"
        typed_changed = bool(
            _legacy_typed_conditions._apply_typed_conditions_to_codegen_8616(
                legacy_project,
                legacy_codegen,
            )
        )
        _record_condition_timing_8616("typed")
        stage_project._inertia_decompiler_stage = "structuring:condition_materialization:jcc"
        metadata_codegen._inertia_indexed_word_comparison_8616 = materialize_indexed_word_comparison_8616
        try:
            jcc_changed = bool(
                _legacy_jcc._rewrite_decoded_jcc_conditions_8616(
                    legacy_project,
                    legacy_codegen,
                )
            )
        finally:
            metadata_codegen._inertia_indexed_word_comparison_8616 = None
        _record_condition_timing_8616("jcc")
        stage_project._inertia_decompiler_stage = "structuring:condition_materialization:chains"
        chains_changed = materialize_structuring_condition_chains_8616(project, codegen)
        _record_condition_timing_8616("chains")
        stage_project._inertia_decompiler_stage = (
            "structuring:condition_materialization:register_projections"
        )
        projection_stats = materialize_same_block_condition_register_projections_8616(
            root,
            project,
            codegen,
            typed_conditions,
        )
        _record_condition_timing_8616("reg-projections")
        typed_changed = bool(projection_stats.changed_count) or typed_changed
    stage_project._inertia_decompiler_stage = "structuring:condition_materialization:loops"
    function_addr = cast(_ConditionMaterializationCFunction8616, metadata_codegen.cfunc).addr if root is not None else None
    loop_topology = collect_loop_break_topology_8616(project, codegen)
    terminal_stats = materialize_terminal_loop_exit_conditions_8616(
        root, typed_conditions, loop_topology,
        condition_chain_successors_8616(project, codegen),
        registered_function_ssa_artifact_8616(project, function_addr).artifact if isinstance(function_addr, int) else None,
        lambda plan: build_proven_wide_call_condition_8616(codegen, plan.conditions, plan.low_stack, plan.operator),
        lambda before, after: record_condition_precision_evidence_8616(project, codegen, before, after),
    )
    metadata_codegen._inertia_terminal_loop_exit_condition_stats_8616 = terminal_stats
    if terminal_stats.changed_count:
        commit_wide_call_condition_captures_8616(codegen)
    loop_assignment_index = build_same_block_register_assignment_index_8616(codegen)
    loop_stats = materialize_typed_loop_continuation_conditions_8616(
        root,
        codegen,
        typed_conditions,
        condition_chain_successors_8616(project, codegen),
        lambda condition: materialize_condition_ir_expression_8616(
            project,
            codegen,
            condition,
            assignment_index=loop_assignment_index,
        ),
    )
    metadata_codegen._inertia_typed_loop_condition_stats_8616 = loop_stats
    exit_stats = materialize_existing_loop_exit_conditions_8616(
        root, typed_conditions, loop_topology,
        condition_key=condition_key_from_tags_8616,
        lower=lambda condition: materialize_condition_ir_expression_8616(project, codegen, condition),
        invert=lambda condition: invert_structured_condition_8616(condition, codegen),
        record_precision=lambda before, after: record_condition_precision_evidence_8616(project, codegen, before, after),
    )
    metadata_codegen._inertia_existing_loop_exit_condition_stats_8616 = exit_stats
    _debug_condition_chain_8616("existing-loop-exits", stats=exit_stats)
    composite_stats = materialize_composite_pretest_conditions_8616(
        root, typed_conditions, condition_chain_successors_8616(project, codegen),
        registered_function_ssa_artifact_8616(project, function_addr).artifact if isinstance(function_addr, int) else None,
        lambda plan: _materialize_cfg_condition_chain_expr_8616(
            project, codegen, plan.root_condition,
            {cast(int, fact.block_addr): fact for fact in iter(plan.conditions)},
            condition_chain_successors_8616(project, codegen),
            plan.exit_target, plan.body_target, required_conditions=plan.conditions,
        ),
        lambda before, after: record_condition_precision_evidence_8616(project, codegen, before, after),
    )
    metadata_codegen._inertia_composite_pretest_condition_stats_8616 = composite_stats
    _debug_condition_chain_8616("composite-pretests", stats=composite_stats)
    if composite_stats.classified_fact_count > 0 and composite_stats.materialized_count == 0:
        raise PipelineHardError(f"function={function_addr!r}: classified composite pretest condition was not materialized")
    _debug_condition_chain_8616("typed-loops", stats=loop_stats)
    if loop_stats.classified_fact_count > 0 and loop_stats.materialized_count == 0:
        raise PipelineHardError("classified typed loop condition was not materialized")
    stage_project._inertia_decompiler_stage = "structuring:condition_materialization:provenance"
    provenance_stats = replay_codegen_structured_condition_segment_provenance_8616(codegen)
    _debug_condition_chain_8616(
        "segment-provenance",
        loop_surface=structured_loop_segment_provenance_surface_8616(root),
        stats=provenance_stats,
    )
    condition_closure = classify_condition_evidence_closure_8616(
        root,
        typed_conditions,
        condition_chain_successors_8616(project, codegen),
    )
    metadata_codegen._inertia_structuring_condition_evidence_closure_8616 = (
        condition_closure
    )
    _debug_condition_chain_8616("evidence-closure", closure=condition_closure)
    result = StructuringConditionMaterializationResult8616(
        typed_conditions_changed=typed_changed,
        condition_chains_changed=chains_changed,
        decoded_jcc_changed=jcc_changed,
        loop_conditions_changed=(
            loop_stats.changed or composite_stats.changed
            or bool(exit_stats.changed_count) or bool(terminal_stats.changed_count)
        ),
        segment_access_provenance_changed=provenance_stats.changed,
        condition_evidence_complete=(
            condition_closure.complete
            and provenance_stats.failure_count == 0
        ),
    )
    metadata_codegen._inertia_structuring_condition_materialization_result_8616 = result
    metadata_codegen._inertia_condition_materialization_structuring_pass_ran_8616 = True
    metadata_codegen._inertia_structuring_condition_materialization_8616 = {
        "typed_conditions_changed": result.typed_conditions_changed,
        "condition_chains_changed": result.condition_chains_changed,
        "decoded_jcc_changed": result.decoded_jcc_changed,
        "loop_conditions_changed": result.loop_conditions_changed,
        "segment_access_provenance_changed": result.segment_access_provenance_changed,
        "condition_evidence_complete": result.condition_evidence_complete,
        "changed": result.changed,
        "owner": "structuring.condition_materialization",
    }
    return result


@cython.ccall
def apply_structuring_condition_materialization_8616(project: object, codegen: object) -> cython.bint:
    """Compatibility bool-returning entry point for structuring passes."""
    return materialize_structuring_conditions_8616(project, codegen).changed


@cython.ccall
def cleanup_structuring_conditions_after_replay_8616(
    project: object,
    codegen: object,
) -> StructuringConditionReplayCleanupResult8616:
    """Apply proven condition materialization plus late flag-expression cleanup.

    This is the migration facade for late SeqNode switch replay.  It delegates
    to the historical flag cleanup implementation as a temporary implementation
    detail, but keeps the sequencing and evidence accounting at the
    structuring condition boundary instead of in CLI orchestration.
    """
    materialization = materialize_structuring_conditions_8616(project, codegen)
    _record_condition_timing_8616("materialize")
    legacy_project = cast(SimpleNamespace, project)
    legacy_codegen = cast(SimpleNamespace, codegen)
    flag_condition_pairs_changed = bool(_flags_cleanup._rewrite_flag_condition_pairs_8616(legacy_codegen))
    flag_bit_values_changed = bool(_flags_cleanup._rewrite_flag_bit_value_uses_8616(legacy_codegen))
    interval_guards_changed = bool(_flags_cleanup._fix_interval_guard_conditions_8616(legacy_codegen))
    _record_condition_timing_8616("flag-cleanups")
    unused_flag_assignments_pruned = False
    overwritten_flag_assignments_pruned = False
    if materialization.condition_evidence_complete:
        unused_flag_assignments_pruned = bool(
            _flags_cleanup._prune_unused_flag_assignments_8616(
                legacy_project,
                legacy_codegen,
            )
        )
        overwritten_flag_assignments_pruned = bool(
            _flags_cleanup._prune_overwritten_flag_assignments_8616(
                legacy_project,
                legacy_codegen,
            )
        )
    result = StructuringConditionReplayCleanupResult8616(
        materialization=materialization,
        flag_condition_pairs_changed=flag_condition_pairs_changed,
        flag_bit_values_changed=flag_bit_values_changed,
        interval_guards_changed=interval_guards_changed,
        unused_flag_assignments_pruned=unused_flag_assignments_pruned,
        overwritten_flag_assignments_pruned=overwritten_flag_assignments_pruned,
    )
    metadata_codegen = cast(_ConditionMaterializationCodegen8616, codegen)
    metadata_codegen._inertia_structuring_condition_replay_cleanup_8616 = {
        "typed_conditions_changed": materialization.typed_conditions_changed,
        "condition_chains_changed": materialization.condition_chains_changed,
        "decoded_jcc_changed": materialization.decoded_jcc_changed,
        "condition_evidence_complete": materialization.condition_evidence_complete,
        "flag_condition_pairs_changed": result.flag_condition_pairs_changed,
        "flag_bit_values_changed": result.flag_bit_values_changed,
        "interval_guards_changed": result.interval_guards_changed,
        "unused_flag_assignments_pruned": result.unused_flag_assignments_pruned,
        "overwritten_flag_assignments_pruned": result.overwritten_flag_assignments_pruned,
        "changed": result.changed,
        "owner": "structuring.condition_materialization",
    }
    return result


@cython.ccall
def _debug_dead_flag_cleanup_8616(project: object, codegen: object, detail: object) -> None:
    """Emit the optional packed-FLAGS cleanup census (cycle, live-in expiry, prune results)."""
    function_addr: object
    expiry: object
    if os.environ.get("INERTIA_DEBUG_PACKED_FLAGS") != "1":
        return
    try:
        function_addr = cast(Any, codegen).cfunc.addr
        expiry = cast(_ConditionMaterializationCodegen8616, codegen)._inertia_packed_flags_live_in_expiry_stats_8616
    except AttributeError:
        function_addr = None
        expiry = None
    logging.getLogger(__name__).warning(
        "[packed-flags-cleanup] function=%s detail=%s",
        None if not isinstance(function_addr, int) else hex(function_addr),
        detail if expiry is None else (detail, f"live_in_expiry={expiry}"),
    )


@cython.ccall
def prune_dead_flag_assignments_after_structuring_8616(
    project: object,
    codegen: object,
) -> StructuringDeadFlagCleanupResult8616:
    """Prune flag chains made dead by later Structuring and Lowering passes.

    Callsite lowering can replace register-carrier argument setup with a
    self-contained expression after normal condition cleanup. Run only the
    Lowering-owned dependency proof before cleanup; never initialize unknown incoming flags.
    """
    metadata_codegen = cast(_ConditionMaterializationCodegen8616, codegen)
    evidence_recorded = True
    try:
        evidence_complete = (
            metadata_codegen._inertia_structuring_condition_materialization_result_8616.condition_evidence_complete
        )
    except AttributeError:
        evidence_recorded = False
        evidence_complete = True
    if not evidence_complete:
        metadata_codegen._inertia_packed_flags_cycle_stats_8616 = PackedFlagsCycleStats8616(failure_count=1)
        result = StructuringDeadFlagCleanupResult8616(
            overwritten_flag_assignments_pruned=False,
            unused_flag_assignments_pruned=False,
        )
        metadata_codegen._inertia_structuring_dead_flag_cleanup_8616 = {
            "condition_evidence_complete": False,
            "overwritten_flag_assignments_pruned": False,
            "unused_flag_assignments_pruned": False,
            "changed": False,
            "owner": "structuring.condition_materialization",
        }
        _debug_dead_flag_cleanup_8616(project, codegen, "condition_evidence_complete=False")
        return result
    legacy_project = cast(SimpleNamespace, project)
    legacy_codegen = cast(SimpleNamespace, codegen)
    try:
        flags_offset = legacy_project.arch.registers["flags"][0]
        root = legacy_codegen.cfunc.statements
    except (AttributeError, KeyError, TypeError):
        cycle_stats = PackedFlagsCycleStats8616(failure_count=1)
    else:
        # The stronger cycle proof requires positive evidence, unlike the
        # historical unread-definition cleanup retained below.
        if not evidence_recorded:
            cycle_stats = PackedFlagsCycleStats8616(failure_count=1)
        else:
            cycle_stats = prune_unobserved_flag_cycles_8616(root, flags_offset)
    metadata_codegen._inertia_packed_flags_cycle_stats_8616 = cycle_stats
    overwritten = bool(
        _flags_cleanup._prune_overwritten_flag_assignments_8616(
            legacy_project,
            legacy_codegen,
        )
    )
    unused = bool(
        _flags_cleanup._prune_unused_flag_assignments_8616(
            legacy_project,
            legacy_codegen,
        )
    )
    result = StructuringDeadFlagCleanupResult8616(
        overwritten_flag_assignments_pruned=overwritten or cycle_stats.materialized_count > 0,
        unused_flag_assignments_pruned=unused,
    )
    metadata_codegen._inertia_structuring_dead_flag_cleanup_8616 = {
        "condition_evidence_complete": True,
        "overwritten_flag_assignments_pruned": result.overwritten_flag_assignments_pruned,
        "unused_flag_assignments_pruned": unused,
        "changed": result.changed,
        "owner": "structuring.condition_materialization",
    }
    _debug_dead_flag_cleanup_8616(
        project,
        codegen,
        (
            f"cycle_stats={cycle_stats}",
            f"overwritten={overwritten}",
            f"unused={unused}",
        ),
    )
    return result


@cython.ccall
def apply_structuring_condition_replay_cleanup_8616(project: object, codegen: object) -> cython.bint:
    """Compatibility bool-returning entry point for late condition replay."""
    return cleanup_structuring_conditions_after_replay_8616(project, codegen).changed
