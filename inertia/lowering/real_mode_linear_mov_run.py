# cython: language_level=3, infer_types=True
"""Run that materializes direct stack MOV instructions.

Layer: Types/Lowering.
Responsibility: drive the direct stack MOV materialization run and its indexed BP stack address
matching.
One compilation unit of the former ``real_mode_linear`` monolith; the facade
``inertia.lowering.real_mode_linear`` re-exports every name.
Consumes alias, widening, and typed facts by translating proven segment:offset
carriers into stack/global lowering inputs.
Do not recover semantics from COD, source, assembly, or rendered C text.
Dynamic boundary: attribute access in this legacy module is limited to angr
structured-C and codegen compatibility objects; avoidable owned-contract
getattr/setattr is cleanup debt and must be removed when touching nearby code.
"""

from __future__ import annotations

import builtins
import contextlib
import operator
import os
import sys
import time
from dataclasses import field
from typing import Any, cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeChar, SimTypePointer, SimTypeShort
from angr.sim_variable import SimStackVariable
from capstone.x86_const import X86_OP_MEM, X86_REG_BP, X86_REG_INVALID

from inertia.pipeline.structured_ast_query_index import StructuredAstQueryIndex8616, TaggedAssignmentAddressIndex8616
from inertia.semantics.carry_borrow_contracts import CarryBorrowKind8616

from .c_ast_utils import _same_c_expression_8616, iter_c_direct_children_8616
from .direct_stack_replay import (
    DirectStackMaterializationResult8616,
    DirectStackReplayOptions8616,
    execute_direct_stack_replay_8616,
)
from .direct_stack_segmented_projection import (
    SegmentedStackSourceProjection8616,
    projected_segmented_stack_assignment_present_8616,
)
from .real_mode_linear_branch_inserters import (
    _function_has_loopback_to_instruction_8616,
    _insert_at_do_while_body_start_8616,
    _insert_at_guarded_body_start_for_target_stack_move_8616,
    _insert_before_do_while_condition_8616,
    _insert_into_conditional_branch_for_direct_stack_move_8616,
    _prune_signed_idiv_auxiliary_insert_8616,
    _replace_post_call_cleanup_artifact_before_stack_move_8616,
    _replace_signed_idiv_remainder_artifact_assignment_8616,
)
from .real_mode_linear_contracts import (
    DirectStackMoveArtifactReplacementKind8616,
    DirectStackMoveExpressionOp8616,
    DirectStackMoveFact8616,
    DirectStackMoveFallbackDecision8616,
    DirectStackMoveSourceKind8616,
    DirectStackReloadFact8616,
    RealModeIndexedStackAddress8616,
    RealModeLinearStackAccess8616,
    StructuredAstValue,
    _boundary_tuple_8616,
    _DirectStackReloadPlacement8616,
    _materialized_store_fact_for_reload_8616,
    _record_direct_stack_move_lanes_8616,
    _stat_counter_8616,
    log,
)
from .real_mode_linear_expressions import (
    _bind_type_to_codegen_arch_8616,
    _candidate_functions_for_stack_facts_8616,
    _constant_value_8616,
    _dereference_access_width_bytes_8616,
    _direct_stack_move_fallback_decision_8616,
    _iter_structured_c_nodes_8616,
    _prototype_arg_type_for_bp_offset_8616,
    _strip_casts_8616,
    _type_for_access_width_8616,
)
from .real_mode_linear_incdec import (
    _direct_global_update_ordered_insns_8616,
    _DirectStackReloadFrame8616,
    _relocate_tagged_stack_move_before_proven_loop_8616,
)
from .real_mode_linear_loop_inserters import (
    _direct_stack_move_is_before_first_control_8616,
    _direct_stack_move_is_before_known_precontrol_8616,
    _insert_before_first_register_cvar_use_8616,
    _insert_before_first_stack_cvar_use_8616,
    _insert_before_first_stack_offset_use_8616,
    _insert_before_nearest_following_tagged_statement_8616,
    _node_reads_stack_cvar_8616,
)
from .real_mode_linear_low_half import (
    _call_name_from_expr_8616,
    _direct_stack_move_fact_key_8616,
    _direct_stack_move_materialized_fact_keys_8616,
    _prune_wide_call_return_carriers_8616,
    _prune_wide_call_return_decomposition_8616,
    _rebind_low_half_stack_reads_to_wide_cvar_8616,
    _reconcile_materialized_wide_call_return_assignment_8616,
    _record_direct_stack_move_evidence_8616,
    _resolve_existing_direct_stack_owner_cvar_8616,
    _same_stack_cvar_8616,
    _same_stack_low_half_cvar_8616,
    _same_stack_move_rhs_8616,
    _stack_cvar_identity_8616,
    _tree_has_assignment_for_instruction_addr_8616,
    _tree_has_materialized_signed_idiv_remainder_8616,
    _tree_has_zero_arg_call_return_assignment_8616,
)
from .real_mode_linear_mov_exprs import (
    _direct_stack_move_assignment_8616,
    _direct_stack_move_destination_expr_8616,
    _direct_stack_move_source_expr_8616,
    _resolve_direct_stack_update_cvar_8616,
    stack_cvar_for_stable_ss_linear_access_8616,
)
from .real_mode_linear_mov_facts import (
    _direct_stack_move_instruction_facts_for_codegen_8616,
    _direct_stack_reload_instruction_facts_8616,
    _stack_slot_has_intervening_direct_update_8616,
)
from .real_mode_linear_stack_cvars import _candidate_ins_addrs_8616, _expr_contains_function_call_8616
from .real_mode_linear_stack_offsets import _segment_base_name_8616
from .real_mode_linear_statement_prunes import (
    _insert_after_nearest_preceding_tagged_statement_8616,
    _insert_between_structured_siblings_8616,
    _prune_unsupported_function_pointer_stack_move_assignments_8616,
    _remove_consumed_signed_idiv_store_assignments_8616,
    _remove_duplicate_stack_move_assignments_8616,
    _restore_same_block_stack_move_order_8616,
    _tree_has_stack_move_assignment_8616,
    prune_frame_prologue_stack_assignments_8616,
)
from .real_mode_linear_tagged_replacers import (
    _c_expr_stack_offset_8616,
    _expr_reads_stack_offset_8616,
    _prune_inverse_stack_move_artifacts_8616,
    _reconcile_materialized_signed_idiv_call_order_8616,
    _replace_precontrol_stack_assignment_8616,
    _replace_tagged_call_statement_with_stack_assignment_8616,
    _replace_tagged_register_reload_assignment_8616,
    _replace_tagged_statement_assignment_8616,
)
from .register_variable_identity import register_cvar_name_8616 as _cvar_register_name_8616
from .register_variable_identity import register_cvar_names_8616
from .semantic_cast import (
    CSemanticCast8616,
    RequiredAssignmentCastReconcileStatus8616,
    reconcile_required_assignment_cast_8616,
)
from .stack_address_coordinates import consume_indexed_stack_frame_terms_8616
from .stack_aggregate_objects import materialize_stack_aggregate_objects_8616
from .stack_lowering_from_facts import _canonical_stack_offset_8616
from .stack_storage_evidence import alias_proves_private_stack_source_8616
from .stack_variable_coordinates import machine_bp_offset_for_stack_variable_8616
from .wide_call_output_assignment_replay import classify_authoritative_wide_call_output_projection_8616


def materialize_direct_stack_mov_instructions_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue | None = None,
    function: StructuredAstValue | None = None,
    *,
    allow_stack_slot_fallback: cython.bint = True,
    source_kinds: object = None,
    materialize_reloads: cython.bint = True,
) -> cython.bint:
    """Execute direct stack MOV lowering through its exact replay contract."""
    options = DirectStackReplayOptions8616(
        allow_stack_slot_fallback=allow_stack_slot_fallback,
        source_kind_values=(
            None
            if source_kinds is None
            else tuple(sorted(source_kind.value for source_kind in iter(source_kinds)))
        ),
        materialize_reloads=materialize_reloads,
    )
    return bool(
        execute_direct_stack_replay_8616(
            codegen,
            project,
            function,
            options,
            lambda resolved_function: DirectStackMaterializationResult8616(
                changed=_materialize_direct_stack_mov_instructions_impl_8616(
                    codegen,
                    project=project,
                    function=resolved_function,
                    allow_stack_slot_fallback=allow_stack_slot_fallback,
                    source_kinds=source_kinds,
                    materialize_reloads=materialize_reloads,
                )
            ),
        )
    )


@cython.ccall
def _tree_returns_expression_8616(root: object, expression: object) -> cython.bint:
    """Report whether a return statement of this C tree carries ``expression``.

    The comparison is structural (storage coordinates, operators, values), not by object:
    the pipeline regenerates a tree into equal nodes. A node that is not a C construct
    carries no return.
    """
    node: object
    if not isinstance(root, structured_c.CConstruct):
        return False
    seen: set[int] = set()
    pending: list[object] = [root]
    while pending:
        node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, structured_c.CReturn) and _same_c_expression_8616(node.retval, expression):
            return True
        pending.extend(iter_c_direct_children_8616(node))
    return False


@cython.ccall
def _fact_consumed_by_stack_byte_pair_return_8616(
    codegen: StructuredAstValue,
    root: object,
    fact: DirectStackMoveFact8616,
) -> cython.bint:
    """Report whether the stack byte-pair return owner consumed this exact byte store.

    That owner rebuilds the whole body as ``low | (high << 8)`` from two adjacent
    byte stores and publishes the tree it built, the returned expression and
    ``(instruction address, BP displacement)`` for both stores. The stores' values then
    live in the returned expression and their statements are gone by design, so a later
    run of this pass finds no assignment for them. The record holds for ``root`` only
    while ``root`` is that exact tree or a regenerated tree returning the same expression;
    any other tree proves its stores again. Only a byte store at the recorded instruction
    and BP slot is the consumed one.
    """
    record: object
    consumed: object
    entry: object
    # Dynamic angr codegen boundary: the record exists only after that owner ran.
    record = getattr(codegen, "_inertia_stack_byte_pair_return_consumed_stores_8616", None)
    if not isinstance(record, tuple) or len(record) != 3:
        return False
    if record[0] is not root and not _tree_returns_expression_8616(root, record[1]):
        return False
    consumed = record[2]
    if not isinstance(consumed, tuple) or not isinstance(fact.ins_addr, int) or fact.width != 1:
        return False
    for entry in builtins.iter(consumed):
        if not isinstance(entry, tuple) or len(entry) != 2:
            continue
        if (
            isinstance(entry[0], int)
            and isinstance(entry[1], int)
            and operator.eq(entry[0], fact.ins_addr)
            and operator.eq(entry[1], fact.dst_offset)
        ):
            return True
    return False


@cython.dataclasses.dataclass
class _DirectStackMovRun8616:
    """One direct-stack-MOV materialization pass over a structured function.

    Per-fact state lives on ``self`` and follows the original flat block
    scope: values assigned by one iteration remain visible to the next,
    exactly as loop-body locals did before the split.
    """

    codegen: StructuredAstValue
    project: StructuredAstValue
    function: StructuredAstValue
    root: StructuredAstValue
    stats: object
    debug_stack_noise: cython.bint
    facts: object
    allow_stack_slot_fallback: cython.bint
    materialize_reloads: cython.bint
    allow_unscoped_fallback_insert: cython.bint
    signed_idiv_remainder_fact_count: cython.longlong
    materialized_fact_keys: object
    materialized_facts: object
    source_expr_by_store_ins_addr: object
    changed: cython.bint = False
    lane_stats_before: object = field(default_factory=dict)
    timers: object = field(default_factory=dict)
    # Per-fact frame fields (assigned each iteration; not reset).
    fact: DirectStackMoveFact8616 | None = None
    fact_key: StructuredAstValue = None
    indexed_destination: cython.bint = False
    dst_cvar: StructuredAstValue = None
    dst_expr: StructuredAstValue = None
    source_expr: StructuredAstValue = None
    authoritative_wide_materialized: cython.bint = False
    materialized: cython.bint = False
    idiv_visible_guard_inserted: cython.bint = False
    inverse_pruned: StructuredAstValue = None
    call_statement_source_expr: StructuredAstValue = None
    call_order_reconciled: StructuredAstValue = None
    carrier_pruned: StructuredAstValue = None
    decomposition_pruned: StructuredAstValue = None
    current_type: StructuredAstValue = None
    dst_variable: StructuredAstValue = None
    fallback_assignment: StructuredAstValue = None
    relocated_assignment: StructuredAstValue = None
    relocated_count: cython.longlong = 0
    replay_pruned: StructuredAstValue = None
    source_type: StructuredAstValue = None
    tags: StructuredAstValue = None
    unified: StructuredAstValue = None
    visible_assignment: StructuredAstValue = None
    auxiliary_insert_count: cython.longlong = 0
    signed_idiv_assignment_present: cython.bint = False
    projected_segmented_source_present: cython.bint = False
    idiv_call_statement_materialized: cython.bint = False

    def _fact_begin_8616(self) -> cython.bint:
        """Prepare destination/source expressions for one direct-stack-MOV fact."""
        assert self.fact is not None
        self.root._inertia_stack_mov_assignment_already_present_8616 = False
        self.fact_key = _direct_stack_move_fact_key_8616(self.fact)
        self.indexed_destination = any(
            isinstance(index, int)
            for index in iter((
                self.fact.dst_index_global_displacement,
                self.fact.dst_index_stack_offset,
                self.fact.dst_index_immediate,
            ))
        )
        self.dst_cvar = (
            _resolve_existing_direct_stack_owner_cvar_8616(
                self.codegen,
                self.fact.dst_offset,
                self.fact.width,
                require_wider_owner=True,
            )
            if self.indexed_destination
            else None
        )
        if self.dst_cvar is None:
            self.dst_cvar = _resolve_direct_stack_update_cvar_8616(self.codegen, self.fact.dst_offset, self.fact.width)
        self.dst_expr = (
            _direct_stack_move_destination_expr_8616(self.codegen, self.fact, self.dst_cvar) if self.dst_cvar is not None else None
        )
        self.source_expr = _direct_stack_move_source_expr_8616(self.codegen, self.fact, self.dst_cvar)
        if self.dst_cvar is None or self.dst_expr is None or self.source_expr is None:
            self.stats["failure_count"] = int(self.stats.get("failure_count", 0) or 0) + 1
            return True
        self.authoritative_wide_materialized = False
        return False

    def _fact_wide_call_return_arm_8616(self) -> cython.bint:
        """Materialize the authoritative wide call-return stack-arith arm."""
        assert self.fact is not None
        if self.fact.source_kind is DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH:
            required_addresses = (
                self.fact.source_call_target,
                self.fact.source_call_ins_addr,
                self.fact.source_low_arith_ins_addr,
                self.fact.source_high_arith_ins_addr,
                self.fact.dst_high_ins_addr,
                self.fact.source_offset,
            )
            if not all(isinstance(address, int) for address in iter(required_addresses)):
                self.stats["failure_count"] = int(self.stats.get("failure_count", 0) or 0) + 1
                return True
            ownership = classify_authoritative_wide_call_output_projection_8616(

                self.codegen,
                callsite_addr=cast(int, self.fact.source_call_ins_addr),
                target_addr=cast(int, self.fact.source_call_target),
                kind=CarryBorrowKind8616.ADD_WITH_CARRY,
                source_offset=cast(int, self.fact.source_offset),
                destination_offset=self.fact.dst_offset,
                low_arithmetic_addr=cast(int, self.fact.source_low_arith_ins_addr),
                high_arithmetic_addr=cast(int, self.fact.source_high_arith_ins_addr),
                low_store_addr=self.fact.ins_addr,
                high_store_addr=cast(int, self.fact.dst_high_ins_addr),
            )
            if ownership.blocks_legacy_materialization:
                if not ownership.materialized:
                    self.stats["failure_count"] = int(self.stats.get("failure_count", 0) or 0) + 1
                    return True
                self.stats["authoritative_wide_owner_count"] = (
                    int(self.stats.get("authoritative_wide_owner_count", 0) or 0) + 1
                )
                self.authoritative_wide_materialized = True
        return False

    @cython.ccall
    def _stack_slot_type_rebind_allowed_8616(self) -> cython.bint:
        """Shared width/destination gate for short-signed stack-slot type rebinding."""
        assert self.fact is not None
        return (
            self.fact.width == 2
            and isinstance(self.dst_expr, structured_c.CVariable)
            and _prototype_arg_type_for_bp_offset_8616(self.codegen, self.fact.dst_offset) is None
        )

    @cython.ccall
    def _fact_stack_slot_sub_type_rebind_8616(self) -> None:
        """Rebind short-signed types for proven stack-slot subtraction stores."""
        assert self.fact is not None
        if (
            self.fact.source_kind is DirectStackMoveSourceKind8616.STACK_SLOT_BINARY_EXPR
            and self.fact.source_op is DirectStackMoveExpressionOp8616.SUB
            and self.fact.source_offset is not None
            and self._stack_slot_type_rebind_allowed_8616()
        ):
            self.source_type = _prototype_arg_type_for_bp_offset_8616(self.codegen, self.fact.source_offset)
            if isinstance(self.source_type, SimTypeShort) and bool(self.source_type.signed):
                self.source_type = _bind_type_to_codegen_arch_8616(self.codegen, self.source_type)
                if isinstance(self.source_expr, structured_c.CVariable):
                    self.source_expr.variable_type = self.source_type
                self.dst_expr.variable_type = self.source_type
            self.current_type = self.dst_expr.variable_type
            if not isinstance(self.current_type, SimTypeShort) or not bool(self.current_type.signed):
                self.dst_expr.variable_type = _bind_type_to_codegen_arch_8616(self.codegen, SimTypeShort(True))
                self.unified = getattr(getattr(self.codegen, "cfunc", None), "unified_local_vars", None)
                if isinstance(self.unified, dict):
                    self.dst_variable = self.dst_expr.variable
                    if self.dst_variable is not None:
                        self.unified[self.dst_variable] = {(self.dst_expr, self.dst_expr.variable_type)}

    @cython.ccall
    def _fact_stack_slot_type_rebind_8616(self) -> None:
        """Rebind short-signed types for proven stack-slot stores."""
        assert self.fact is not None
        if (
            self.fact.source_kind is DirectStackMoveSourceKind8616.STACK_SLOT
            and self._stack_slot_type_rebind_allowed_8616()
            and self.fact.source_offset is not None
            and self.fact.source_offset > 2
        ):
            self.source_type = _prototype_arg_type_for_bp_offset_8616(self.codegen, self.fact.source_offset)
            if isinstance(self.source_type, SimTypeShort) and bool(self.source_type.signed):
                self.source_type = _bind_type_to_codegen_arch_8616(self.codegen, self.source_type)
                if isinstance(self.source_expr, structured_c.CVariable):
                    self.source_expr.variable_type = self.source_type
                self.current_type = self.dst_expr.variable_type
                if not isinstance(self.current_type, SimTypeShort) or not bool(self.current_type.signed):
                    self.dst_expr.variable_type = self.source_type
                self.unified = getattr(getattr(self.codegen, "cfunc", None), "unified_local_vars", None)
                if isinstance(self.unified, dict):
                    self.dst_variable = self.dst_expr.variable
                    if self.dst_variable is not None:
                        self.unified[self.dst_variable] = {(self.dst_expr, self.dst_expr.variable_type)}

    @cython.ccall
    def _fact_inverse_prune_8616(self) -> None:
        """Prune inverse stack-move artifacts produced by this definition."""
        assert self.fact is not None
        self.inverse_pruned = _prune_inverse_stack_move_artifacts_8616(self.root, self.facts, self.fact, self.dst_cvar, self.source_expr)
        if self.inverse_pruned:
            self.stats["inverse_artifact_pruned_count"] = (
                int(self.stats.get("inverse_artifact_pruned_count", 0) or 0) + self.inverse_pruned
            )
            self.changed = True

    @cython.ccall
    def _fact_already_materialized_8616(self) -> cython.bint:
        """Skip or reconcile facts whose materialized form is already present."""
        if not (self.fact_key in self.materialized_fact_keys and not self.authoritative_wide_materialized):
            return False
        if self._fact_zero_arg_call_return_arm_8616():
            return True
        if self._fact_wide_return_reconcile_8616():
            return True
        if self._fact_signed_idiv_reconcile_8616():
            return True
        self._fact_replay_reconcile_8616()
        self._fact_semantic_cast_reconcile_8616()
        if self._fact_stale_evidence_recheck_8616():
            return True
        self.stats["stale_evidence_rematerialized_count"] = (
            int(self.stats.get("stale_evidence_rematerialized_count", 0) or 0) + 1
        )
        return False

    @cython.ccall
    def _fact_zero_arg_call_return_arm_8616(self) -> cython.bint:
        """Consume a zero-arg call-return fact already present in the tree."""
        assert self.fact is not None
        if (
            self.fact.source_kind
            is DirectStackMoveSourceKind8616.ZERO_ARG_CALL_RETURN
            and _tree_has_zero_arg_call_return_assignment_8616(
                self.root,
                self.project,
                self.fact,
                self.dst_cvar,
            )
        ):
            self.stats["already_materialized_count"] = (
                int(self.stats.get("already_materialized_count", 0) or 0) + 1
            )
            self.materialized_facts.append(self.fact)
            self.source_expr_by_store_ins_addr[int(self.fact.ins_addr)] = self.source_expr
            return True
        return False

    @cython.ccall
    def _fact_wide_return_reconcile_8616(self) -> cython.bint:
        """Reconcile an already-materialized wide call-return assignment."""
        assert self.fact is not None
        if self.fact.source_kind is DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH:
            reconciled, self.replay_pruned = _reconcile_materialized_wide_call_return_assignment_8616(
                self.root,
                self.project,
                self.fact,
                self.dst_cvar,
            )
            if reconciled:
                self.stats["already_materialized_count"] = (
                    int(self.stats.get("already_materialized_count", 0) or 0) + 1
                )
                if self.replay_pruned:
                    self.stats["wide_call_replay_pruned_count"] = (
                        int(self.stats.get("wide_call_replay_pruned_count", 0) or 0)
                        + self.replay_pruned
                    )
                    self.changed = True
                self.materialized_facts.append(self.fact)
                self.source_expr_by_store_ins_addr[int(self.fact.ins_addr)] = self.source_expr
                return True
        return False

    @cython.ccall
    def _fact_signed_idiv_reconcile_8616(self) -> cython.bint:
        """Reconcile an already-materialized signed-idiv call order."""
        assert self.fact is not None
        if self.fact.source_kind is DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER:
            self.call_order_reconciled, self.replay_pruned = (
                _reconcile_materialized_signed_idiv_call_order_8616(
                    self.root,
                    self.project,
                    self.codegen,
                    self.fact,
                    self.dst_cvar,
                )
            )
            if self.call_order_reconciled:
                self.stats["idiv_call_statement_materialized_count"] = (
                    int(
                        self.stats.get(
                            "idiv_call_statement_materialized_count",
                            0,
                        )
                        or 0
                    )
                    + 1
                )
                if self.replay_pruned:
                    self.stats["idiv_duplicate_store_pruned_count"] = (
                        int(
                            self.stats.get(
                                "idiv_duplicate_store_pruned_count",
                                0,
                            )
                            or 0
                        )
                        + self.replay_pruned
                    )
                self.changed = True
        return False

    @cython.ccall
    def _fact_replay_reconcile_8616(self) -> None:
        """Decide whether to replay reconciliation for idiv or segmented sources."""
        assert self.fact is not None
        self.signed_idiv_assignment_present = _tree_has_materialized_signed_idiv_remainder_8616(
            self.root,
            self.fact,
            self.dst_cvar,
        )
        self.projected_segmented_source_present = bool(
            self.fact.source_kind is DirectStackMoveSourceKind8616.SEGMENTED_MEMORY
            and self.fact.source_segment_name == "ds"
            and isinstance(self.fact.source_displacement, int)
            and isinstance(self.fact.source_index_offset, int)
            and isinstance(self.fact.source_index_shift, int)
            and isinstance(self.fact.source_access_width, int)
            and projected_segmented_stack_assignment_present_8616(
                self.codegen,
                self.root,
                SegmentedStackSourceProjection8616(
                    instruction_addr=self.fact.ins_addr,
                    destination_machine_bp_offset=self.fact.dst_offset,
                    destination_width=self.fact.width,
                    source_displacement=self.fact.source_displacement,
                    source_index_machine_bp_offset=self.fact.source_index_offset,
                    source_index_byte_scale=1 << self.fact.source_index_shift,
                    source_access_width=self.fact.source_access_width,
                ),
            )
        )
        replay_reconciled = False
        if not self.signed_idiv_assignment_present and not self.projected_segmented_source_present:
            replay_reconciled = _replace_tagged_statement_assignment_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.replacement_factory_8616,
                remove_duplicate_tagged_assignments=True,
            )
        if replay_reconciled:
            self.stats["stale_evidence_rematerialized_count"] = (
                int(self.stats.get("stale_evidence_rematerialized_count", 0) or 0) + 1
            )
            self.changed = True

    def _fact_semantic_cast_reconcile_8616(self) -> None:
        """Reconcile semantic-cast sources with their materialized forms."""
        assert self.fact is not None
        if isinstance(self.source_expr, CSemanticCast8616):
            cast_result = reconcile_required_assignment_cast_8616(
                self.root,
                self.replacement_factory_8616({"ins_addr": self.fact.ins_addr}),
                same_destination=_same_stack_cvar_8616,
                same_source=lambda actual, expected: (
                    _same_stack_move_rhs_8616(actual, expected)
                    or _same_stack_low_half_cvar_8616(expected, actual)
                ),
            )
            self.stats["semantic_cast_candidate_count"] = (
                int(self.stats.get("semantic_cast_candidate_count", 0) or 0)
                + cast_result.candidate_count
            )
            self.stats["semantic_cast_assignment_count"] = (
                int(self.stats.get("semantic_cast_assignment_count", 0) or 0)
                + cast_result.assignment_count
            )
            self.stats["semantic_cast_destination_count"] = (
                int(self.stats.get("semantic_cast_destination_count", 0) or 0)
                + cast_result.destination_count
            )
            if cast_result.changed:
                self.stats["semantic_cast_reconciled_count"] = (
                    int(self.stats.get("semantic_cast_reconciled_count", 0) or 0)
                    + 1
                )
                self.changed = True
            elif (
                cast_result.status
                is RequiredAssignmentCastReconcileStatus8616.ALREADY_PRESENT
            ):
                self.stats["semantic_cast_already_present_count"] = (
                    int(
                        self.stats.get(
                            "semantic_cast_already_present_count",
                            0,
                        )
                        or 0
                    )
                    + 1
                )
            elif (
                cast_result.status
                is RequiredAssignmentCastReconcileStatus8616.AMBIGUOUS
            ):
                self.stats["semantic_cast_ambiguous_count"] = (
                    int(self.stats.get("semantic_cast_ambiguous_count", 0) or 0)
                    + 1
                )
            elif (
                cast_result.status
                is RequiredAssignmentCastReconcileStatus8616.NO_MATCH
            ):
                self.stats["semantic_cast_no_match_count"] = (
                    int(self.stats.get("semantic_cast_no_match_count", 0) or 0)
                    + 1
                )

    @cython.ccall
    def _fact_stale_evidence_recheck_8616(self) -> cython.bint:
        """Recheck stale evidence and rematerialize when the write vanished."""
        assert self.fact is not None
        if _tree_has_stack_move_assignment_8616(
            self.root,
            self.dst_expr,
            self.source_expr,
        ) or self.signed_idiv_assignment_present or self.projected_segmented_source_present:
            if (
                self.fact.source_kind
                is DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER
            ):
                self.auxiliary_insert_count = (
                    _prune_signed_idiv_auxiliary_insert_8616(
                        self.root,
                        self.project,
                        self.fact,
                    )
                )
                if self.auxiliary_insert_count:
                    self.stats["idiv_auxiliary_insert_pruned_count"] = (
                        int(
                            self.stats.get(
                                "idiv_auxiliary_insert_pruned_count",
                                0,
                            )
                            or 0
                        )
                        + self.auxiliary_insert_count
                    )
                    self.changed = True
            if self.fact.source_kind is DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH:
                self.carrier_pruned = _prune_wide_call_return_carriers_8616(
                    self.root,
                    self.project,
                    self.fact,
                    self.dst_cvar,
                )
                if self.carrier_pruned:
                    self.stats["wide_call_carrier_pruned_count"] = (
                        int(self.stats.get("wide_call_carrier_pruned_count", 0) or 0) + self.carrier_pruned
                    )
                    self.changed = True
                self.decomposition_pruned = _prune_wide_call_return_decomposition_8616(
                    self.root,
                    self.project,
                    self.fact,
                )
                if self.decomposition_pruned:
                    self.stats["wide_call_decomposition_pruned_count"] = (
                        int(self.stats.get("wide_call_decomposition_pruned_count", 0) or 0)
                        + self.decomposition_pruned
                    )
                    self.changed = True
            if (
                self.fact.source_kind is DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT
                and _restore_same_block_stack_move_order_8616(
                    self.root,
                    self.codegen,
                    self.project,
                    self.function,
                    self.fact,
                    self.dst_expr,
                    self.source_expr,
                )
            ):
                self.stats["same_block_stack_move_order_restored_count"] = (
                    int(self.stats.get("same_block_stack_move_order_restored_count", 0) or 0) + 1
                )
                self.changed = True
            self.stats["already_materialized_count"] = int(self.stats.get("already_materialized_count", 0) or 0) + 1
            self.materialized_facts.append(self.fact)
            self.source_expr_by_store_ins_addr[int(self.fact.ins_addr)] = self.source_expr
            return True
        return False

    @cython.ccall
    def _fact_classified_8616(self) -> None:
        """Record the fact as classified and seed materialization state."""
        self.stats["classified_fact_count"] = int(self.stats.get("classified_fact_count", 0) or 0) + 1
        self.materialized = self.authoritative_wide_materialized

        self.idiv_visible_guard_inserted = False

    @cython.ccall
    def _fact_stack_slot_expr_arm_8616(self) -> None:
        """Materialize STACK_SLOT_EXPR facts into structured stack stores."""
        call_assignment: object
        placement_service: object
        assert self.fact is not None
        if self.fact.source_kind is DirectStackMoveSourceKind8616.STACK_SLOT_EXPR:
            if self.allow_stack_slot_fallback:
                self.visible_assignment = _direct_stack_move_assignment_8616(
                    self.codegen,
                    self.dst_cvar,
                    self.source_expr,
                    tags={"ins_addr": self.fact.ins_addr},
                )
                placement_service = getattr(
                    self.codegen,
                    "_inertia_direct_stack_move_branch_placement_service_8616",
                    None,
                )
                if callable(placement_service):
                    self.materialized = bool(placement_service(self.fact, self.visible_assignment))
                if (
                    not self.materialized
                    and _direct_stack_move_is_before_known_precontrol_8616(
                        self.root,
                        self.project,
                        self.function,
                        self.fact.ins_addr,
                    )
                ):
                    self.materialized = _replace_precontrol_stack_assignment_8616(
                        self.root,
                        self.dst_cvar,
                        self.visible_assignment,
                        insert_before_control_when_no_match=True,
                    )
                if not self.materialized and _insert_before_first_stack_cvar_use_8616(
                    self.root,
                    self.visible_assignment,
                    prefer_outer_control_read=True,
                ):
                    self.materialized = True
                    self.changed = True
            self.materialized = (
                _replace_tagged_statement_assignment_8616(
                    self.root,
                    self.project,
                    self.fact.ins_addr,
                    self.replacement_factory_8616,
                )
                or self.materialized
            )
        elif self.fact.source_kind in {
            DirectStackMoveSourceKind8616.ZERO_ARG_CALL_RETURN,
            DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH,
        }:
            # A call-return stack store consumes the call carrier. Generic
            # replacement would retain that carrier and duplicate the call.
            if not self.materialized:
                call_assignment = _replace_tagged_call_statement_with_stack_assignment_8616(
                    self.root,
                    self.project,
                    self.fact.source_call_ins_addr,
                    self.fact.source_call_name,
                    self.replacement_factory_8616,
                    call_target=self.fact.source_call_target,
                )
                self.materialized = call_assignment is not None
                if self.materialized:
                    counter = (
                        "zero_arg_call_return_statement_materialized_count"
                        if self.fact.source_kind is DirectStackMoveSourceKind8616.ZERO_ARG_CALL_RETURN
                        else "wide_call_statement_materialized_count"
                    )
                    self.stats[counter] = int(self.stats.get(counter, 0) or 0) + 1
                    self.changed = True
        else:
            self.visible_assignment = self.replacement_factory_8616({"ins_addr": self.fact.ins_addr})
            placement_service = getattr(
                self.codegen,
                "_inertia_direct_stack_move_branch_placement_service_8616",
                None,
            )
            self.materialized = bool(
                callable(placement_service)
                and placement_service(self.fact, self.visible_assignment)
            )
            tagged_materialized = (
                False
                if self.materialized
                else _replace_tagged_statement_assignment_8616(
                    self.root,
                    self.project,
                    self.fact.ins_addr,
                    self.replacement_factory_8616,
                    remove_duplicate_tagged_assignments=True,
                )
            )
            self.materialized = tagged_materialized or self.materialized
            if (
                tagged_materialized
                and self.fact.source_kind
                in {
                    DirectStackMoveSourceKind8616.STACK_SLOT,
                    DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
                }
                and _insert_into_conditional_branch_for_direct_stack_move_8616(
                    self.root,
                    self.project,
                    self.function,
                    self.fact.ins_addr,
                    self.replacement_factory_8616({"ins_addr": self.fact.ins_addr}),
                    relocate_tagged_assignment=True,
                )
            ):
                self.stats["conditional_branch_relocated_count"] = (
                    int(self.stats.get("conditional_branch_relocated_count", 0) or 0) + 1
                )
                self.changed = True

    @cython.ccall
    def _fact_signed_idiv_arm_8616(self) -> cython.bint:
        """Materialize SIGNED_IDIV_REMAINDER facts with call-statement bridging."""
        assert self.fact is not None
        if self.fact.source_kind is not DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER:
            return False
        self.call_statement_source_expr = self.source_expr
        if not _expr_contains_function_call_8616(self.call_statement_source_expr):
            self.call_statement_source_expr = _direct_stack_move_source_expr_8616(
                self.codegen,
                self.fact,
                self.dst_cvar,
                reuse_call_result=False,
            )
        self.idiv_call_statement_materialized = False
        self._idiv_call_statement_materialize_8616()
        self._idiv_direct_materialize_8616()
        self._idiv_guard_or_recheck_8616()
        self._idiv_artifact_tail_8616()
        self._idiv_finalize_8616()
        return False

    @cython.ccall
    def _idiv_call_statement_materialize_8616(self) -> None:
        """Bridge the signed-idiv call statement into a stack assignment."""
        idiv_call_assignment: object
        assert self.fact is not None
        if self.call_statement_source_expr is not None and _expr_contains_function_call_8616(self.call_statement_source_expr):
            idiv_call_assignment = _replace_tagged_call_statement_with_stack_assignment_8616(
                self.root,
                self.project,
                self.fact.source_call_ins_addr,
                self.fact.source_call_name,
                self.call_statement_replacement_factory_8616,
                call_target=self.fact.source_call_target,
            )
            self.idiv_call_statement_materialized = idiv_call_assignment is not None
            if self.idiv_call_statement_materialized:
                self.stats["idiv_call_statement_materialized_count"] = (
                    int(self.stats.get("idiv_call_statement_materialized_count", 0) or 0) + 1
                )
                duplicate_store_count = (
                    _remove_consumed_signed_idiv_store_assignments_8616(
                        self.root,
                        self.project,
                        self.fact,
                        self.dst_cvar,
                        idiv_call_assignment,
                    )
                )
                duplicate_store_count += _remove_duplicate_stack_move_assignments_8616(
                    self.root,
                    self.project,
                    self.fact.ins_addr,
                    self.dst_cvar,
                    self.call_statement_source_expr,
                    idiv_call_assignment,
                )
                if duplicate_store_count:
                    self.stats["idiv_duplicate_store_pruned_count"] = (
                        int(self.stats.get("idiv_duplicate_store_pruned_count", 0) or 0)
                        + duplicate_store_count
                    )
                self.materialized = True
                self.changed = True

    @cython.ccall
    def _idiv_direct_materialize_8616(self) -> None:
        """Materialize the signed-idiv remainder when no call statement was bridged."""
        artifact_materialized: object
        if not self.idiv_call_statement_materialized:
            artifact_materialized = _replace_signed_idiv_remainder_artifact_assignment_8616(
                self.root,
                self.dst_cvar,
                self.replacement_factory_8616,
                allow_unique_stack_lhs_bridge=self.signed_idiv_remainder_fact_count == 1,
            )
            if artifact_materialized is not None:
                self.stats["idiv_artifact_materialized_count"] = (
                    int(self.stats.get("idiv_artifact_materialized_count", 0) or 0) + 1
                )
                if (
                    artifact_materialized
                    is DirectStackMoveArtifactReplacementKind8616.UNIQUE_SIGNED_IDIV_STACK_ARTIFACT
                ):
                    self.stats["idiv_artifact_stack_lhs_bridge_count"] = (
                        int(self.stats.get("idiv_artifact_stack_lhs_bridge_count", 0) or 0) + 1
                    )
                self.materialized = True

    @cython.ccall
    def _idiv_guard_or_recheck_8616(self) -> None:
        """Apply the visible-guard placement for the signed-idiv remainder."""
        assert self.fact is not None
        if not self.materialized:
            self.visible_assignment = _direct_stack_move_assignment_8616(
                self.codegen,
                self.dst_cvar,
                self.source_expr,
                tags={"ins_addr": self.fact.ins_addr},
            )
            if _insert_before_first_stack_cvar_use_8616(
                self.root,
                self.visible_assignment,
                ignore_existing_assignment=True,
            ):
                self.stats["idiv_remainder_visible_use_guard_count"] = (
                    int(self.stats.get("idiv_remainder_visible_use_guard_count", 0) or 0) + 1
                )
                self.idiv_visible_guard_inserted = True
                self.materialized = True
                self.changed = True

    @cython.ccall
    def _idiv_artifact_tail_8616(self) -> None:
        """Record signed-idiv artifact counters for the materialization arm."""
        assert self.fact is not None
        if (
            self.materialized
            and not self.idiv_visible_guard_inserted
            and not self.idiv_call_statement_materialized
            and not _expr_contains_function_call_8616(self.source_expr)
        ):
            self.visible_assignment = _direct_stack_move_assignment_8616(
                self.codegen,
                self.dst_cvar,
                self.source_expr,
                tags={"ins_addr": self.fact.ins_addr},
            )
            if _insert_before_first_stack_cvar_use_8616(
                self.root,
                self.visible_assignment,
                ignore_existing_assignment=True,
            ):
                self.stats["idiv_remainder_visible_use_guard_count"] = (
                    int(self.stats.get("idiv_remainder_visible_use_guard_count", 0) or 0) + 1
                )
                self.changed = True

    @cython.ccall
    def _idiv_finalize_8616(self) -> None:
        """Finalize the signed-idiv arm bookkeeping."""
        assert self.fact is not None
        if self.materialized:
            self.auxiliary_insert_count = _prune_signed_idiv_auxiliary_insert_8616(
                self.root,
                self.project,
                self.fact,
            )
            if self.auxiliary_insert_count:
                self.stats["idiv_auxiliary_insert_pruned_count"] = (
                    int(self.stats.get("idiv_auxiliary_insert_pruned_count", 0) or 0)
                    + self.auxiliary_insert_count
                )
                self.changed = True

    @cython.ccall
    def _fact_generic_materialize_8616(self) -> cython.bint:
        """Materialize facts that still need a direct assignment."""
        if not self.materialized:
            if self._fact_reconcile_existing_assignment_8616():
                return True
            self._fact_tagged_fallback_gate_8616()
            self._fact_immediate_source_arm_8616()
            self._fact_kind_fallback_chain_8616()
        return False

    @cython.ccall
    def _fact_reconcile_existing_assignment_8616(self) -> cython.bint:
        """Consume a fact whose stack-move assignment already exists in the tree."""
        assert self.fact is not None
        if _tree_has_stack_move_assignment_8616(self.root, self.dst_expr, self.source_expr) or (
            self.fact.source_kind
            is DirectStackMoveSourceKind8616.ZERO_ARG_CALL_RETURN
            and _tree_has_zero_arg_call_return_assignment_8616(
                self.root,
                self.project,
                self.fact,
                self.dst_cvar,
            )
        ):
            if self.fact.source_kind is DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER:
                self.call_order_reconciled, self.replay_pruned = (
                    _reconcile_materialized_signed_idiv_call_order_8616(
                        self.root,
                        self.project,
                        self.codegen,
                        self.fact,
                        self.dst_cvar,
                    )
                )
                if self.call_order_reconciled:
                    self.stats["idiv_call_statement_materialized_count"] = (
                        int(self.stats.get("idiv_call_statement_materialized_count", 0) or 0)
                        + 1
                    )
                    if self.replay_pruned:
                        self.stats["idiv_duplicate_store_pruned_count"] = (
                            int(self.stats.get("idiv_duplicate_store_pruned_count", 0) or 0)
                            + self.replay_pruned
                        )
                    self.changed = True
                self.auxiliary_insert_count = _prune_signed_idiv_auxiliary_insert_8616(
                    self.root,
                    self.project,
                    self.fact,
                )
                if self.auxiliary_insert_count:
                    self.stats["idiv_auxiliary_insert_pruned_count"] = (
                        int(self.stats.get("idiv_auxiliary_insert_pruned_count", 0) or 0)
                        + self.auxiliary_insert_count
                    )
                    self.changed = True
            if (
                self.fact.source_kind
                in {
                    DirectStackMoveSourceKind8616.STACK_SLOT,
                    DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
                }
                and _insert_into_conditional_branch_for_direct_stack_move_8616(
                    self.root,
                    self.project,
                    self.function,
                    self.fact.ins_addr,
                    self.replacement_factory_8616({"ins_addr": self.fact.ins_addr}),
                    relocate_tagged_assignment=True,
                )
            ):
                self.stats["conditional_branch_relocated_count"] = (
                    int(self.stats.get("conditional_branch_relocated_count", 0) or 0) + 1
                )
                self.changed = True
            if (
                self.fact.source_kind is DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT
                and _restore_same_block_stack_move_order_8616(
                    self.root,
                    self.codegen,
                    self.project,
                    self.function,
                    self.fact,
                    self.dst_expr,
                    self.source_expr,
                )
            ):
                self.stats["same_block_stack_move_order_restored_count"] = (
                    int(self.stats.get("same_block_stack_move_order_restored_count", 0) or 0) + 1
                )
                self.changed = True
            if (
                self.fact.source_kind
                in {
                    DirectStackMoveSourceKind8616.IMMEDIATE,
                    DirectStackMoveSourceKind8616.STACK_SLOT,
                    DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
                    DirectStackMoveSourceKind8616.GLOBAL_EXPR,
                    DirectStackMoveSourceKind8616.SEGMENTED_MEMORY,
                }
                and not _function_has_loopback_to_instruction_8616(self.function, self.project, self.fact.ins_addr)
            ):
                self.relocated_assignment = _direct_stack_move_assignment_8616(
                    self.codegen,
                    self.dst_cvar,
                    self.source_expr,
                    tags={"inertia_relocated_from_ins_addr": self.fact.ins_addr},
                )
                self.relocated_count = _relocate_tagged_stack_move_before_proven_loop_8616(
                    self.root,
                    self.project,
                    self.function,
                    self.fact.ins_addr,
                    self.dst_cvar,
                    self.source_expr,
                    self.relocated_assignment,
                )
                if self.relocated_count:
                    self.stats["read_before_tagged_assignment_relocated_count"] = (
                        int(self.stats.get("read_before_tagged_assignment_relocated_count", 0) or 0)
                        + self.relocated_count
                    )
                    self.changed = True
            self.root._inertia_stack_mov_assignment_already_present_8616 = True
            self.stats["already_materialized_count"] = int(self.stats.get("already_materialized_count", 0) or 0) + 1
            self.materialized_facts.append(self.fact)
            self.materialized_fact_keys.add(self.fact_key)
            _record_direct_stack_move_evidence_8616(self.codegen, self.fact)
            self.source_expr_by_store_ins_addr[int(self.fact.ins_addr)] = self.source_expr
            return True
        return False

    @cython.ccall
    def _fact_tagged_fallback_gate_8616(self) -> None:
        """Apply the tagged-statement placement gate before direct insertion."""
        assert self.fact is not None
        if _tree_has_assignment_for_instruction_addr_8616(self.root, self.project, self.fact.ins_addr):
            self.stats["tagged_non_stack_assignment_conflict_count"] = (
                int(self.stats.get("tagged_non_stack_assignment_conflict_count", 0) or 0) + 1
            )
        self.fallback_assignment = _direct_stack_move_assignment_8616(
            self.codegen,
            self.dst_expr,
            self.source_expr,
            tags={"ins_addr": self.fact.ins_addr},
        )

    @cython.ccall
    def _fact_immediate_source_arm_8616(self) -> None:
        """Place IMMEDIATE-source stores around proven loop/precontrol positions."""
        branch_placement_service: object
        assert self.fact is not None
        if self.fact.source_kind in {
            DirectStackMoveSourceKind8616.STACK_SLOT,
            DirectStackMoveSourceKind8616.STACK_SLOT_EXPR,
            DirectStackMoveSourceKind8616.STACK_SLOT_BINARY_EXPR,
            DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
        }:
            # Dynamic service boundary: Structuring owns CFG placement,
            # while Lowering owns the exact assignment passed to it.
            branch_placement_service = getattr(
                self.codegen,
                "_inertia_direct_stack_move_branch_placement_service_8616",
                None,
            )
            if callable(branch_placement_service):
                self.materialized = bool(
                    branch_placement_service(self.fact, self.fallback_assignment)
                )

    @cython.ccall
    def _fact_kind_fallback_chain_8616(self) -> None:
        """Run the per-source-kind fallback placement chain."""
        assert self.fact is not None
        if self.fact.source_kind is DirectStackMoveSourceKind8616.IMMEDIATE:
            self._fallback_immediate_arm_8616()
        elif self.fact.source_kind is DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH:
            self._fallback_wide_call_arm_8616()
        elif self.fact.source_kind in {DirectStackMoveSourceKind8616.STACK_SLOT, DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT} and self.allow_stack_slot_fallback:
            self._fallback_stack_slot_arm_8616()
        elif self.fact.source_kind is DirectStackMoveSourceKind8616.STACK_SLOT_EXPR and self.allow_stack_slot_fallback:
            self._fallback_stack_slot_expr_arm_8616()
        elif self.fact.source_kind in {DirectStackMoveSourceKind8616.GLOBAL_EXPR, DirectStackMoveSourceKind8616.GLOBAL_MINUS_STACK_SLOT, DirectStackMoveSourceKind8616.GLOBAL_MINUS_SEGMENTED_MEMORY} and self.allow_stack_slot_fallback:
            self._fallback_global_expr_arm_8616()
        elif self.fact.source_kind is DirectStackMoveSourceKind8616.SEGMENTED_MEMORY:
            self._fallback_segmented_refusal_8616()

    @cython.ccall
    def _fallback_immediate_arm_8616(self) -> None:
        """Run the IMMEDIATE fallback placement chain."""
        assert self.fact is not None
        repeats_at_loop_entry = _function_has_loopback_to_instruction_8616(
            self.function, self.project, self.fact.ins_addr
        )
        is_proven_precontrol = _direct_stack_move_is_before_known_precontrol_8616(
            self.root, self.project, self.function, self.fact.ins_addr
        )
        if repeats_at_loop_entry:
            self.materialized = _insert_at_do_while_body_start_8616(
                self.root,
                self.project,
                self.function,
                self.fact.ins_addr,
                self.fallback_assignment,
            )
        elif is_proven_precontrol:
            self.materialized = _insert_before_first_stack_cvar_use_8616(self.root, self.fallback_assignment)
            if not self.materialized:
                self.materialized = _replace_precontrol_stack_assignment_8616(
                    self.root,
                    self.dst_cvar,
                    self.fallback_assignment,
                    insert_before_control_when_no_match=True,
                )
        if not self.materialized and not is_proven_precontrol:
            self.materialized = _insert_into_conditional_branch_for_direct_stack_move_8616(
                self.root,
                self.project,
                self.function,
                self.fact.ins_addr,
                self.fallback_assignment,
            )
        if not self.materialized and _direct_stack_move_is_before_first_control_8616(
            self.root, self.project, self.fact.ins_addr
        ):
            self.materialized = _replace_precontrol_stack_assignment_8616(
                self.root,
                self.dst_cvar,
                self.fallback_assignment,
                insert_before_control_when_no_match=is_proven_precontrol,
            )
        if not self.materialized:
            self.materialized = _insert_after_nearest_preceding_tagged_statement_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.fallback_assignment,
                function=self.function,
                require_known_block=True,
            )
        if not self.materialized and self.allow_unscoped_fallback_insert:
            self.materialized = _insert_before_nearest_following_tagged_statement_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.fallback_assignment,
            )

    @cython.ccall
    def _fallback_wide_call_arm_8616(self) -> None:
        """Run the WIDE_CALL_RETURN_STACK_ARITH fallback placement."""
        self.materialized = _replace_precontrol_stack_assignment_8616(
            self.root,
            self.dst_cvar,
            self.fallback_assignment,
            allow_low_half_lhs=True,
        )

    @cython.ccall
    def _fallback_stack_slot_arm_8616(self) -> None:
        """Run the STACK_SLOT/STACK_AGGREGATE_ELEMENT fallback chain."""
        assert self.fact is not None
        if not self.materialized:
            self.materialized = _insert_at_do_while_body_start_8616(
                self.root,
                self.project,
                self.function,
                self.fact.ins_addr,
                self.fallback_assignment,
            )
        if _direct_stack_move_is_before_known_precontrol_8616(self.root, self.project, self.function, self.fact.ins_addr):
            self.materialized = self.materialized or _replace_precontrol_stack_assignment_8616(
                self.root, self.dst_cvar, self.fallback_assignment, insert_before_control_when_no_match=True
            )
        if not self.materialized:
            self.materialized = _replace_post_call_cleanup_artifact_before_stack_move_8616(
                self.root,
                self.project,
                self.function,
                self.fact.ins_addr,
                self.fallback_assignment,
            )
        if not self.materialized:
            self.materialized = _insert_at_guarded_body_start_for_target_stack_move_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.fallback_assignment,
            )
        if not self.materialized:
            self.materialized = _insert_after_nearest_preceding_tagged_statement_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.fallback_assignment,
                function=self.function,
                require_known_block=True,
                refuse_loop_container_predecessor=True,
            )
        if not self.materialized:
            self.materialized = _insert_before_do_while_condition_8616(
                self.root, self.project, self.fact.ins_addr, self.fallback_assignment
            )
        if not self.materialized:
            self.materialized = _insert_before_nearest_following_tagged_statement_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.fallback_assignment,
                prefer_loop_container=True,
            )
        if not self.materialized:
            self.materialized = _insert_before_first_stack_cvar_use_8616(
                self.root,
                self.fallback_assignment,
            )
        if not self.materialized and self.allow_unscoped_fallback_insert:
            self.materialized = _insert_after_nearest_preceding_tagged_statement_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.fallback_assignment,
                function=self.function,
            )

    @cython.ccall
    def _fallback_stack_slot_expr_arm_8616(self) -> None:
        """Run the STACK_SLOT_EXPR fallback placement chain."""
        assert self.fact is not None
        if _direct_stack_move_is_before_known_precontrol_8616(self.root, self.project, self.function, self.fact.ins_addr):
            self.materialized = _replace_precontrol_stack_assignment_8616(
                self.root,
                self.dst_cvar,
                self.fallback_assignment,
                insert_before_control_when_no_match=True,
            )
        if not self.materialized:
            self.materialized = _insert_before_first_stack_cvar_use_8616(self.root, self.fallback_assignment)
        if not self.materialized and self.allow_unscoped_fallback_insert:
            self.materialized = _insert_before_nearest_following_tagged_statement_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.fallback_assignment,
            )

    @cython.ccall
    def _fallback_global_expr_arm_8616(self) -> None:
        """Run the GLOBAL_* fallback placement chain."""
        assert self.fact is not None
        self.materialized = _insert_between_structured_siblings_8616(
            self.root,
            self.project,
            self.fact.ins_addr,
            self.fallback_assignment,
        )
        if (
            not self.materialized
            and _direct_stack_move_is_before_known_precontrol_8616(
                self.root,
                self.project,
                self.function,
                self.fact.ins_addr,
            )
        ):
            self.materialized = _replace_precontrol_stack_assignment_8616(
                self.root,
                self.dst_cvar,
                self.fallback_assignment,
                insert_before_control_when_no_match=True,
            )
        if not self.materialized:
            self.materialized = _insert_before_first_stack_cvar_use_8616(self.root, self.fallback_assignment)
        if not self.materialized and self.allow_unscoped_fallback_insert:
            self.materialized = _insert_before_nearest_following_tagged_statement_8616(
                self.root,
                self.project,
                self.fact.ins_addr,
                self.fallback_assignment,
            )

    @cython.ccall
    def _fallback_segmented_refusal_8616(self) -> None:
        """Refuse unscoped segmented-memory placement."""
        # Structuring owns CFG scope through the placement service above.
        # Refuse here when no exact owner accepted the Lowering-built value.
        self.stats["segmented_memory_scope_refused_count"] = (
            int(self.stats.get("segmented_memory_scope_refused_count", 0) or 0)
            + int(not self.materialized)
        )

    @cython.ccall
    def _fact_materialize_fallback_8616(self) -> cython.bint:
        """Apply the last-resort materialization fallback for a fact."""
        assert self.fact is not None
        if not self.materialized:
            if bool(getattr(self.root, "_inertia_stack_mov_assignment_already_present_8616", False)):
                self.stats["already_materialized_count"] = int(self.stats.get("already_materialized_count", 0) or 0) + 1
                self.materialized_facts.append(self.fact)
                self.source_expr_by_store_ins_addr[int(self.fact.ins_addr)] = self.source_expr
                return True
            if _fact_consumed_by_stack_byte_pair_return_8616(self.codegen, self.root, self.fact):
                # The pair-return owner folded this store into the returned word and
                # dropped its statement: materialized by this pass earlier, not lost.
                if self.debug_stack_noise:
                    log.warning(
                        "[direct-stack-mov] consumed-by-pair-return ins=%s dst=%s",
                        self.fact.ins_addr, self.fact.dst_offset,
                    )
                self.stats["already_materialized_count"] = int(self.stats.get("already_materialized_count", 0) or 0) + 1
                self.stats["consumed_by_byte_pair_return_count"] = (
                    int(self.stats.get("consumed_by_byte_pair_return_count", 0) or 0) + 1
                )
                return True
            self.stats["failure_count"] = int(self.stats.get("failure_count", 0) or 0) + 1
            if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
                log.warning(
                    "[direct-stack-mov] refused ins=%#x dst=%s source_kind=%s source_value=%s "
                    "source_offset=%s reads_dst=%s reasons=%s",
                    self.fact.ins_addr,
                    _stack_cvar_identity_8616(self.dst_cvar),
                    self.fact.source_kind.name,
                    self.fact.source_value,
                    self.fact.source_offset,
                    _node_reads_stack_cvar_8616(self.root, self.dst_cvar),
                    getattr(self.root, "_inertia_stack_mov_refused_reasons_8616", ()),
                )
            return True
        return False

    @cython.ccall
    def _fact_aggregate_order_restore_8616(self) -> None:
        """Restore same-block stack-move ordering for aggregate elements."""
        assert self.fact is not None
        if (
            self.fact.source_kind is DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT
            and _restore_same_block_stack_move_order_8616(
                self.root,
                self.codegen,
                self.project,
                self.function,
                self.fact,
                self.dst_expr,
                self.source_expr,
            )
        ):
            self.stats["same_block_stack_move_order_restored_count"] = (
                int(self.stats.get("same_block_stack_move_order_restored_count", 0) or 0) + 1
            )
            self.changed = True

    @cython.ccall
    def _fact_immediate_group_arm_8616(self) -> None:
        """Handle immediate and aggregate source-kind materialization details."""
        assert self.fact is not None
        if self.fact.source_kind in {
            DirectStackMoveSourceKind8616.IMMEDIATE,
            DirectStackMoveSourceKind8616.STACK_SLOT,
            DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
            DirectStackMoveSourceKind8616.GLOBAL_EXPR,
            DirectStackMoveSourceKind8616.SEGMENTED_MEMORY,
        } and not _function_has_loopback_to_instruction_8616(self.function, self.project, self.fact.ins_addr):
            self.relocated_assignment = _direct_stack_move_assignment_8616(
                self.codegen,
                self.dst_cvar,
                self.source_expr,
                tags={"inertia_relocated_from_ins_addr": self.fact.ins_addr},
            )
            self.relocated_count = _relocate_tagged_stack_move_before_proven_loop_8616(
                self.root,
                self.project,
                self.function,
                self.fact.ins_addr,
                self.dst_cvar,
                self.source_expr,
                self.relocated_assignment,
            )
            if self.relocated_count:
                self.stats["read_before_tagged_assignment_relocated_count"] = (
                    int(self.stats.get("read_before_tagged_assignment_relocated_count", 0) or 0) + self.relocated_count
                )
                self.changed = True

    @cython.ccall
    def _fact_sign_extend_guard_8616(self) -> None:
        """Insert visible-use guards for sign-extended stack-slot stores."""
        assert self.fact is not None
        if (
            self.fact.source_kind is DirectStackMoveSourceKind8616.STACK_SLOT
            and self.allow_stack_slot_fallback
            and self.fact.source_sign_extend
            and isinstance(self.fact.source_access_width, int)
            and self.fact.source_access_width < self.fact.width
        ):
            self.visible_assignment = _direct_stack_move_assignment_8616(
                self.codegen,
                self.dst_cvar,
                self.source_expr,
                tags={"ins_addr": self.fact.ins_addr},
            )
            target_offset = _c_expr_stack_offset_8616(self.dst_cvar)
            visible_assignment_available = (
                _insert_before_first_stack_offset_use_8616(self.root, self.visible_assignment, target_offset)
                if isinstance(target_offset, int) and _expr_reads_stack_offset_8616(self.root, target_offset)
                else False
            )
            if visible_assignment_available:
                self.stats["visible_use_guard_count"] = int(self.stats.get("visible_use_guard_count", 0) or 0) + 1
                self.changed = True

    @cython.ccall
    def _fact_wide_arith_carrier_prune_8616(self) -> None:
        """Prune obsolete wide call-return carriers after materialization."""
        assert self.fact is not None
        if self.fact.source_kind is DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH:
            self.carrier_pruned = _prune_wide_call_return_carriers_8616(
                self.root,
                self.project,
                self.fact,
                self.dst_cvar,
            )
            if self.carrier_pruned:
                self.stats["wide_call_carrier_pruned_count"] = (
                    int(self.stats.get("wide_call_carrier_pruned_count", 0) or 0) + self.carrier_pruned
                )
                self.changed = True
            self.decomposition_pruned = _prune_wide_call_return_decomposition_8616(
                self.root,
                self.project,
                self.fact,
            )
            if self.decomposition_pruned:
                self.stats["wide_call_decomposition_pruned_count"] = (
                    int(self.stats.get("wide_call_decomposition_pruned_count", 0) or 0)
                    + self.decomposition_pruned
                )
                self.changed = True
            rebound_count = _rebind_low_half_stack_reads_to_wide_cvar_8616(self.root, self.dst_cvar)
            if rebound_count:
                self.stats["wide_low_half_read_rebound_count"] = (
                    int(self.stats.get("wide_low_half_read_rebound_count", 0) or 0) + rebound_count
                )
                self.changed = True

    @cython.ccall
    def _fact_finalize_8616(self) -> None:
        """Commit materialization counters and evidence for one fact."""
        assert self.fact is not None
        self.stats["materialized_count"] = int(self.stats.get("materialized_count", 0) or 0) + 1
        self.materialized_facts.append(self.fact)
        self.materialized_fact_keys.add(self.fact_key)
        self.source_expr_by_store_ins_addr[int(self.fact.ins_addr)] = self.source_expr
        _record_direct_stack_move_evidence_8616(self.codegen, self.fact)
        self.changed = True

    @cython.ccall
    def replacement_factory_8616(
        self,
        tags: StructuredAstValue,
        *,
        _dst_cvar: StructuredAstValue = None,
        _source_expr: StructuredAstValue = None,
    ) -> StructuredAstValue:
        """Build the exact assignment for one binary-proven stack MOV."""
        return _direct_stack_move_assignment_8616(
            self.codegen,
            self.dst_expr if _dst_cvar is None else _dst_cvar,
            self.source_expr if _source_expr is None else _source_expr,
            tags=tags,
        )

    @cython.ccall
    def call_statement_replacement_factory_8616(
        self,
        tags: StructuredAstValue,
        *,
        _dst_cvar: StructuredAstValue = None,
        _source_expr: StructuredAstValue = None,
    ) -> StructuredAstValue:
        """Build the stack assignment that replaces the signed-idiv call statement."""
        return _direct_stack_move_assignment_8616(
            self.codegen,
            self.dst_cvar if _dst_cvar is None else _dst_cvar,
            self.call_statement_source_expr if _source_expr is None else _source_expr,
            tags=tags,
        )

    @cython.ccall
    def process_facts_8616(self) -> None:
        """Advance each recovered fact through the materialization arms."""
        fact: object
        self.timers["fact_loop_started"] = time.perf_counter()
        for fact in self.facts:
            self.fact = fact
            if self._fact_begin_8616():
                continue
            if self._fact_wide_call_return_arm_8616():
                continue
            self._fact_stack_slot_sub_type_rebind_8616()
            self._fact_stack_slot_type_rebind_8616()
            self._fact_inverse_prune_8616()
            if self._fact_already_materialized_8616():
                continue
            self._fact_classified_8616()
            self._fact_stack_slot_expr_arm_8616()
            self._fact_signed_idiv_arm_8616()
            if self._fact_generic_materialize_8616():
                continue
            if self._fact_materialize_fallback_8616():
                continue
            self._fact_aggregate_order_restore_8616()
            self._fact_immediate_group_arm_8616()
            self._fact_sign_extend_guard_8616()
            self._fact_wide_arith_carrier_prune_8616()
            self._fact_finalize_8616()
        self.timers["fact_loop"] = time.perf_counter() - self.timers["fact_loop_started"]

    @cython.ccall
    def _reload_fact_head_8616(
        self,
        reload_fact: DirectStackReloadFact8616,
        frame: _DirectStackReloadFrame8616,
    ) -> object:
        """Classify one reload fact and resolve its source cvar."""
        source_cvar: object
        self.stats["reload_classified_fact_count"] = int(self.stats.get("reload_classified_fact_count", 0) or 0) + 1
        source_fact = _materialized_store_fact_for_reload_8616(
            reload_fact,
            tuple(self.materialized_facts),
        )
        source_cvar = _resolve_direct_stack_update_cvar_8616(self.codegen, reload_fact.source_offset, reload_fact.width)
        if source_cvar is None:
            self.stats["reload_failure_count"] = int(self.stats.get("reload_failure_count", 0) or 0) + 1
            return None
        reload_step_started = time.perf_counter()
        reload_placement = _replace_tagged_register_reload_assignment_8616(
            self.root,
            self.project,
            reload_fact,
            source_cvar,
            candidate_index=frame.candidate_index,
        )
        frame.timers["tagged_reload_match"] += time.perf_counter() - reload_step_started
        materialized_reload = reload_placement.present
        return source_fact, source_cvar, materialized_reload, reload_placement

    @cython.ccall
    def _reload_stack_slot_attempt_8616(
        self,
        reload_fact: DirectStackReloadFact8616,
        source_fact: object,
        source_cvar: StructuredAstValue,
        materialized_reload: cython.bint,
        reload_placement: StructuredAstValue,
        frame: _DirectStackReloadFrame8616,
    ) -> tuple[cython.bint, StructuredAstValue]:
        """Attempt register-use insertion and visible-guard fallback for a stack-slot reload."""
        reload_expr: object
        source_expr: object
        source_expr = self.source_expr_by_store_ins_addr.get(int(reload_fact.source_store_ins_addr))
        stale_source_expr = _stack_slot_has_intervening_direct_update_8616(
            self.project,
            self.function,
            offset=reload_fact.source_offset,
            width=reload_fact.width,
            start_ins_addr=reload_fact.source_store_ins_addr,
            end_ins_addr=reload_fact.ins_addr,
        )
        preserve_stack_identity = reload_fact.source_kind in {
            DirectStackMoveSourceKind8616.STACK_SLOT,
            DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
        }
        reload_expr = (
            source_cvar
            if stale_source_expr or preserve_stack_identity
            else source_expr
        )
        if (
            reload_expr is not None
            and isinstance(reload_fact.dst_reg_name, str)
            and reload_fact.dst_reg_name not in frame.register_use_missing
        ):
            if reload_fact.dst_reg_name not in frame.register_names:
                inserted_reload = False
                self.stats["reload_register_use_absence_skip_count"] = (
                    int(self.stats.get("reload_register_use_absence_skip_count", 0) or 0) + 1
                )
            else:
                reload_step_started = time.perf_counter()
                inserted_reload = _insert_before_first_register_cvar_use_8616(
                    self.root,
                    reload_fact.dst_reg_name,
                    reload_expr,
                    self.codegen,
                    project=self.project,
                    register_width=reload_fact.width,
                    ins_addr=reload_fact.ins_addr,
                )
                frame.timers["register_use_insert"] += time.perf_counter() - reload_step_started
            if inserted_reload:
                reload_placement = _DirectStackReloadPlacement8616.MATERIALIZED
                materialized_reload = True
            if (
                not materialized_reload
                and not stale_source_expr
                and source_expr is not None
                and not _expr_contains_function_call_8616(source_expr)
                and isinstance(reload_fact.source_offset, int)
            ):
                reload_step_started = time.perf_counter()
                visible_guard_present = _tree_has_stack_move_assignment_8616(
                    self.root,
                    source_cvar,
                    source_expr,
                ) or (
                    source_fact is not None
                    and _tree_has_materialized_signed_idiv_remainder_8616(
                        self.root,
                        source_fact,
                        source_cvar,
                    )
                )
                frame.timers["visible_guard"] += time.perf_counter() - reload_step_started
                if visible_guard_present:
                    reload_placement = _DirectStackReloadPlacement8616.ALREADY_PRESENT
                    materialized_reload = True
                    self.stats["reload_stack_slot_visible_guard_already_present_count"] = (
                        int(self.stats.get("reload_stack_slot_visible_guard_already_present_count", 0) or 0) + 1
                    )
                else:
                    fallback_assignment = _direct_stack_move_assignment_8616(
                        self.codegen,
                        source_cvar,
                        source_expr,
                        tags={"ins_addr": reload_fact.source_store_ins_addr},
                    )
                    inserted_reload = _insert_before_nearest_following_tagged_statement_8616(
                        self.root,
                        self.project,
                        reload_fact.ins_addr,
                        fallback_assignment,
                        ignore_existing_assignment=True,
                    )
                    if inserted_reload:
                        reload_placement = _DirectStackReloadPlacement8616.MATERIALIZED
                        materialized_reload = True
                        self.stats["reload_stack_slot_visible_guard_count"] = (
                            int(self.stats.get("reload_stack_slot_visible_guard_count", 0) or 0) + 1
                        )
                    elif bool(getattr(self.root, "_inertia_stack_mov_assignment_already_present_8616", False)):
                        reload_placement = _DirectStackReloadPlacement8616.ALREADY_PRESENT
                        materialized_reload = True
                        self.stats["reload_stack_slot_visible_guard_already_present_count"] = (
                            int(self.stats.get("reload_stack_slot_visible_guard_already_present_count", 0) or 0) + 1
                        )
            if not materialized_reload:
                frame.register_use_missing.add(reload_fact.dst_reg_name)
                self.stats["reload_missing_register_use_cached_count"] = (
                    int(self.stats.get("reload_missing_register_use_cached_count", 0) or 0) + 1
                )
        elif isinstance(reload_fact.dst_reg_name, str) and reload_fact.dst_reg_name in frame.register_use_missing:
            self.stats["reload_missing_register_use_cache_hit_count"] = (
                int(self.stats.get("reload_missing_register_use_cache_hit_count", 0) or 0) + 1
            )
        return materialized_reload, reload_placement

    def _reload_debug_refusal_8616(self, reload_fact: DirectStackReloadFact8616) -> None:
        """Emit the reload refusal diagnostic when stack noise debugging is on."""
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            candidates = _boundary_tuple_8616(
                dict.fromkeys(
                    (
                        type(getattr(node, "variable", None)).__name__,
                        getattr(getattr(node, "variable", None), "name", None),
                        _cvar_register_name_8616(node),
                        _stack_cvar_identity_8616(node),
                    )
                    for node in builtins.iter(_iter_structured_c_nodes_8616(self.root))
                    if isinstance(node, structured_c.CVariable)
                )
            )[:16]
            log.warning(
                "[direct-stack-mov-reload] refused ins=%#x src_offset=%s width=%s "
                "dst_reg=%s source_store=%#x candidates=%r",
                reload_fact.ins_addr,
                reload_fact.source_offset,
                reload_fact.width,
                reload_fact.dst_reg_name,
                reload_fact.source_store_ins_addr,
                candidates,
            )

    @cython.ccall
    def _reload_commit_8616(
        self,
        reload_fact: DirectStackReloadFact8616,
        materialized_reload: cython.bint,
        reload_placement: StructuredAstValue,
        frame: _DirectStackReloadFrame8616,
    ) -> None:
        """Commit reload placement counters or record the refusal evidence."""
        if materialized_reload:
            if frame.candidate_index is not None and reload_placement.changed:
                frame.candidate_index.record(_candidate_ins_addrs_8616(self.project, reload_fact.ins_addr))
            if reload_placement.changed:
                self.stats["reload_materialized_count"] = int(self.stats.get("reload_materialized_count", 0) or 0) + 1
                self.changed = True
            else:
                self.stats["reload_already_materialized_count"] = (
                    int(self.stats.get("reload_already_materialized_count", 0) or 0) + 1
                )
        else:
            self.stats["reload_failure_count"] = int(self.stats.get("reload_failure_count", 0) or 0) + 1
            self._reload_debug_refusal_8616(reload_fact)

    @cython.ccall
    def _recover_reload_facts_8616(
        self,
    ) -> tuple[tuple[DirectStackReloadFact8616, ...], _DirectStackReloadFrame8616]:
        """Recover register-reload facts and build the shared reload frame."""
        reload_recovery_started = time.perf_counter()
        reload_facts = (
            _direct_stack_reload_instruction_facts_8616(self.project, self.function, tuple(self.materialized_facts))
            if self.materialize_reloads
            else ()
        )
        self.timers["reload_recovery"] = time.perf_counter() - reload_recovery_started
        if not self.materialize_reloads:
            self.stats["reload_recovery_skipped_count"] = int(self.stats.get("reload_recovery_skipped_count", 0) or 0) + 1
        self.stats["reload_raw_fact_count"] = int(self.stats.get("reload_raw_fact_count", 0) or 0) + len(reload_facts)
        frame = _DirectStackReloadFrame8616()
        frame.query_index = StructuredAstQueryIndex8616.build(self.root) if reload_facts else None
        frame.candidate_index = (
            TaggedAssignmentAddressIndex8616.from_query_index(frame.query_index)
            if frame.query_index is not None
            else None
        )
        frame.register_names = (
            register_cvar_names_8616(frame.query_index.variables)
            if frame.query_index is not None
            else frozenset()
        )
        return reload_facts, frame

    @cython.ccall
    def _process_reload_facts_8616(
        self,
        reload_facts: object,
        frame: _DirectStackReloadFrame8616,
    ) -> None:
        """Materialize each recovered register-reload fact."""
        head: object
        reload_fact: object
        reload_loop_started = time.perf_counter()
        for reload_fact in reload_facts:
            head = self._reload_fact_head_8616(reload_fact, frame)
            if head is None:
                continue
            source_fact, source_cvar, materialized_reload, reload_placement = head
            if (
                not materialized_reload
                and reload_fact.source_kind is not DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT
            ):
                materialized_reload, reload_placement = self._reload_stack_slot_attempt_8616(
                    reload_fact,
                    source_fact,
                    source_cvar,
                    materialized_reload,
                    reload_placement,
                    frame,
                )
            elif not materialized_reload:
                self.stats["aggregate_reload_unscoped_fallback_refused_count"] = (
                    int(self.stats.get("aggregate_reload_unscoped_fallback_refused_count", 0) or 0) + 1
                )
            self._reload_commit_8616(reload_fact, materialized_reload, reload_placement, frame)
        self.timers["reload_loop"] = time.perf_counter() - reload_loop_started
        if frame.candidate_index is not None:
            # Dynamic angr/codegen boundary: publish immutable optimization accounting.
            self.codegen._inertia_direct_stack_reload_query_index_stats_8616 = frame.candidate_index.stats()

    @cython.ccall
    def _epilogue_publish_8616(self) -> None:
        """Replay pending branch-ownership edits and publish the rewritten root."""
        branch_ownership_replay: object
        # Dynamic angr/codegen boundary: Structuring binds this replay so Lowering
        # can preserve value facts without owning conditional AST placement.
        branch_ownership_replay = getattr(
            self.codegen,
            "_inertia_direct_stack_move_branch_ownership_replay_8616",
            None,
        )
        ownership_replay_started = time.perf_counter()
        if callable(branch_ownership_replay):
            self.changed = bool(branch_ownership_replay()) or self.changed
        self.timers["ownership_replay"] = time.perf_counter() - ownership_replay_started
        if self.changed:
            with contextlib.suppress(Exception):
                self.codegen.cfunc.body = self.root
            with contextlib.suppress(Exception):
                self.codegen._inertia_force_codegen_regeneration_8616 = True

    def _epilogue_debug_summary_8616(self) -> None:
        """Emit the per-function materialization summary when enabled."""
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            fact_summary = _boundary_tuple_8616(
                (
                    getattr(fact.source_kind, "name", str(fact.source_kind)),
                    fact.dst_offset,
                    fact.width,
                    fact.source_value,
                    fact.source_offset,
                    fact.source_immediate,
                    fact.source_access_width,
                    fact.source_sign_extend,
                    fact.ins_addr,
                )
                for fact in iter(self.facts)
            )
            log.warning(
                "[direct-stack-mov] function=%#x codegen=%#x facts=%d materialized=%d failures=%d "
                "call_reused=%d idiv_call_stmt=%d idiv_artifact=%d idiv_bridge=%d "
                "idiv_seen=%s idiv_candidates=%s idiv_exact=%s "
                "idiv_rej_dst=%s idiv_rej_mem=%s idiv_rej_used=%s idiv_rej_nokey=%s idiv_refusal=%s "
                "known=%d stale=%d casts=%d casts_present=%d "
                "cast_assignments=%d cast_destinations=%d "
                "cast_candidates=%d cast_no_match=%d cast_ambiguous=%d "
                "visible_guards=%d reloads=%d "
                "reload_materialized=%d reload_failures=%d changed=%s fact_summary=%r",
                getattr(getattr(self.codegen, "cfunc", None), "addr", -1) or -1,
                id(self.codegen),
                len(self.facts),
                int(self.stats.get("materialized_count", 0) or 0),
                int(self.stats.get("failure_count", 0) or 0),
                int(self.stats.get("call_result_reused_count", 0) or 0),
                int(self.stats.get("idiv_call_statement_materialized_count", 0) or 0),
                int(self.stats.get("idiv_artifact_materialized_count", 0) or 0),
                int(self.stats.get("idiv_artifact_stack_lhs_bridge_count", 0) or 0),
                getattr(self.root, "_inertia_signed_idiv_artifact_seen_count_8616", None),
                getattr(self.root, "_inertia_signed_idiv_artifact_candidate_count_8616", None),
                getattr(self.root, "_inertia_signed_idiv_artifact_exact_candidate_count_8616", None),
                getattr(self.root, "_inertia_signed_idiv_artifact_reject_dst_read_count_8616", None),
                getattr(self.root, "_inertia_signed_idiv_artifact_reject_memory_lhs_count_8616", None),
                getattr(self.root, "_inertia_signed_idiv_artifact_reject_used_lhs_count_8616", None),
                getattr(self.root, "_inertia_signed_idiv_artifact_reject_no_lhs_key_count_8616", None),
                getattr(self.root, "_inertia_signed_idiv_artifact_refusal_8616", None),
                int(self.stats.get("already_materialized_count", 0) or 0),
                int(self.stats.get("stale_evidence_rematerialized_count", 0) or 0),
                int(self.stats.get("semantic_cast_reconciled_count", 0) or 0),
                int(self.stats.get("semantic_cast_already_present_count", 0) or 0),
                int(self.stats.get("semantic_cast_assignment_count", 0) or 0),
                int(self.stats.get("semantic_cast_destination_count", 0) or 0),
                int(self.stats.get("semantic_cast_candidate_count", 0) or 0),
                int(self.stats.get("semantic_cast_no_match_count", 0) or 0),
                int(self.stats.get("semantic_cast_ambiguous_count", 0) or 0),
                int(self.stats.get("visible_use_guard_count", 0) or 0),
                int(self.stats.get("reload_raw_fact_count", 0) or 0),
                int(self.stats.get("reload_materialized_count", 0) or 0),
                int(self.stats.get("reload_failure_count", 0) or 0),
                self.changed,
                fact_summary,
            )

    @cython.ccall
    def _epilogue_finish_8616(self, reload_fact_count: cython.longlong) -> None:
        """Record semantic lanes and emit the optional timing breakdown."""
        _record_direct_stack_move_lanes_8616(
            self.codegen,
            self.stats,
            prior_stats=self.lane_stats_before,
            current_raw_fact_count=len(self.facts),
        )
        if os.environ.get("INERTIA_DEBUG_TIMING") and os.environ.get("INERTIA_TAIL_VALIDATION_STDERR_JSON") != "1":
            timers = self.timers
            print(
                f"[{time.strftime('%H:%M:%S')}] direct-stack MOV components: "
                f"facts={len(self.facts)} reloads={reload_fact_count} "
                f"prepare={timers['prepare']:.3f} recovery={timers['recovery']:.3f} "
                f"match={timers['fact_loop']:.3f} prune={timers['unsupported_prune']:.3f} "
                f"reload_recovery={timers['reload_recovery']:.3f} reload_match={timers['reload_loop']:.3f} "
                f"reload_tagged={timers.get('tagged_reload_match', 0.0):.3f} "
                f"reload_register_use={timers.get('register_use_insert', 0.0):.3f} "
                f"reload_visible_guard={timers.get('visible_guard', 0.0):.3f} "
                f"ownership={timers['ownership_replay']:.3f} "
                f"cleanup={time.perf_counter() - timers['cleanup_started']:.3f} "
                f"total={time.perf_counter() - timers['started']:.3f}",
                file=sys.stderr,
                flush=True,
            )

    @cython.ccall
    def epilogue_8616(self) -> None:
        """Prune unsupported stores, recover reloads, and publish results."""
        cleanup_started = time.perf_counter()
        self.timers["cleanup_started"] = cleanup_started
        pruned_unsupported = _prune_unsupported_function_pointer_stack_move_assignments_8616(
            self.root, self.codegen, self.facts
        )
        if pruned_unsupported:
            self.stats["unsupported_function_pointer_assignment_pruned_count"] = (
                int(self.stats.get("unsupported_function_pointer_assignment_pruned_count", 0) or 0) + pruned_unsupported
            )
            self.changed = True
        self.timers["unsupported_prune"] = time.perf_counter() - cleanup_started
        reload_facts, frame = self._recover_reload_facts_8616()
        self._process_reload_facts_8616(reload_facts, frame)
        self._epilogue_publish_8616()
        self._epilogue_debug_summary_8616()
        self._epilogue_finish_8616(len(reload_facts))


@cython.ccall
def _direct_stack_move_stats_8616(codegen: StructuredAstValue) -> object:
    """Return (creating when absent) the direct-stack-MOV counter surface."""
    stats: object
    stats = getattr(codegen, "_inertia_direct_stack_move_lowering_8616", None)
    if not isinstance(stats, dict):
        stats = {
            "raw_fact_count": 0,
            "classified_fact_count": 0,
            "materialized_count": 0,
            "already_materialized_count": 0,
            "failure_count": 0,
            "call_result_reused_count": 0,
            "idiv_artifact_materialized_count": 0,
            "idiv_artifact_stack_lhs_bridge_count": 0,
            "reload_raw_fact_count": 0,
            "reload_classified_fact_count": 0,
            "reload_materialized_count": 0,
            "reload_failure_count": 0,
        }
        codegen._inertia_direct_stack_move_lowering_8616 = stats
    return stats


@cython.ccall
def _prepare_direct_stack_mov_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue,
    function: StructuredAstValue,
) -> cython.bint:
    """Prune prologue writes and materialize stack aggregate objects."""
    frame_prologue_changed = prune_frame_prologue_stack_assignments_8616(
        project,
        codegen,
        function=function,
    )
    aggregate_changed = materialize_stack_aggregate_objects_8616(
        codegen,
        project,
        function,
        instructions=_direct_global_update_ordered_insns_8616(project, function),
    )
    return frame_prologue_changed or aggregate_changed


def _recover_direct_stack_move_facts_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue,
    function: StructuredAstValue,
    stats: object,
    source_kinds: object,
) -> tuple[tuple[DirectStackMoveFact8616, ...], cython.double]:
    """Recover, merge, and private-source-filter direct-stack-MOV facts."""
    fact_recovery_started = time.perf_counter()
    facts = _direct_stack_move_instruction_facts_for_codegen_8616(
        codegen,
        project,
        function,
    )
    if source_kinds is not None:
        facts = tuple(fact for fact in iter(facts) if fact.source_kind in source_kinds)
    fact_recovery_elapsed = time.perf_counter() - fact_recovery_started
    existing_typed_facts = tuple(
        fact
        for fact in builtins.iter(_boundary_tuple_8616(
            getattr(codegen, "_inertia_direct_stack_move_facts_8616", ()) or ()
        ))
        if isinstance(fact, DirectStackMoveFact8616)
    )
    codegen._inertia_direct_stack_move_facts_8616 = tuple(
        dict.fromkeys(existing_typed_facts + facts)
    )
    stats["raw_fact_count"] = int(stats.get("raw_fact_count", 0) or 0) + len(facts)
    required_facts = tuple(fact for fact in iter(facts) if not alias_proves_private_stack_source_8616(codegen, fact.ins_addr))
    stats["private_write_elided_count"] = int(stats.get("private_write_elided_count", 0) or 0) + len(facts) - len(required_facts)
    return required_facts, fact_recovery_elapsed


@cython.ccall
def _direct_stack_mov_empty_facts_8616(
    codegen: StructuredAstValue,
    function: StructuredAstValue,
    stats: object,
    aggregate_changed: cython.bint,
    debug_stack_noise: cython.bint,
) -> cython.bint:
    """Handle the no-recovered-facts early return with lane accounting."""
    if debug_stack_noise:
        log.warning(
            "[direct-stack-mov] function=%#x facts=0 changed=False stats=%r",
            getattr(function, "addr", -1) or -1,
            stats,
        )
    _record_direct_stack_move_lanes_8616(codegen, stats)
    return aggregate_changed


def _materialize_direct_stack_mov_instructions_impl_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue | None = None,
    function: StructuredAstValue | None = None,
    *,
    allow_stack_slot_fallback: cython.bint = True,
    source_kinds: object = None,
    materialize_reloads: cython.bint = True,
) -> cython.bint:
    """Materialize direct BP-relative MOV stores and optional register reloads."""
    func_addr: object
    root: object
    started = time.perf_counter()
    debug_stack_noise = bool(os.environ.get("INERTIA_DEBUG_STACK_NOISE"))
    if project is None:
        project = getattr(codegen, "project", None)
    root = getattr(getattr(codegen, "cfunc", None), "statements", None)
    if project is None or root is None:
        if debug_stack_noise:
            log.warning("[direct-stack-mov] unavailable project_or_root changed=False")
        return False
    if function is None:
        func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
        with contextlib.suppress(Exception):
            function = project.kb.functions.function(addr=func_addr, create=False)
    if function is None:
        if debug_stack_noise:
            log.warning("[direct-stack-mov] unavailable function changed=False")
        return False

    aggregate_changed = _prepare_direct_stack_mov_8616(codegen, project, function)
    preparation_elapsed = time.perf_counter() - started

    stats = _direct_stack_move_stats_8616(codegen)
    lane_stats_before = {
        name: _stat_counter_8616(stats, name)
        for name in iter((
            "raw_fact_count",
            "classified_fact_count",
            "materialized_count",
            "already_materialized_count",
            "failure_count",
        ))
    }

    if debug_stack_noise:
        log.warning(
            "[direct-stack-mov] start function=%#x root=%s",
            getattr(function, "addr", -1) or -1,
            type(root).__name__,
        )
    facts, fact_recovery_elapsed = _recover_direct_stack_move_facts_8616(
        codegen,
        project,
        function,
        stats,
        source_kinds,
    )
    if not facts:
        return _direct_stack_mov_empty_facts_8616(
            codegen,
            function,
            stats,
            aggregate_changed,
            debug_stack_noise,
        )

    fallback_decision = _direct_stack_move_fallback_decision_8616(root)
    allow_unscoped_fallback_insert = fallback_decision is DirectStackMoveFallbackDecision8616.SAFE_TO_INSERT
    if not allow_unscoped_fallback_insert:
        stats["structured_scope_fallback_refused_count"] = (
            int(stats.get("structured_scope_fallback_refused_count", 0) or 0) + 1
        )
    signed_idiv_remainder_fact_count = sum(
        1 for candidate in iter(facts) if candidate.source_kind is DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER
    )
    run = _DirectStackMovRun8616(
        codegen=codegen,
        project=project,
        function=function,
        root=root,
        stats=stats,
        debug_stack_noise=debug_stack_noise,
        facts=facts,
        allow_stack_slot_fallback=allow_stack_slot_fallback,
        materialize_reloads=materialize_reloads,
        allow_unscoped_fallback_insert=allow_unscoped_fallback_insert,
        signed_idiv_remainder_fact_count=signed_idiv_remainder_fact_count,
        materialized_fact_keys=set(_direct_stack_move_materialized_fact_keys_8616(codegen)),
        materialized_facts=[],
        source_expr_by_store_ins_addr={},
        changed=aggregate_changed,
        lane_stats_before=lane_stats_before,
        timers={
            "started": started,
            "prepare": preparation_elapsed,
            "recovery": fact_recovery_elapsed,
        },
    )
    run.process_facts_8616()
    run.epilogue_8616()
    return run.changed


@cython.ccall
def _candidate_functions_for_indexed_stack_facts_8616(codegen: StructuredAstValue, project: StructuredAstValue) -> StructuredAstValue:
    return _candidate_functions_for_stack_facts_8616(codegen, project)


@cython.ccall
def _indexed_bp_operand_stack_slot_8616(operand: StructuredAstValue) -> object:
    """Return ``(displacement, access size)`` for a ``[bp+index+disp]`` operand."""
    mem: object
    if operator.ne(int(getattr(operand, "type", -1)), X86_OP_MEM):
        return None
    mem = getattr(operand, "mem", None)
    if mem is None:
        return None
    if operator.ne(int(getattr(mem, "base", 0) or 0), X86_REG_BP):
        return None
    index_reg = int(getattr(mem, "index", 0) or 0)
    if index_reg in {0, X86_REG_INVALID}:
        return None
    displacement = _canonical_stack_offset_8616(int(getattr(mem, "disp", 0) or 0))
    if not isinstance(displacement, int):
        return None
    size = int(getattr(operand, "size", 0) or 0)
    return displacement, size if size > 0 else 0


@cython.ccall
def _indexed_bp_stack_fact_sizes_8616(codegen: StructuredAstValue, project: StructuredAstValue) -> object:
    cached: object
    capstone: object
    slot: object
    block: object
    function: object
    insn: object
    operand: object
    cached = getattr(codegen, "_inertia_indexed_bp_stack_access_facts_8616", None)
    if isinstance(cached, dict):
        return cached

    collected: dict[cython.longlong, set[cython.longlong]] = {}
    for function in _candidate_functions_for_indexed_stack_facts_8616(codegen, project):
        for block in _boundary_tuple_8616(getattr(function, "blocks", ()) or ()):
            capstone = getattr(block, "capstone", None)
            for insn in _boundary_tuple_8616(getattr(capstone, "insns", ()) or ()):
                for operand in _boundary_tuple_8616(getattr(insn, "operands", ()) or ()):
                    slot = _indexed_bp_operand_stack_slot_8616(operand)
                    if slot is None:
                        continue
                    displacement, size = slot
                    collected.setdefault(displacement, set()).add(size)

    facts = {disp: frozenset(sizes) for disp, sizes in builtins.iter(sorted(tuple(collected.items())))}
    codegen._inertia_indexed_bp_stack_access_facts_8616 = facts
    codegen._inertia_indexed_bp_stack_address_raw_fact_count_8616 = len(facts)
    return facts


@cython.ccall
def _flatten_indexed_stack_address_terms_8616(
    node: StructuredAstValue,
) -> object:
    current: object
    exiting: object
    sign: object
    terms: list[tuple[cython.longlong, StructuredAstValue]] = []
    pending: list[tuple[StructuredAstValue, cython.longlong, cython.bint]] = [(node, 1, False)]
    active: set[cython.longlong] = set()
    while pending:
        current, sign, exiting = pending.pop()
        current = _strip_casts_8616(current)
        if current is None:
            return None
        if exiting:
            active.discard(id(current))
            continue
        current_id = id(current)
        if current_id in active:
            return None
        if len(active) > 1024:
            return None
        active.add(current_id)
        pending.append((current, sign, True))
        if isinstance(current, structured_c.CBinaryOp) and current.op == "Add":
            pending.append((current.rhs, sign, False))
            pending.append((current.lhs, sign, False))
            continue
        if isinstance(current, structured_c.CBinaryOp) and current.op == "Sub":
            pending.append((current.rhs, -sign, False))
            pending.append((current.lhs, sign, False))
            continue
        if isinstance(current, structured_c.CUnaryOp) and current.op == "Reference":
            operand = _strip_casts_8616(current.operand)
            if isinstance(operand, structured_c.CIndexedVariable):
                pending.append((operand.index, sign, False))
                continue
        terms.append((sign, current))
    return tuple(terms)


@cython.ccall
def _signed_16bit_term_value_8616(sign: cython.longlong, value: cython.longlong) -> cython.longlong:
    return int(_canonical_stack_offset_8616((int(sign) * int(value)) & 0xFFFF))


@cython.ccall
def _stack_cvar_displacement_8616(codegen: StructuredAstValue, node: StructuredAstValue) -> int | None:
    node = _strip_casts_8616(node)
    if not isinstance(node, structured_c.CVariable):
        return None
    variable = node.variable
    if not isinstance(variable, SimStackVariable):
        return None
    offset = machine_bp_offset_for_stack_variable_8616(codegen, variable)
    return _canonical_stack_offset_8616(offset) if isinstance(offset, int) else None


@cython.ccall
def _indexed_bp_term_displacement_8616(
    codegen: StructuredAstValue, sign: cython.longlong, term: StructuredAstValue
) -> int | None:
    """Resolve one signed term to a canonical BP-stack displacement."""
    value: object
    value = _constant_value_8616(term)
    if value is not None:
        return _signed_16bit_term_value_8616(sign, value)
    if sign == 1:
        return _stack_cvar_displacement_8616(codegen, term)
    return None


@cython.ccall
def _infer_indexed_access_width_8616(
    residual_terms: object,
    sizes: object,
) -> int | None:
    """Infer the indexed access width from residual constants and fact sizes."""
    value: object
    sign: object
    term: object
    constant_residual = 0
    for sign, term in residual_terms:
        value = _constant_value_8616(term)
        if value is not None:
            constant_residual += int(sign) * int(value)
    if constant_residual % 2 or 1 in sizes:
        return 1
    return 2 if 2 in sizes else None


def _match_indexed_bp_stack_address_terms_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue,
    terms: object,
    *,
    width: object,
) -> RealModeIndexedStackAddress8616 | None:
    displacement: object
    matched_index: object
    normalized_terms: object
    index: object
    sign: object
    term: object
    fact_sizes = _indexed_bp_stack_fact_sizes_8616(codegen, project)
    if not fact_sizes:
        return None
    matched_index = None
    matched_displacement: int | None = None
    for index, (sign, term) in enumerate(terms):
        displacement = _indexed_bp_term_displacement_8616(codegen, sign, term)
        if displacement is None or displacement not in fact_sizes:
            continue
        matched_index = index
        matched_displacement = displacement
        break
    if matched_index is None or not isinstance(matched_displacement, int):
        return None

    residual_terms = tuple(term for index, term in builtins.iter(enumerate(terms)) if operator.ne(index, matched_index))
    normalized_terms = consume_indexed_stack_frame_terms_8616(
        codegen, residual_terms,
        segment_name=lambda term: _segment_base_name_8616(term, project, codegen),
    )
    if normalized_terms is None:
        return None
    residual_terms = normalized_terms
    if width is None:
        width = _infer_indexed_access_width_8616(
            residual_terms, fact_sizes.get(matched_displacement, frozenset())
        )
    return RealModeIndexedStackAddress8616(
        base_displacement=matched_displacement,
        residual_terms=residual_terms,
        width=width,
    )


@cython.ccall
def _match_indexed_bp_stack_address_8616(project: StructuredAstValue, codegen: StructuredAstValue, node: StructuredAstValue) -> RealModeIndexedStackAddress8616 | None:
    node = _strip_casts_8616(node)
    if not isinstance(node, structured_c.CUnaryOp) or node.op != "Dereference":
        return None
    terms = _flatten_indexed_stack_address_terms_8616(getattr(node, "operand", None))
    if not terms:
        return None
    width = _dereference_access_width_bytes_8616(node)
    return _match_indexed_bp_stack_address_terms_8616(codegen, project, terms, width=width)


@cython.ccall
def _match_indexed_bp_stack_pointer_8616(project: StructuredAstValue, codegen: StructuredAstValue, node: StructuredAstValue) -> RealModeIndexedStackAddress8616 | None:
    node = _strip_casts_8616(node)
    if not isinstance(node, structured_c.CFunctionCall):
        return None
    call_name = _call_name_from_expr_8616(node)
    if call_name not in {"SEG_PTR", "MK_FP"}:
        return None
    args = _boundary_tuple_8616(node.args or ())
    if len(args) != 2:
        return None
    segment_name = _segment_base_name_8616(args[0], project, codegen)
    if segment_name not in {"ss", "ds"}:
        return None
    terms = _flatten_indexed_stack_address_terms_8616(args[1])
    if not terms:
        return None
    return _match_indexed_bp_stack_address_terms_8616(codegen, project, terms, width=1)


@cython.ccall
def _term_expr_with_sign_8616(codegen: StructuredAstValue, sign: cython.longlong, term: StructuredAstValue) -> StructuredAstValue:
    value: object
    value = _constant_value_8616(term)
    if value is not None:
        signed_value = int(sign) * int(value)
        return structured_c.CConstant(
            signed_value,
            SimTypeShort(signed=signed_value < 0),
            codegen=codegen,
        )
    if sign == 1:
        return term
    return structured_c.CBinaryOp(
        "Sub",
        structured_c.CConstant(0, SimTypeShort(False), codegen=codegen),
        term,
        codegen=codegen,
    )


@cython.ccall
def _residual_terms_expr_8616(codegen: StructuredAstValue, terms: object) -> StructuredAstValue:
    expr: object
    sign: object
    term: object
    expr = None
    for sign, term in terms:
        term_expr = _term_expr_with_sign_8616(codegen, sign, term)
        expr = term_expr if expr is None else structured_c.CBinaryOp("Add", expr, term_expr, codegen=codegen)
    return expr


@cython.ccall
def _materialize_indexed_bp_stack_pointer_8616(project: StructuredAstValue, codegen: StructuredAstValue, access: RealModeIndexedStackAddress8616) -> StructuredAstValue:
    """Build an addressable stack pointer whose arithmetic stays byte-scaled."""
    base_cvar: object
    residual: object
    base_cvar = stack_cvar_for_stable_ss_linear_access_8616(
        codegen,
        RealModeLinearStackAccess8616(access.base_displacement, 1),
        require_lvalue=True,
    )
    if base_cvar is None:
        return None
    byte_ptr_type = SimTypePointer(SimTypeChar(False, label="unsigned char")).with_arch(project.arch)
    addr_expr = CSemanticCast8616(
        None,
        byte_ptr_type,
        structured_c.CUnaryOp("Reference", base_cvar, codegen=codegen),
        codegen=codegen,
    )
    residual = _residual_terms_expr_8616(codegen, access.residual_terms)
    if residual is not None:
        addr_expr = structured_c.CBinaryOp("Add", addr_expr, residual, codegen=codegen)
    codegen._inertia_indexed_bp_stack_address_materialized_count_8616 = (
        int(getattr(codegen, "_inertia_indexed_bp_stack_address_materialized_count_8616", 0) or 0) + 1
    )
    return addr_expr


@cython.ccall
def _materialize_indexed_bp_stack_address_8616(project: StructuredAstValue, codegen: StructuredAstValue, access: RealModeIndexedStackAddress8616) -> StructuredAstValue:
    """Preserve the proven load width even when cosmetic casts are hidden."""
    addr_expr: object
    width = access.width if isinstance(access.width, int) and access.width > 0 else 1
    addr_expr = _materialize_indexed_bp_stack_pointer_8616(project, codegen, access)
    if addr_expr is None:
        return None
    access_type = SimTypeChar(False, label="unsigned char") if width == 1 else _type_for_access_width_8616(width)
    access_ptr_type = SimTypePointer(access_type).with_arch(project.arch)
    cast_addr = CSemanticCast8616(None, access_ptr_type, addr_expr, codegen=codegen)
    deref = structured_c.CUnaryOp("Dereference", cast_addr, codegen=codegen)
    with contextlib.suppress(Exception):
        cast(Any, deref).type = access_type
    return deref
