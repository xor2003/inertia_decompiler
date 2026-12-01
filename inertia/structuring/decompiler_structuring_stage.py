# cython: language_level=3, infer_types=True
"""Decompiler structuring stage wiring for the 16-bit pipeline.

Layer: Structuring.
Responsibility: sequence structuring-owned CFG, condition, and AST materialization passes.
Dynamic boundary: this module wraps angr decompiler and codegen compatibility objects; owned
Inertia contracts still use typed dot-access objects in their owning layers.

Package ownership contract (canonical inertia/structuring package):
Owns CFG shape, loops, switches, and structured condition lowering from proven IR/semantic evidence.
Do not perform alias-state ownership, widening, type/materialization recovery, rewrite cleanup,
postprocess, or CLI/reporting work here.
"""

from __future__ import annotations
import typing
import cython

import contextlib
import functools
import logging
import os
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, MutableMapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, cast

from angr.analyses.decompiler.decompiler import Decompiler
from angr.analyses.decompiler.structured_codegen.c import (
    CAssignment,
    CBinaryOp,
    CConstant,
    CExpression,
    CFunctionCall,
    CIfElse,
    CStatements,
    CTypeCast,
    CUnaryOp,
)
from angr.sim_type import SimTypeBottom, SimTypeFunction, SimTypeShort

from inertia.alias import indexed_address_projection as _indexed_address_aliases
from inertia.alias import segment_stack_restore as _segment_stack_restore
from inertia.alias import stack_memory_ssa as _stack_memory_ssa
from inertia.cli.runtime_support import timing_output_enabled
from inertia.cli.telemetry import annotate_current_span, span
from inertia.ir import indexed_address_pipeline as _indexed_address_ir
from inertia.ir import segment_contract as _segment_contract
from inertia.ir import string_effects as _string_effects
from inertia.ir import vex_import as _vex_ir
from inertia.ir.condition_ir import ConditionIR
from inertia.ir.core import AddressStatus, IRAddress, IRValue
from inertia.ir.declared_entry_pipeline import (
    DeclaredEntryInput8616,
    _retained_input_8616,
    apply_pipeline_segment_state_8616,
)
from inertia.ir.near_call_entry_pipeline import NativeNearCallPipeline8616
from inertia.lowering import segmented_memory_reasoning as _segmented_mem
from inertia.lowering import string_instruction_lowering as _string_instruction_lowering
from inertia.lowering import type_array_matching as _array_match
from inertia.lowering import type_equivalence_classes as _type_equiv
from inertia.lowering import type_structure_merging as _struct_merge
from inertia.lowering.access_profiles import build_access_trait_evidence_profiles, infer_induction_summary
from inertia.lowering.array_matching_applicability_8616 import (
    array_expression_matching_applicable_8616,
)
from inertia.lowering.c_ast_utils import (
    _c_ast_cycle_path_8616,
    _iter_c_nodes_deep_8616,
    _same_c_expression_8616,
)
from inertia.lowering.call_argument_carrier_liveness import (
    call_argument_requires_typed_rematerialization_8616,
    call_argument_setup_is_proven_dead_8616,
)
from inertia.lowering.call_cleanup_carriers import (
    prune_consumed_call_cleanup_carriers_8616,
)
from inertia.lowering.call_return_frame_arguments import prune_exact_call_return_frame_arguments_8616
from inertia.lowering.call_return_selectors import replay_call_return_switch_selectors_8616
from inertia.lowering.call_stack_input_replay import run_call_stack_input_aware_lowering_8616
from inertia.lowering.call_stack_inputs import apply_call_stack_input_lowering_8616
from inertia.lowering.callsite_inventory import ensure_callsite_summary_inventory_8616
from inertia.lowering.callee_pointer_evidence import (
    callee_pointer_argument_is_proven_8616,
)
from inertia.lowering.callee_saved_frame import CalleeSavedFramePruneRecord8616
from inertia.lowering.callsite_prototype_declarations import (
    canonicalize_callsite_target_identities_8616,
)
from inertia.lowering.callsite_segment_provenance import attach_callsite_segment_address_provenance_8616
from inertia.lowering.carry_borrow_bit_values import lower_carry_borrow_bit_values_8616
from inertia.lowering.condition_argument_type_facts import (
    proven_recorded_wide_condition_stack_pair_8616,
    record_wide_condition_argument_type_evidence_8616,
)
from inertia.lowering.condition_scalar_types import apply_condition_scalar_types_8616
from inertia.lowering.condition_transfer import transfer_typed_conditions_to_codegen_8616
from inertia.structuring.condition_transfer_failure import publish_typed_condition_transfer_failure_8616
from inertia.lowering.dead_register_carriers import prune_unread_stack_lowered_register_carriers_8616
from inertia.lowering.direct_stack_replay import (
    DirectStackReplayGeneration8616,
    advance_direct_stack_consumer_generation_8616,
    begin_direct_stack_consumer_generation_scope_8616,
    direct_stack_replay_scheduling_generation_8616,
    end_direct_stack_consumer_generation_scope_8616,
)
from inertia.lowering.explicit_char_types import materialize_explicit_scalar_char_types_8616
from inertia.lowering.fact_transfer import transfer_semantic_alias_facts_to_codegen_8616
from inertia.lowering.far_return_boundary_carriers import (
    consume_terminal_far_return_boundary_carriers_8616,
)
from inertia.lowering.gp_register_state import lower_architectural_gp_register_state_8616
from inertia.lowering.indexed_address_collector_parity import (
    collect_indexed_address_collector_parity_8616,
)
from inertia.lowering.indexed_global_evidence import IndexedSegmentedGlobalEvidence8616
from inertia.lowering.numeric_stack_pointer_returns import apply_numeric_stack_pointer_return_lowering_8616
from inertia.lowering.pointer_memory_idioms import (
    PointerMemoryIdiomCallbacks8616,
    PointerMemoryIdiomMaterializationFact8616,
    PointerSwapSpliceStats8616,
    materialize_pointer_memory_idioms_from_evidence_8616,
    pointer_memory_loop_validation_delta_is_precision_only_8616,
    pointer_swap_validation_delta_is_precision_only_8616,
    splice_proven_pointer_swap_statements_8616,
)
from inertia.lowering.positive_bp_arguments import materialize_positive_bp_arguments_8616
from inertia.lowering.real_mode_linear import (
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    lower_stable_ss_linear_stack_dereferences_8616,
    materialize_direct_global_incdec_instructions_8616,
    materialize_direct_stack_incdec_instructions_8616,
    materialize_direct_stack_mov_instructions_8616,
    materialize_proven_control_stack_escape_8616,
    prune_callee_saved_stack_spills_8616,
    prune_frame_prologue_stack_assignments_8616,
    prune_materialized_call_push_stack_assignments_8616,
)
from inertia.lowering.register_indirect_call_targets import materialize_register_indirect_call_target_types_8616
from inertia.lowering.register_local_declarations import (
    materialize_typed_register_locals_8616 as finalize_typed_register_locals_8616,
)
from inertia.lowering.return_liveness_replay import replay_return_liveness_lowering_8616
from inertia.lowering.return_type_evidence import proven_function_result_observation_8616
from inertia.lowering.segment_global_materialization import (
    cod_metadata_for_codegen_8616,
    run_segment_global_materialization_8616,
)
from inertia.lowering.segment_stack_restore_carriers import prune_proven_segment_stack_restore_carriers_8616
from inertia.lowering.segmented_global_loads import (
    DwordGlobalZeroTestMaterializationRecord8616,
    IndexedGlobalReadCarrierMaterializationRecord8616,
    IndexedSegmentedGlobalMaterializationRecord8616,
)
from inertia.lowering.segmented_memory_lowering import (
    apply_runtime_segment_lowering_8616,
    lower_runtime_ss_segment_helpers_to_stack_8616,
    runtime_segment_push_source_cvar_8616,
)
from inertia.lowering.signed_global_declarations import materialize_signed_global_declarations_8616
from inertia.lowering.software_interrupt_calls import materialize_software_interrupt_calls_8616
from inertia.lowering.software_interrupt_status_outputs import (
    materialize_software_interrupt_status_outputs_8616,
)
from inertia.lowering.stack_lowering_from_facts import lower_stack_accesses_from_alias_facts_8616
from inertia.lowering.stack_memory_ssa import lower_x86_16_stack_memory_ssa_alias_artifact
from inertia.lowering.stack_probe_callsite_lowering import (
    lower_fixed_stack_probe_callsite_artifacts_8616,
    replay_fixed_stack_probe_callsite_artifacts_8616,
)
from inertia.lowering.stack_prototype_materialization import (
    materialize_annotated_stack_prototype_8616,
    reconcile_callsite_interface_declarations_8616,
)
from inertia.lowering.structured_intrinsics import (
    lower_structured_insert_intrinsics_8616,
    prune_unused_structured_insert_intrinsics_8616,
)
from inertia.lowering.terminal_call_return_types import (
    CalleeResultContract8616 as TerminalCallResultContract8616,
)
from inertia.lowering.terminal_call_return_types import (
    apply_terminal_call_return_type_evidence_8616,
    callee_result_contract_8616,
)
from inertia.lowering.terminal_return_render_projection import (
    project_terminal_return_renderability_8616,
)
from inertia.lowering.argument_region_reads import redirect_argument_region_reads_8616
from inertia.lowering.self_xor_zero_identities import lower_self_xor_zero_identities_8616
from inertia.lowering.unobserved_call_results import lower_unobserved_call_result_assignments_8616
from inertia.lowering.unobserved_returns import neutralize_unobserved_unresolved_returns_8616
from inertia.lowering.wide_call_output_assignments import lower_wide_call_output_stack_assignments_8616
from inertia.lowering.wide_stack_pair_evidence import proven_wide_stack_ir_pair_8616
from inertia.pipeline.errors import PipelineHardError
from inertia.pipeline.function_readiness import function_structuring_production_scope_8616
from inertia.pipeline.render_authority import mark_cfunction_ast_render_authority_8616
from inertia.postprocess import decompiler_postprocess_simplify as _simplify
from inertia.semantics import function_interface_surface as _interface_surface
from inertia.semantics import segment_function_summary as _segment_function_summary
from inertia.semantics import string_instruction_artifact as _string_instruction_artifact
from inertia.semantics.call_stack_effect_pipeline import (
    CallSemanticProjection8616,
    apply_x86_16_call_stack_effects_8616,
)
from inertia.semantics.callsite_summary import CallerReturnUseVerdict8616
from inertia.semantics.numeric_stack_pointer_returns import (
    apply_numeric_stack_pointer_return_inventory_8616,
    numeric_stack_pointer_return_inventory_8616,
)
from inertia.structuring import condition_materialization as _structuring_conditions
from inertia.structuring import condition_refresh as _condition_refresh
from inertia.structuring import confidence_and_assumptions as _confidence
from inertia.structuring import ir_confidence_markers as _ir_confidence
from inertia.structuring import string_codegen_override as _string_codegen_override
from inertia.structuring import structuring_cfg_ownership as _cfg_ownership
from inertia.structuring import structuring_codegen as _codegen
from inertia.structuring import structuring_cross_entry as _cross_entry
from inertia.structuring import structuring_diagnostics as _diagnostics
from inertia.structuring import structuring_grouped_pass as _grouped_structuring
from inertia.structuring import terminal_register_values as _terminal_register_values
from inertia.structuring.boolean_condition_ites import normalize_boolean_condition_ites_8616
from inertia.structuring.branch_return_expressions import (
    recover_branch_target_return_expression_8616,
)
from inertia.structuring.call_argument_joins import materialize_call_argument_joins_8616
from inertia.structuring.call_return_conditions import materialize_call_return_conditions_8616
from inertia.structuring.canonical_for_loops import (
    canonical_for_loop_recovery_applicable_8616,
    recover_canonical_for_loops_8616,
)
from inertia.structuring.condition_lowering import lower_ir_value_to_c_expr_8616
from inertia.structuring.condition_provenance import (
    replay_codegen_structured_condition_segment_provenance_8616,
)
from inertia.structuring.condition_trace import record_ast_condition_trace_8616
from inertia.structuring.direct_stack_move_branches import (
    finalize_direct_stack_move_branch_ownership_8616,
    materialize_direct_stack_move_branch_ownership_8616,
    place_direct_stack_move_assignment_8616,
)
from inertia.structuring.direct_stack_move_linear_prefixes import (
    place_direct_stack_move_linear_prefix_assignment_8616,
)
from inertia.structuring.direct_stack_move_loop_entries import (
    materialize_direct_stack_move_loop_entry_ownership_8616,
    place_direct_stack_move_loop_entry_assignment_8616,
)
from inertia.structuring.direct_stack_move_loop_tail_replay import (
    materialize_direct_stack_move_loop_tail_ownership_8616,
)
from inertia.structuring.direct_stack_move_loops import (
    place_direct_stack_move_loop_tail_assignment_8616,
)
from inertia.structuring.guard_decisions import (
    VoidTailCallGuardDecision8616 as _VoidTailCallGuardDecision8616,
)
from inertia.structuring.identical_return_guards import (
    collapse_pure_identical_return_guards_8616,
)
from inertia.structuring.loop_body_repair import (
    prune_redundant_loop_break_carriers_8616,
    repair_conditional_continue_guards_from_evidence_8616,
    repair_hoisted_jcc_target_copies_from_evidence_8616,
    repair_pretest_loop_break_guards_from_evidence_8616,
    repair_switch_loop_exit_returns_from_evidence_8616,
    repair_synthetic_internal_calls_from_evidence_8616,
)
from inertia.structuring.loop_break_jcc import (
    loop_branch_guard_facts_8616,
    loop_header_duplicate_guard_removal_facts_8616,
)
from inertia.structuring.loop_carried_terminal_returns import materialize_loop_carried_terminal_return_8616
from inertia.structuring.loop_exit_return_guards import (
    default_loop_exit_return_guard_callbacks_8616,
    repair_loop_exit_return_guards_8616,
)
from inertia.structuring.pass_effects import (
    StructuringLoweringReplayImpact8616,
    structuring_lowering_replay_impact_after_changes_8616,
    structuring_return_closure_requires_segment_replay_8616,
)
from inertia.structuring.return_chain_integrity import (
    install_materialized_return_chain_integrity_guard_8616,
    require_materialized_return_chain_integrity_8616,
)
from inertia.structuring.return_chains import (
    LabelTerminalReturnCallbacks8616,
    TerminalCallResultReturnCallbacks8616,
    TerminalCallResultReturnStatus8616,
    collapse_surplus_identical_assignment_arms_8616,
    materialize_label_terminal_return_chains_8616,
    materialize_terminal_call_result_return_8616,
)
from inertia.structuring.shared_call_occurrence_finalization import finalize_shared_call_occurrences_8616
from inertia.structuring.software_interrupt_returns import (
    materialize_software_interrupt_terminal_results_8616,
)
from inertia.structuring.stored_call_return_early_exit import materialize_stored_call_return_early_exit_8616
from inertia.structuring.switch_loop_tail_breaks import (
    SwitchLoopTailBreakResult8616,
    materialize_switch_loop_tail_breaks_8616,
)
from inertia.structuring.tagged_terminal_return_values import (
    materialize_tagged_terminal_return_values_8616,
)
from inertia.structuring.wide_stack_return_predicates import (
    materialize_wide_stack_return_predicate_8616,
    wide_stack_return_predicate_validation_delta_is_proven_8616,
)
from inertia.validation.callsite_completeness import (
    TailValidationCallsiteSummary8616,
    classify_callsite_completeness_delta_8616,
)
from inertia.validation.tail_validation import (
    X86_16TailValidationSummary,
    build_x86_16_tail_validation_cached_result,
    build_x86_16_tail_validation_verdict,
    collect_x86_16_tail_validation_summary,
    compare_x86_16_tail_validation_summaries,
    dword_global_zero_test_precision_delta_8616,
    fingerprint_x86_16_tail_validation_boundary,
    format_x86_16_tail_validation_diff,
    indexed_global_read_carrier_precision_delta_8616,
    indexed_segmented_global_precision_delta_8616,
    loop_exit_return_guard_repair_delta_8616,
    loop_header_duplicate_guard_removal_delta_8616,
    persist_x86_16_tail_validation_snapshot,
    x86_16_tail_validation_result_preserves_behavior,
)
from inertia.validation.tail_validation_frame_spills import callee_saved_frame_prune_delta_8616
from inertia.validation.validation_condition_closure_delta import validate_condition_closure_delta_8616
from inertia.validation.validation_condition_precision import condition_precision_validation_delta_8616
from inertia.validation.validation_identical_return_guards import (
    consume_identical_return_guard_validation_delta_8616,
)
from inertia.validation.validation_semantic_failures import TailSemanticFailureScope8616
from inertia.validation.validation_switch_loop_tail_breaks import (
    consume_switch_loop_tail_break_validation_delta_8616,
)
from inertia.validation.validation_terminal_returns import terminal_return_value_validation_delta_8616
from inertia.widening.carry_borrow_pipeline import (
    CarryBorrowWideningPipeline8616,
    apply_carry_borrow_widening_pipeline_8616,
)
from inertia.widening.segmented_load_widening import apply_segmented_load_widening_8616
from inertia.widening.stack_memory_objects import apply_x86_16_stack_memory_object_widening_8616
from inertia.widening.stack_memory_objects_contracts import StackMemoryObjectWideningArtifact8616
from inertia.widening.stack_subview_projection import materialize_contained_stack_subviews_8616
from inertia.widening.widening_copyprop_8616 import _widening_copy_propagation_8616
from inertia.widening.widening_subview_copyprop_applicability_8616 import (
    widening_subview_copyprop_applicable_8616,
)
from inertia.widening.word_projection_recomposition import materialize_word_projection_recompositions_8616
import dataclasses
import operator
import builtins

# angr project/codegen objects are plugin surfaces whose compatibility
# metadata is attached dynamically across angr versions. Keep that boundary
# explicit here; owned Inertia facts passed through it remain typed contracts.


class _WideningProducerBoundary8616(Protocol):
    """Typed producer attachments on the dynamic native codegen boundary."""

    _inertia_carry_borrow_widening_pipeline_8616: CarryBorrowWideningPipeline8616
    _inertia_stack_memory_object_widening_artifact: StackMemoryObjectWideningArtifact8616


@cython.ccall
def _completed_widening_outputs_8616(
    codegen: object,
) -> object:
    """Read genuine Widening artifacts; missing boundary publications prove nothing."""
    boundary = cast(_WideningProducerBoundary8616, codegen)
    try:
        carry = boundary._inertia_carry_borrow_widening_pipeline_8616
        storage = boundary._inertia_stack_memory_object_widening_artifact
    except AttributeError:
        return None
    if not isinstance(carry, CarryBorrowWideningPipeline8616):
        return None
    if not isinstance(storage, StackMemoryObjectWideningArtifact8616):
        return None
    if not storage.complete or carry.source_stack_alias is not storage.source_alias:
        return None
    return carry, storage


class _GuardedDceResult8616(Protocol):
    """Minimal result contract returned by the CLI guarded-DCE callback."""

    changed: cython.bint
AngrProjectSurface = typing.TypeAliasType("AngrProjectSurface", Any)
AngrCodegenSurface = typing.TypeAliasType("AngrCodegenSurface", Any)
AngrDecompilerSurface = typing.TypeAliasType("AngrDecompilerSurface", Any)
AngrConditionProcessorSurface = typing.TypeAliasType("AngrConditionProcessorSurface", Any)
ClaripyConditionSurface = typing.TypeAliasType("ClaripyConditionSurface", Any)
AngrCFuncNodeSurface = typing.TypeAliasType("AngrCFuncNodeSurface", Any)

__all__ = [
    "DECOMPILER_STRUCTURING_PASSES",
    "DecompilerStructuringPassSpec",
    "DirectInstructionMaterializationResult8616",
    "LateTypedSwitchReplacementFinalizeResult8616",
    "SeqNodeSwitchReplayFinalizeResult8616",
    "_build_decompiler_structuring_passes",
    "active_structuring_function_8616",
    "apply_typed_edge_switch_ast_replacement_if_enabled_8616",
    "apply_x86_16_decompiler_structuring",
    "describe_x86_16_decompiler_structuring_stage",
    "finalize_seqnode_switch_replay_after_replacement_8616",
    "finalize_shared_call_occurrences_8616",
    "finalize_typed_edge_switch_replacement_if_enabled_8616",
    "prepare_typed_edge_switch_artifacts_8616",
    "prune_redundant_loop_break_carriers_after_lowering_8616",
    "record_typed_edge_switch_replacement_diagnostics_8616",
    "recover_structuring_canonical_for_loops_8616",
    "replay_seqnode_switch_condition_materialization_after_replacement_8616",
    "replay_seqnode_switch_segment_lowering_after_replacement_8616",
    "replay_typed_edge_switch_segment_lowering_after_replacement_8616",
    "run_direct_instruction_materialization_8616",
    "run_structuring_condition_cleanup_8616",
    "seqnode_switch_replacement_changed_for_codegen_8616",
    "typed_edge_switch_ast_replacement_changed_for_codegen_8616",
]


@dataclasses.dataclass(frozen=True, )
class DecompilerStructuringPassSpec:
    """A pass and optional proof that its current AST has no applicable work.

    An applicability callback may return false only for proven no-op input;
    unknown input must remain applicable. It may publish zero-work diagnostics,
    but must not transform the AST. Absent callbacks preserve ordinary execution.
    """

    name: object
    func: Callable[..., cython.bint]
    needs_project: cython.bint
    lowering_replay_impact: StructuringLoweringReplayImpact8616 = (
        StructuringLoweringReplayImpact8616.FULL_AST
    )
    applicable: Callable[[object], bool] | None = None


@dataclasses.dataclass(frozen=True, )
class LateTypedSwitchReplacementFinalizeResult8616:
    """Result of late typed-switch AST replacement finalization."""

    replacement_changed: cython.bint
    segment_replay_changed: cython.bint

    @property
    def changed(self) -> cython.bint:
        """Return True when replacement or replay changed the C AST."""
        return self.replacement_changed or self.segment_replay_changed


@dataclasses.dataclass(frozen=True, )
class SeqNodeSwitchReplayFinalizeResult8616:
    """Result of late SeqNode switch replay finalization."""

    segment_replay_changed: cython.bint
    segment_dce_changed: cython.bint
    post_dce_segment_replay_changed: cython.bint
    post_dce_segment_dce_changed: cython.bint
    condition_replay_changed: cython.bint
    condition_dce_changed: cython.bint
    post_condition_segment_replay_changed: cython.bint
    post_condition_segment_dce_changed: cython.bint
    word_projection_replay_changed: cython.bint
    word_projection_dce_changed: cython.bint
    selector_replay_changed: cython.bint

    @property
    def changed(self) -> cython.bint:
        """Return True when replay or its guarded DCE callback changed the C AST."""
        return bool(
            self.segment_replay_changed
            or self.segment_dce_changed
            or self.post_dce_segment_replay_changed
            or self.post_dce_segment_dce_changed
            or self.condition_replay_changed
            or self.condition_dce_changed
            or self.post_condition_segment_replay_changed
            or self.post_condition_segment_dce_changed
            or self.word_projection_replay_changed
            or self.word_projection_dce_changed
            or self.selector_replay_changed
        )


@dataclasses.dataclass(frozen=True, )
class DirectInstructionMaterializationResult8616:
    """Result of direct stack/global instruction materialization sequencing."""

    direct_stack_mov_changed: cython.bint
    direct_stack_incdec_changed: cython.bint
    direct_global_incdec_changed: cython.bint
    callee_saved_spill_prune_changed: cython.bint
    control_stack_escape_changed: cython.bint

    @property
    def changed(self) -> cython.bint:
        """Return True when any direct instruction materializer changed the C AST."""
        return (
            self.direct_stack_mov_changed
            or self.direct_stack_incdec_changed
            or self.direct_global_incdec_changed
            or self.callee_saved_spill_prune_changed
            or self.control_stack_escape_changed
        )


class StructuringPassValidationSkipReason8616(Enum):
    """Evidence-based reasons for skipping expensive per-pass validation."""

    LARGE_FUNCTION_BLOCK_COUNT = "large_function_block_count"
    LARGE_FUNCTION_BYTE_SIZE = "large_function_byte_size"


_STRUCTURING_PASS_VALIDATION_LARGE_BLOCK_THRESHOLD_8616 = 40
_STRUCTURING_PASS_VALIDATION_LARGE_BYTE_THRESHOLD_8616 = 0x160


@cython.ccall
def _install_function_interface_surface_reporting_only_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Install render-time interface comments without marking structuring changed.

    The interface surface wraps ``render_text`` to prepend comments from
    already-recovered function-state facts.  That is reporting metadata, not an
    AST or semantic structuring mutation, so the structuring runner must not
    treat successful installation as ``last_pass`` evidence.
    """
    _interface_surface.apply_x86_16_function_interface_surface(project, codegen)
    return False


@cython.ccall
def _array_matching_applicable_after_priming_8616(codegen: AngrCodegenSurface) -> cython.bint:
    """Keep array rewriting until validation preparation has established its AST."""
    # Priming state is attached to the dynamic third-party angr codegen boundary.
    if not getattr(codegen, "_inertia_structuring_validation_semantics_primed", False):
        return True
    return array_expression_matching_applicable_8616(codegen)


@cython.ccall
def _widening_copyprop_applicable_after_priming_8616(codegen: AngrCodegenSurface) -> cython.bint:
    """Keep the real pass until validation preparation has established its AST."""
    # Priming state is attached to the dynamic third-party angr codegen boundary.
    if not getattr(codegen, "_inertia_structuring_validation_semantics_primed", False):
        return True
    return widening_subview_copyprop_applicable_8616(codegen)


@cython.ccall
def _run_structuring_widening_copy_propagation_8616(codegen: AngrCodegenSurface) -> cython.bint:
    """Consume alias-proven copies before structuring interprets conditions."""
    subviews_changed = materialize_contained_stack_subviews_8616(codegen)
    copies_changed = _widening_copy_propagation_8616(codegen, enable_nested=True)
    return bool(subviews_changed or copies_changed)


@cython.ccall
def _run_structuring_codegen_with_lowering_replay_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Regenerate C and replay every proof consumer invalidated by this rebuild."""
    regenerated = bool(_codegen.apply_structuring_codegen_8616(codegen))
    changed = regenerated
    if regenerated:
        changed = bool(_apply_structuring_direct_stack_materialization_8616(project, codegen)) or changed
        changed = bool(_prime_structuring_segment_global_semantics_8616(project, codegen)) or changed
    changed = bool(_replay_materialized_call_stack_metadata_8616(project, codegen)) or changed
    if regenerated:
        condition_refresh = _condition_refresh.refresh_structuring_condition_semantics_8616(
            project,
            codegen,
        )
        if condition_refresh.requires_broad_lowering_replay:
            raise PipelineHardError("typed condition refresh remained unclosed after structuring codegen")
        changed = condition_refresh.changed or changed
    return bool(prune_unread_stack_lowered_register_carriers_8616(codegen)) or changed


@cython.ccall
def _build_decompiler_structuring_passes() -> tuple[DecompilerStructuringPassSpec, ...]:
    """Build the deterministic core pass sequence for 16-bit structuring."""
    return (
        DecompilerStructuringPassSpec(
            "_cross_entry_cfg_grouping_8616",
            _cross_entry.apply_x86_16_cross_entry_grouping,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_condition_evidence_transfer_8616",
            _condition_evidence_transfer_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_region_based_structuring_8616",
            _grouped_structuring.apply_grouped_region_based_structuring,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_simplify_structured_expressions_8616",
            _simplify._simplify_structured_expressions_8616,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_induction_summary_artifact_8616",
            _induction_summary_artifact_8616,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_structuring_codegen_8616",
            _run_structuring_codegen_with_lowering_replay_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_loop_exit_return_guard_repair_8616",
            _repair_structuring_loop_exit_return_guards_8616,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_unconsumed_loop_break_jcc_materialization_8616",
            _materialize_structuring_unconsumed_loop_break_jcc_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_conditional_continue_guard_repair_8616",
            _repair_structuring_conditional_continue_guards_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_pretest_loop_break_guard_repair_8616",
            _repair_structuring_pretest_loop_break_guards_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_canonical_for_loop_recovery_8616",
            recover_structuring_canonical_for_loops_8616,
            False,
            applicable=canonical_for_loop_recovery_applicable_8616,
        ),
        DecompilerStructuringPassSpec(
            "_hoisted_jcc_target_copy_repair_8616",
            _repair_structuring_hoisted_jcc_target_copies_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_switch_loop_exit_return_repair_8616",
            _repair_structuring_switch_loop_exit_returns_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_switch_loop_tail_break_collapse_8616",
            _collapse_structuring_switch_loop_tail_breaks_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_void_tail_call_guard_repair_8616",
            _materialize_structuring_void_tail_call_guard_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_vex_ir_artifact_8616",
            _vex_ir.apply_x86_16_vex_ir_artifact,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_indexed_address_ir_evidence_8616",
            _indexed_address_ir.apply_x86_16_indexed_address_evidence_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_call_stack_effect_semantics_8616",
            apply_x86_16_call_stack_effects_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_indexed_address_alias_evidence_8616",
            _indexed_address_aliases.apply_x86_16_indexed_address_aliases_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_stack_memory_ssa_alias_artifact_8616",
            _stack_memory_ssa.apply_x86_16_stack_memory_ssa_alias_artifact,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_carry_borrow_widening_artifact_8616", apply_carry_borrow_widening_pipeline_8616, True
        ),
        DecompilerStructuringPassSpec(
            "_stack_memory_object_widening_artifact", apply_x86_16_stack_memory_object_widening_8616, True
        ),
        DecompilerStructuringPassSpec(
            "_widening_copy_propagation_8616",
            _run_structuring_widening_copy_propagation_8616,
            False,
            applicable=_widening_copyprop_applicable_after_priming_8616,
        ),
        DecompilerStructuringPassSpec(
            "_segment_stack_restore_artifact_8616",
            _segment_stack_restore.apply_x86_16_segment_stack_restore_artifact,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_segment_stack_restore_carriers_8616",
            prune_proven_segment_stack_restore_carriers_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_far_return_boundary_carriers_8616",
            consume_terminal_far_return_boundary_carriers_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_segment_state_artifact_8616",
            apply_pipeline_segment_state_8616,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_segment_function_contract_8616",
            _segment_contract.apply_x86_16_segment_function_contract,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_segment_function_summary_8616",
            _segment_function_summary.apply_x86_16_segment_function_summary,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_string_instruction_artifact_8616",
            _string_instruction_artifact.apply_x86_16_string_instruction_artifact,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_typed_string_effect_artifact_8616",
            _string_effects.apply_x86_16_typed_string_effect_artifact,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_string_instruction_lowering_8616",
            _string_instruction_lowering.apply_x86_16_string_instruction_lowering,
            True,
        ),
        DecompilerStructuringPassSpec(
            "_string_codegen_override_8616",
            _string_codegen_override.apply_x86_16_string_codegen_override,
            True,
        ),
        # Phase 3: Segmented Memory Association Reasoning
        DecompilerStructuringPassSpec(
            "_segmented_memory_analysis_8616",
            _segmented_mem.analyze_x86_16_segmented_memory,
            False,
        ),
        # Phase 2: Type Inference and Recovery
        DecompilerStructuringPassSpec(
            "_type_equivalence_classes_8616",
            _type_equiv.apply_x86_16_type_equivalence_classes,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_array_expression_matching_8616",
            _array_match.apply_x86_16_array_expression_matching,
            False,
            applicable=_array_matching_applicable_after_priming_8616,
        ),
        DecompilerStructuringPassSpec(
            "_structure_field_merging_8616",
            _struct_merge.apply_x86_16_structure_field_merging,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_unobserved_return_lowering_8616",
            neutralize_unobserved_unresolved_returns_8616,
            True,
            StructuringLoweringReplayImpact8616.RETURN_LIVENESS_ONLY,
        ),
        # Phase 4: Robustness & Diagnostics
        DecompilerStructuringPassSpec(
            "_structuring_diagnostics_8616",
            _diagnostics.apply_x86_16_structuring_diagnostics,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_ir_confidence_markers_8616",
            _ir_confidence.apply_x86_16_ir_confidence_markers,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_confidence_and_assumptions_8616",
            _confidence.apply_x86_16_confidence_and_assumptions,
            False,
        ),
        DecompilerStructuringPassSpec(
            "_function_interface_surface_8616",
            _install_function_interface_surface_reporting_only_8616,
            True,
        ),
    )


@cython.ccall
def _condition_evidence_transfer_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Collect typed condition and edge evidence before region structuring.

    Region structuring consumes ``ConditionEdgeEvidence`` to recognize
    edge-guard switch cascades.  The collection belongs before structuring; the
    matching condition materialization also belongs here so the production
    order matches tail-validation priming.  Delaying materialization until the
    late refresh lets downstream structuring see a different guard surface from
    the validation baseline.
    """
    current_root: object
    edge_evidence: object
    func_addr: object
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if not isinstance(func_addr, int):
        return False
    transferred = 0
    if not getattr(codegen, "_inertia_typed_conditions_transferred", False):
        transferred = int(transfer_typed_conditions_to_codegen_8616(project, func_addr, codegen) or 0)
        codegen._inertia_typed_conditions_transferred = True
    current_root = getattr(codegen.cfunc, "statements", None)
    current_surface = _structuring_conditions.structuring_condition_surface_token_8616(codegen)
    materialization_is_current = bool(
        getattr(codegen, "_inertia_structuring_conditions_materialized_after_transfer_8616", False)
        and getattr(codegen, "_inertia_structuring_conditions_materialized_root_8616", None) is current_root
        and operator.eq(getattr(codegen, "_inertia_structuring_conditions_materialized_surface_8616", None), current_surface)
    )
    materialization_changed = False
    if not materialization_is_current:
        materialization_changed = bool(
            _structuring_conditions.apply_structuring_condition_materialization_8616(project, codegen)
        )
    edge_evidence = getattr(codegen, "_inertia_condition_edge_evidence", None)
    if isinstance(edge_evidence, (list, tuple)) and edge_evidence:
        codegen._inertia_condition_edge_evidence_for_structuring_8616 = tuple(edge_evidence)
    codegen._inertia_condition_evidence_transfer_8616 = {
        "condition_count": transferred,
        "edge_evidence_count": len(edge_evidence) if isinstance(edge_evidence, (list, tuple)) else 0,
        "materialization_changed": materialization_changed,
        "owner": "structuring.condition_evidence_transfer",
    }
    codegen._inertia_structuring_conditions_materialized_after_transfer_8616 = True
    codegen._inertia_structuring_conditions_materialized_root_8616 = current_root
    codegen._inertia_structuring_conditions_materialized_surface_8616 = (
        _structuring_conditions.structuring_condition_surface_token_8616(codegen)
    )
    return materialization_changed


@cython.ccall
def prepare_typed_edge_switch_artifacts_8616(codegen: AngrCodegenSurface, *, force: cython.bint = False) -> None:
    """Prepare typed switch artifacts for diagnostics or guarded replacement.

    This is structuring orchestration, not semantic recovery: condition
    evidence must already exist on the codegen/project, and grouped
    structuring plus replacement-safety analysis only materialize structured
    facts for later guarded C AST replacement. Replacement orchestration uses
    ``force`` instead of mutating process-global diagnostic configuration.
    """
    backup_edge_evidence: object
    edge_evidence: object
    func_addr: object
    project: object
    if not force and os.environ.get("INERTIA_ENABLE_TYPED_SWITCH_AST_ARTIFACTS") != "1":
        return
    if getattr(codegen, "_inertia_grouped_structuring_stats_8616", None) is not None:
        return
    try:
        edge_evidence = getattr(codegen, "_inertia_condition_edge_evidence", None)
        if not isinstance(edge_evidence, (list, tuple)) or not edge_evidence:
            backup_edge_evidence = getattr(codegen, "_inertia_condition_edge_evidence_for_structuring_8616", None)
            if isinstance(backup_edge_evidence, (list, tuple)) and backup_edge_evidence:
                codegen._inertia_condition_edge_evidence = tuple(backup_edge_evidence)
                edge_evidence = backup_edge_evidence
        if not isinstance(edge_evidence, (list, tuple)) or not edge_evidence:
            project = getattr(codegen, "project", None)
            func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
            if project is not None and isinstance(func_addr, int):
                transfer_typed_conditions_to_codegen_8616(project, func_addr, codegen)
        _grouped_structuring.GroupedRegionBasedStructuringPass()(codegen)
        _codegen.evaluate_typed_edge_switch_replacement_safety_8616(codegen)
    except Exception as ex:
        codegen._inertia_grouped_structuring_error_8616 = {
            "type": type(ex).__name__,
            "message": str(ex),
        }


@cython.ccall
def _switch_replacement_refusal_8616(
    codegen: AngrCodegenSurface,
    attempted_count: cython.longlong,
    reason: object,
    refused_count: cython.longlong,
    extra: object = None,
) -> cython.bint:
    """Record a refused typed-switch replacement payload and return False."""
    payload: dict[str, object] = {
        "attempted_count": attempted_count,
        "changed": False,
        "refusal_reasons": (reason,),
        "refused_count": refused_count,
        "replaced_count": 0,
        "owner": "structuring.stage",
    }
    if extra:
        payload.update(extra)
    codegen._inertia_typed_edge_switch_ast_replacement_8616 = payload
    return False


@cython.ccall
def _commit_validated_switch_replacement_8616(
    project: object,
    codegen: AngrCodegenSurface,
    root: object,
    original_statements: object,
    before_summary: object,
    result: _codegen.TypedEdgeSwitchAstReplacementResult8616,
) -> cython.bint:
    """Keep a changed switch replacement only when tail validation stays stable."""
    replacement_payload: object
    if project is None or root is None or original_statements is None or before_summary is None:
        if (
            root is not None
            and isinstance(getattr(root, "statements", None), list)
            and original_statements is not None
        ):
            root.statements[:] = original_statements
        return _switch_replacement_refusal_8616(
            codegen,
            int(result.attempted_count),
            "tail_validation_unavailable",
            int(result.replaced_count or result.refused_count or 1),
        )
    try:
        after_fingerprint = fingerprint_x86_16_tail_validation_boundary(project, codegen, mode="live_out")
        after_summary = collect_x86_16_tail_validation_summary(
            project,
            codegen,
            mode="live_out",
            boundary_fingerprint=after_fingerprint,
        )
        validation = compare_x86_16_tail_validation_summaries(before_summary, after_summary)
    except Exception as ex:
        root.statements[:] = original_statements
        return _switch_replacement_refusal_8616(
            codegen,
            int(result.attempted_count),
            f"tail_validation_after_failed:{type(ex).__name__}",
            int(result.replaced_count or result.refused_count or 1),
        )
    if bool(validation.get("changed", False)):
        root.statements[:] = original_statements
        return _switch_replacement_refusal_8616(
            codegen,
            int(result.attempted_count),
            "tail_validation_changed",
            int(result.replaced_count or result.refused_count or 1),
            {
                "tail_validation_status": validation.get("status"),
                "tail_validation_summary": format_x86_16_tail_validation_diff(validation),
            },
        )
    replacement_payload = getattr(codegen, "_inertia_typed_edge_switch_ast_replacement_8616", None)
    if isinstance(replacement_payload, dict):
        replacement_payload["tail_validation_status"] = validation.get("status", "stable")
    codegen._inertia_codegen_decl_refresh_required_8616 = True
    codegen._inertia_force_codegen_regeneration_8616 = True
    return True


@cython.ccall
def apply_typed_edge_switch_ast_replacement_if_enabled_8616(codegen: AngrCodegenSurface) -> cython.bint:
    """Apply typed switch C AST replacement behind opt-in and tail validation.

    The mutation primitive belongs to structuring codegen. This stage-level
    wrapper owns the late opt-in gate and validation-stable rollback boundary
    so CLI fallback orchestration does not need direct imports from the
    structuring implementation.
    """
    cfunc: object
    project: object
    root: object
    if os.environ.get("INERTIA_ENABLE_TYPED_SWITCH_AST_REPLACEMENT") != "1":
        return False
    prepare_typed_edge_switch_artifacts_8616(codegen, force=True)
    project = getattr(codegen, "project", None)
    cfunc = getattr(codegen, "cfunc", None)
    root = getattr(cfunc, "statements", None) if cfunc is not None else None
    original_statements = None
    before_summary = None
    if project is not None and root is not None and isinstance(getattr(root, "statements", None), list):
        original_statements = list(root.statements)
        try:
            before_fingerprint = fingerprint_x86_16_tail_validation_boundary(project, codegen, mode="live_out")
            before_summary = collect_x86_16_tail_validation_summary(
                project,
                codegen,
                mode="live_out",
                boundary_fingerprint=before_fingerprint,
            )
        except Exception as ex:
            return _switch_replacement_refusal_8616(
                codegen, 0, f"tail_validation_baseline_failed:{type(ex).__name__}", 1
            )
    try:
        result = _codegen.replace_typed_edge_switch_ast_8616(codegen)
    except Exception as ex:
        return _switch_replacement_refusal_8616(codegen, 0, f"{type(ex).__name__}: {ex}", 1)
    if not result.changed:
        return False
    return _commit_validated_switch_replacement_8616(
        project,
        codegen,
        root,
        original_statements,
        before_summary,
        result,
    )


@cython.ccall
def record_typed_edge_switch_replacement_diagnostics_8616(codegen: AngrCodegenSurface) -> None:
    """Refresh typed-switch diagnostic payloads through the structuring stage."""
    prepare_typed_edge_switch_artifacts_8616(codegen)
    _codegen._record_typed_edge_switch_lowering_status_8616(codegen)
    _codegen.evaluate_typed_edge_switch_replacement_safety_8616(codegen)


def seqnode_switch_replacement_changed_for_codegen_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Return whether the current C function has a changed SeqNode switch replacement."""
    current_cfunc_addr: object
    seqnode_replacements: object
    seqnode_replacements = getattr(project, "_inertia_typed_switch_seqnode_replacement_8616", None)
    current_cfunc_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    return any(
        isinstance(record, dict)
        and bool(record.get("changed", False))
        and (not isinstance(current_cfunc_addr, int) or operator.eq(record.get("function_addr"), current_cfunc_addr))
        for record in iter((seqnode_replacements if isinstance(seqnode_replacements, list) else ()))
    )


@cython.ccall
def typed_edge_switch_ast_replacement_changed_for_codegen_8616(codegen: AngrCodegenSurface) -> cython.bint:
    """Return whether typed edge-switch C AST replacement changed this codegen."""
    payload: object
    payload = getattr(codegen, "_inertia_typed_edge_switch_ast_replacement_8616", None)
    return isinstance(payload, dict) and bool(payload.get("changed", False))


@cython.ccall
def _replay_segment_global_lowering_after_switch_replacement_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    synthetic_globals: object,
    *,
    cod_metadata: object | None = None,
) -> cython.bint:
    """Replay condition provenance before late segment/global lowering."""
    provenance_changed = replay_codegen_structured_condition_segment_provenance_8616(codegen).changed
    lowering_changed = run_segment_global_materialization_8616(
        project,
        codegen,
        synthetic_globals,
        cod_metadata=cod_metadata,
        include_runtime_segment=True,
    ).changed
    return bool(provenance_changed or lowering_changed)


@cython.ccall
def prune_redundant_loop_break_carriers_after_lowering_8616(codegen: AngrCodegenSurface) -> cython.bint:
    """Prune proven duplicate loop guards after globals have stable identities.

    The implementation remains in Structuring because it changes loop control
    flow. This stage wrapper makes the required Lowering-before-Structuring
    replay order explicit for callers that regenerate an angr C AST late.
    """
    return bool(prune_redundant_loop_break_carriers_8616(codegen))


@cython.ccall
def _replay_materialized_call_stack_metadata_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Replay typed PUSH and caller-cleanup consumption after AST rebuilds."""
    changed = bool(
        prune_materialized_call_push_stack_assignments_8616(
            project,
            codegen,
        )
    )
    changed = bool(prune_consumed_call_cleanup_carriers_8616(project, codegen)) or changed
    return bool(prune_unread_stack_lowered_register_carriers_8616(codegen)) or changed


@cython.ccall
def run_direct_instruction_materialization_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    *,
    function: object | None = None,
    include_direct_stack_mov: cython.bint = True,
    include_direct_stack_incdec: cython.bint = True,
    include_direct_global_incdec: cython.bint = True,
    allow_stack_slot_fallback: cython.bint = True,
    source_kinds: object = None,
    materialize_stack_reloads: cython.bint = True,
    include_callee_saved_spill_prune: cython.bint = True,
    enforce_direct_stack_branch_contract: cython.bint = False,
) -> DirectInstructionMaterializationResult8616:
    """Run direct stack/global instruction materializers in stage-owned order."""
    current_function: object
    current_function = function if function is not None else _current_structuring_function_8616(project, codegen)
    _bind_direct_stack_move_branch_ownership_8616(
        project,
        codegen,
        current_function,
    )
    callee_saved_spill_prune_changed = bool(
        include_callee_saved_spill_prune
        and prune_callee_saved_stack_spills_8616(
            codegen,
            project,
            function=current_function,
        )
    )
    control_stack_escape_changed = materialize_proven_control_stack_escape_8616(
        codegen,
        project,
        function=current_function,
    )
    direct_stack_mov_changed = False
    if include_direct_stack_mov:
        direct_stack_mov_changed = bool(
            materialize_direct_stack_mov_instructions_8616(
                codegen,
                project=project,
                function=current_function,
                allow_stack_slot_fallback=allow_stack_slot_fallback,
                source_kinds=source_kinds,
                materialize_reloads=materialize_stack_reloads,
            )
        )
    direct_stack_incdec_changed = False
    if include_direct_stack_incdec:
        direct_stack_incdec_changed = bool(
            materialize_direct_stack_incdec_instructions_8616(
                codegen,
                project=project,
                function=current_function,
            )
        )
    direct_global_incdec_changed = False
    if include_direct_global_incdec:
        direct_global_incdec_changed = bool(
            materialize_direct_global_incdec_instructions_8616(
                codegen,
                project=project,
                function=current_function,
            )
        )
        codegen._inertia_direct_global_incdec_materialization_structuring_pass_ran_8616 = True
    if current_function is not None:
        branch_materializer = (
            finalize_direct_stack_move_branch_ownership_8616
            if enforce_direct_stack_branch_contract
            else materialize_direct_stack_move_branch_ownership_8616
        )
        direct_stack_mov_changed = (
            branch_materializer(
                project,
                codegen,
                current_function,
            )
            or direct_stack_mov_changed
        )
        direct_stack_mov_changed = (
            materialize_direct_stack_move_loop_entry_ownership_8616(
                project,
                codegen,
                current_function,
            )
            or direct_stack_mov_changed
        )
    result = DirectInstructionMaterializationResult8616(
        direct_stack_mov_changed=direct_stack_mov_changed,
        direct_stack_incdec_changed=direct_stack_incdec_changed,
        direct_global_incdec_changed=direct_global_incdec_changed,
        callee_saved_spill_prune_changed=callee_saved_spill_prune_changed,
        control_stack_escape_changed=control_stack_escape_changed,
    )
    if result.changed:
        codegen._inertia_direct_instruction_materialization_8616 = {
            "direct_stack_mov_changed": result.direct_stack_mov_changed,
            "direct_stack_incdec_changed": result.direct_stack_incdec_changed,
            "direct_global_incdec_changed": result.direct_global_incdec_changed,
            "callee_saved_spill_prune_changed": result.callee_saved_spill_prune_changed,
            "changed": result.changed,
            "owner": "structuring.stage",
        }
    return result


@cython.ccall
def replay_typed_edge_switch_segment_lowering_after_replacement_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    synthetic_globals: object,
    *,
    cod_metadata: object | None = None,
) -> cython.bint:
    """Replay segment/global lowering after typed edge-switch AST replacement."""
    if not typed_edge_switch_ast_replacement_changed_for_codegen_8616(codegen):
        return False
    changed = _replay_segment_global_lowering_after_switch_replacement_8616(
        project,
        codegen,
        synthetic_globals,
        cod_metadata=cod_metadata,
    )
    if changed:
        codegen._inertia_typed_edge_switch_segment_replay_changed_8616 = (
            int(getattr(codegen, "_inertia_typed_edge_switch_segment_replay_changed_8616", 0) or 0) + 1
        )
    return changed


@cython.ccall
def finalize_typed_edge_switch_replacement_if_enabled_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    synthetic_globals: object,
    *,
    cod_metadata: object | None = None,
) -> LateTypedSwitchReplacementFinalizeResult8616:
    """Apply late typed-switch replacement and replay stage-owned lowering.

    This finalizes the typed edge-switch replacement lifecycle owned by the
    structuring stage.  It does not decide whether CLI should regenerate or
    preserve rendered text; it only mutates the C AST through stage-owned
    replacement/replay helpers and reports what changed.
    """
    replacement_changed = apply_typed_edge_switch_ast_replacement_if_enabled_8616(codegen)
    segment_replay_changed = False
    if replacement_changed:
        segment_replay_changed = replay_typed_edge_switch_segment_lowering_after_replacement_8616(
            project,
            codegen,
            synthetic_globals,
            cod_metadata=cod_metadata,
        )
    if segment_replay_changed:
        codegen._inertia_codegen_decl_refresh_required_8616 = True
        codegen._inertia_force_codegen_regeneration_8616 = True
    result = LateTypedSwitchReplacementFinalizeResult8616(
        replacement_changed=bool(replacement_changed),
        segment_replay_changed=bool(segment_replay_changed),
    )
    with contextlib.suppress(Exception):
        codegen._inertia_late_typed_switch_finalize_8616 = {
            "replacement_changed": result.replacement_changed,
            "segment_replay_changed": result.segment_replay_changed,
            "changed": result.changed,
            "owner": "structuring.stage",
        }
    return result


@cython.ccall
def replay_seqnode_switch_segment_lowering_after_replacement_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    synthetic_globals: object,
    *,
    cod_metadata: object | None = None,
) -> cython.bint:
    """Replay segment/global lowering exposed by late SeqNode switch replacement."""
    if not seqnode_switch_replacement_changed_for_codegen_8616(project, codegen):
        return False
    changed = _replay_segment_global_lowering_after_switch_replacement_8616(
        project,
        codegen,
        synthetic_globals,
        cod_metadata=cod_metadata,
    )
    if changed:
        codegen._inertia_seqnode_switch_segment_replay_changed_8616 = (
            int(getattr(codegen, "_inertia_seqnode_switch_segment_replay_changed_8616", 0) or 0) + 1
        )
    return changed


@cython.ccall
def replay_seqnode_switch_condition_materialization_after_replacement_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Replay proven condition materialization for late SeqNode switch bodies.

    The structuring stage owns the SeqNode-replacement gate and typed condition
    transfer/materialization.  Late flag-expression cleanup is delegated
    through the structuring condition facade so CLI keeps only the call-loss
    guarded DCE policy.
    """
    func_addr: object
    if not seqnode_switch_replacement_changed_for_codegen_8616(project, codegen):
        return False
    changed = False
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if isinstance(func_addr, int):
        transfer_typed_conditions_to_codegen_8616(project, func_addr, codegen)
    changed |= bool(_structuring_conditions.apply_structuring_condition_replay_cleanup_8616(project, codegen))
    if changed:
        codegen._inertia_seqnode_switch_condition_replay_changed_8616 = (
            int(getattr(codegen, "_inertia_seqnode_switch_condition_replay_changed_8616", 0) or 0) + 1
        )
    return changed


@cython.ccall
def _dce_result_changed_8616(result: object) -> cython.bint:
    """Read the CLI-owned guarded-DCE callback result without importing CLI types."""
    typed_result = cast(_GuardedDceResult8616, result)
    try:
        return bool(typed_result.changed)
    except AttributeError as exc:
        raise TypeError("guarded-DCE callback must return an object with a boolean changed field") from exc


@cython.ccall
def finalize_seqnode_switch_replay_after_replacement_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    synthetic_globals: object,
    guarded_dce_runner: Callable[[str], object],
    *,
    cod_metadata: object | None = None,
) -> SeqNodeSwitchReplayFinalizeResult8616:
    """Finalize SeqNode switch replay sequencing after late AST replacement.

    The structuring stage owns replay order for segment/global lowering,
    condition materialization, Widening projection folding, and the existing
    Types/Lowering selector identity owner. The supplied DCE callback remains
    CLI-owned because it raises pipeline hard errors with function-context
    policy when a replay-triggered cleanup would lose call expressions.
    """
    segment_replay_changed = replay_seqnode_switch_segment_lowering_after_replacement_8616(
        project,
        codegen,
        synthetic_globals,
        cod_metadata=cod_metadata,
    )
    segment_dce_changed = False
    post_dce_segment_replay_changed = False
    post_dce_segment_dce_changed = False
    if segment_replay_changed:
        segment_dce_changed = _dce_result_changed_8616(
            guarded_dce_runner("SeqNode switch segment replay DCE removed call expressions")
        )
        if segment_dce_changed:
            post_dce_segment_replay_changed = replay_seqnode_switch_segment_lowering_after_replacement_8616(
                project,
                codegen,
                synthetic_globals,
                cod_metadata=cod_metadata,
            )
            if post_dce_segment_replay_changed:
                post_dce_segment_dce_changed = _dce_result_changed_8616(
                    guarded_dce_runner("SeqNode switch post-DCE segment replay removed call expressions")
                )

    condition_replay_changed = replay_seqnode_switch_condition_materialization_after_replacement_8616(
        project,
        codegen,
    )
    condition_dce_changed = False
    post_condition_segment_replay_changed = False
    post_condition_segment_dce_changed = False
    if condition_replay_changed:
        condition_dce_changed = _dce_result_changed_8616(
            guarded_dce_runner("SeqNode switch condition replay DCE removed call expressions")
        )
        post_condition_segment_replay_changed = replay_seqnode_switch_segment_lowering_after_replacement_8616(
            project,
            codegen,
            synthetic_globals,
            cod_metadata=cod_metadata,
        )
        if post_condition_segment_replay_changed:
            post_condition_segment_dce_changed = _dce_result_changed_8616(
                guarded_dce_runner("SeqNode switch post-condition segment replay DCE removed call expressions")
            )

    replacement_changed = seqnode_switch_replacement_changed_for_codegen_8616(project, codegen)
    word_projection_replay_changed = False
    word_projection_dce_changed = False
    if replacement_changed:
        word_projection_replay_changed = materialize_word_projection_recompositions_8616(codegen)
        if word_projection_replay_changed:
            word_projection_dce_changed = _dce_result_changed_8616(
                guarded_dce_runner("SeqNode switch Widening replay DCE removed call expressions")
            )

    selector_replay_changed = False
    if replacement_changed:
        selector_replay_changed = replay_call_return_switch_selectors_8616(codegen)

    result = SeqNodeSwitchReplayFinalizeResult8616(
        segment_replay_changed=bool(segment_replay_changed),
        segment_dce_changed=bool(segment_dce_changed),
        post_dce_segment_replay_changed=bool(post_dce_segment_replay_changed),
        post_dce_segment_dce_changed=bool(post_dce_segment_dce_changed),
        condition_replay_changed=bool(condition_replay_changed),
        condition_dce_changed=bool(condition_dce_changed),
        post_condition_segment_replay_changed=bool(post_condition_segment_replay_changed),
        post_condition_segment_dce_changed=bool(post_condition_segment_dce_changed),
        word_projection_replay_changed=bool(word_projection_replay_changed),
        word_projection_dce_changed=bool(word_projection_dce_changed),
        selector_replay_changed=bool(selector_replay_changed),
    )
    if result.changed:
        codegen._inertia_codegen_decl_refresh_required_8616 = True
        codegen._inertia_force_codegen_regeneration_8616 = True
    with contextlib.suppress(Exception):
        codegen._inertia_seqnode_switch_replay_finalize_8616 = {
            "segment_replay_changed": result.segment_replay_changed,
            "segment_dce_changed": result.segment_dce_changed,
            "post_dce_segment_replay_changed": result.post_dce_segment_replay_changed,
            "post_dce_segment_dce_changed": result.post_dce_segment_dce_changed,
            "condition_replay_changed": result.condition_replay_changed,
            "condition_dce_changed": result.condition_dce_changed,
            "post_condition_segment_replay_changed": result.post_condition_segment_replay_changed,
            "post_condition_segment_dce_changed": result.post_condition_segment_dce_changed,
            "word_projection_replay_changed": result.word_projection_replay_changed,
            "word_projection_dce_changed": result.word_projection_dce_changed,
            "selector_replay_changed": result.selector_replay_changed,
            "changed": result.changed,
            "owner": "structuring.stage",
        }
    return result


def _induction_summary_artifact_8616(codegen: AngrCodegenSurface) -> cython.bint:
    cfunc: object
    project: object
    summary: object
    traits: object
    traits_cache: object
    _base_key: object
    profile: object
    cfunc = getattr(codegen, "cfunc", None)
    project = getattr(codegen, "project", None)
    if cfunc is None or project is None:
        return False
    traits_cache = getattr(project, "_inertia_access_traits", None)
    if not isinstance(traits_cache, dict):
        codegen._inertia_induction_summaries = ()
        return False
    traits = traits_cache.get(getattr(cfunc, "addr", None))
    if not isinstance(traits, dict):
        codegen._inertia_induction_summaries = ()
        return False

    summaries = []
    for _base_key, profile in sorted(
        tuple(build_access_trait_evidence_profiles(traits).items()), key=lambda item: repr(item[0])
    ):
        summary = infer_induction_summary(profile)
        if summary is not None:
            summaries.append(summary)
    codegen._inertia_induction_summaries = tuple(summaries)
    return False


@cython.ccall
def _materialize_structuring_selector_return_branches_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Temporary structuring-owned entry point for CFG-proven selector returns.

    The implementation still lives in the legacy postprocess module while the
    proof helpers are migrated, but the semantic transformation belongs before
    the structuring validation snapshot.  Keeping this call here prevents
    postprocess from being the first layer that repairs switch/selector return
    meaning.
    """
    cfunc: object
    from inertia.postprocess import decompiler_postprocess_stage as _postprocess_stage

    # Dynamic angr boundary: partially initialized codegen fixtures and failed
    # core decompilations may not publish a structured statement root.
    cfunc = getattr(codegen, "cfunc", None)
    if cfunc is None or not hasattr(cfunc, "statements"):
        return False
    codegen._inertia_selector_return_structuring_pass_ran_8616 = True
    return_chain_integrity = require_materialized_return_chain_integrity_8616(
        codegen,
        context="structuring:selector-return-preflight",
    )
    if return_chain_integrity.active:
        return False
    return bool(
        _postprocess_stage._materialize_cfg_selector_return_branches_8616(
            project,
            codegen,
            branch_target_return_expr=recover_branch_target_return_expression_8616,
        )
    )


@cython.dataclasses.dataclass
class _TerminalGraphCallbacks8616:
    """Adapted angr function-graph surface for terminal call-result proofs."""

    project: AngrProjectSurface
    graph: object
    nodes_by_addr: object

    @cython.ccall
    def load_block(self, block_addr: cython.longlong, block_size: cython.longlong) -> object | None:
        """Load one exact-size block through angr's dynamic project factory."""
        block_builder: object
        factory: object
        factory = getattr(self.project, "factory", None)
        block_builder = getattr(factory, "block", None)
        if not callable(block_builder):
            return None
        return cast(object, block_builder(block_addr, size=block_size))

    @cython.ccall
    def successor_addrs(self, block_addr: cython.longlong) -> tuple[cython.longlong, ...]:
        """Return exact in-function successor addresses or raise on ambiguity."""
        successor_addr: object
        successor_reader: object
        successor: object
        candidates = tuple(self.nodes_by_addr.get(block_addr, ()))
        successor_reader = getattr(self.graph, "successors", None)
        if len(candidates) != 1 or not callable(successor_reader):
            raise ValueError(f"ambiguous Structuring graph node at {block_addr:#x}")
        raw_successors = successor_reader(candidates[0])
        if not isinstance(raw_successors, Iterable):
            raise ValueError(f"missing Structuring successors at {block_addr:#x}")
        successors = tuple(raw_successors)
        successor_addrs: list[cython.longlong] = []
        for successor in successors:
            successor_addr = getattr(successor, "addr", None)
            if not isinstance(successor_addr, int):
                raise ValueError(f"missing Structuring successor address at {block_addr:#x}")
            successor_addrs.append(successor_addr)
        return tuple(successor_addrs)

    @staticmethod
    def branch_target_imm(insn: object) -> int | None:
        """Read one direct branch target through the Capstone operand boundary."""
        raw_operands: object
        raw_operands = getattr(insn, "operands", ())
        operands = tuple(raw_operands) if isinstance(raw_operands, Iterable) else ()
        if not operands:
            return None
        first_operand = operands[0]
        if int(getattr(first_operand, "type", -1)) != 2:
            return None
        return int(getattr(first_operand, "imm", 0))

    @staticmethod
    def call_result_contract(call: CFunctionCall) -> TerminalCallResultContract8616:
        """Consume the Types/Lowering-owned callee result verdict."""
        return callee_result_contract_8616(call.callee_func)


@cython.ccall
def _terminal_graph_census_8616(
    function: object,
) -> tuple[object, dict[cython.longlong, list[object]], list[tuple[cython.longlong, cython.longlong]]]:
    """Normalize the angr function graph into node map and block ranges."""
    graph: object
    node_addr: object
    node_size: object
    node: object
    graph = getattr(function, "graph", None)
    nodes_view = getattr(graph, "nodes", ()) if graph is not None else ()
    try:
        raw_nodes = nodes_view() if callable(nodes_view) else nodes_view
        nodes = tuple(raw_nodes) if isinstance(raw_nodes, Iterable) else ()
    except Exception:
        nodes = ()
    nodes_by_addr: dict[cython.longlong, list[object]] = {}
    block_ranges: list[tuple[cython.longlong, cython.longlong]] = []
    for node in nodes:
        node_addr = getattr(node, "addr", None)
        node_size = getattr(node, "size", None)
        if not isinstance(node_addr, int) or not isinstance(node_size, int) or node_size <= 0:
            continue
        nodes_by_addr.setdefault(node_addr, []).append(node)
        block_ranges.append((node_addr, node_size))
    return graph, nodes_by_addr, block_ranges


def _terminal_call_result_return_callbacks_8616(
    project: AngrProjectSurface,
    function: object,
) -> TerminalCallResultReturnCallbacks8616:
    """Adapt the exact active angr function graph to the typed Structuring proof."""
    # Dynamic boundary: networkx and angr Function/BlockNode objects are
    # third-party surfaces. Normalize them once before the owning proof runs.
    graph, nodes_by_addr, block_ranges = _terminal_graph_census_8616(function)
    surface = _TerminalGraphCallbacks8616(project, graph, nodes_by_addr)
    return TerminalCallResultReturnCallbacks8616(
        iter_c_nodes_deep=_iter_c_nodes_deep_8616,
        function_block_ranges=lambda: tuple(block_ranges),
        load_block=surface.load_block,
        successor_addrs=surface.successor_addrs,
        branch_target_imm=surface.branch_target_imm,
        call_result_contract=surface.call_result_contract,
    )


@cython.ccall
def _materialize_structuring_terminal_call_result_return_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Materialize one caller-observed terminal call result at Structuring."""
    active_function: object
    cfunc: object
    function_addr: object
    observation: object
    root: object
    cfunc = getattr(codegen, "cfunc", None)
    root = getattr(cfunc, "statements", None)
    function_addr = getattr(cfunc, "addr", None)
    active_function = getattr(project, "_inertia_active_structuring_function_8616", None)
    caller_use = CallerReturnUseVerdict8616.UNKNOWN
    if isinstance(function_addr, int):
        observation = proven_function_result_observation_8616(project, function_addr)
        if observation is not None:
            caller_use = observation
    if root is None or active_function is None:
        return False
    return_type_result = apply_terminal_call_return_type_evidence_8616(
        project,
        active_function,
    )
    if return_type_result.evidence.materialized_count > 0:
        materialize_annotated_stack_prototype_8616(project, codegen)
    callbacks = _terminal_call_result_return_callbacks_8616(
        project,
        active_function,
    )
    interrupt_result_changed = materialize_software_interrupt_terminal_results_8616(
        root,
        codegen,
        callbacks,
    )
    interrupt_replay_changed = False
    if interrupt_result_changed:
        interrupt_replay_changed = bool(materialize_software_interrupt_calls_8616(codegen))
        interrupt_replay_changed = (
            bool(materialize_software_interrupt_status_outputs_8616(codegen))
            or interrupt_replay_changed
        )
    terminal_call_stats = materialize_terminal_call_result_return_8616(
        root,
        codegen,
        caller_use=caller_use,
        callbacks=callbacks,
    )
    codegen._inertia_terminal_call_result_return_stats_8616 = terminal_call_stats
    return (
        interrupt_result_changed
        or interrupt_replay_changed
        or terminal_call_stats.status is TerminalCallResultReturnStatus8616.MATERIALIZED
    )


def _materialize_structuring_wide_stack_return_predicate_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Materialize a complete pure wide comparison/return CFG atomically."""
    raw_conditions: object
    from inertia.postprocess import decompiler_postprocess_stage as _postprocess_stage

    raw_conditions = getattr(codegen, "_inertia_typed_conditions", ())
    if not isinstance(raw_conditions, (list, tuple)):
        return False
    conditions = tuple(
        condition
        for condition in iter(raw_conditions)
        if isinstance(condition, ConditionIR)
    )
    if len(conditions) < 2:
        return False

    def prove_pair(high_value: IRValue, low_value: IRValue) -> cython.bint:
        """Consume exact Widening evidence for one adjacent stack pair."""
        high_expression = lower_ir_value_to_c_expr_8616(
            high_value,
            project,
            codegen,
        )
        low_expression = lower_ir_value_to_c_expr_8616(
            low_value,
            project,
            codegen,
        )
        proven = bool(
            proven_wide_stack_ir_pair_8616(
                high_value,
                low_value,
                high_expression,
                low_expression,
            )
            or proven_recorded_wide_condition_stack_pair_8616(
                codegen,
                high_value,
                low_value,
            )
        )
        return proven

    def materialize_condition(condition: ConditionIR) -> CExpression | None:
        """Lower one graph-proven wide leaf and record its argument types."""
        expression: object
        expression = _structuring_conditions.materialize_condition_ir_expression_8616(
            project,
            codegen,
            condition,
        )
        if expression is not None:
            record_wide_condition_argument_type_evidence_8616(codegen, condition)
        return expression

    result = materialize_wide_stack_return_predicate_8616(
        codegen,
        conditions,
        _structuring_conditions.condition_chain_successors_8616(project, codegen),
        prove_pair,
        lambda target: recover_branch_target_return_expression_8616(
            project,
            codegen,
            target,
        ),
        _same_c_expression_8616,
        materialize_condition,
        effects_are_safe=not _postprocess_stage._selector_function_has_unsafe_effects_8616(
            project,
            codegen,
        ),
    )
    if (
        result.stats.classified_fact_count > 0
        and result.stats.materialized_count == 0
    ):
        raise PipelineHardError(
            "classified wide-stack return predicate was not materialized"
        )
    return bool(result.changed)


@cython.ccall
def _label_terminal_typed_conditions_8616(
    codegen: AngrCodegenSurface,
) -> tuple[ConditionIR, ...]:
    """Read the lazily attached ConditionIR census at the codegen boundary.

    Dynamic angr codegen boundary: the census is attached lazily by
    condition materialization and may be absent.
    """
    census = getattr(codegen, "_inertia_typed_conditions", None)
    return tuple(census or ())


@cython.ccall
def _materialize_structuring_return_chains_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    *,
    materialize_wide_return_predicate: cython.bint = True,
) -> cython.bint:
    """Materialize CFG-proven return chains and redundant assignment diamonds.

    This is semantic control-flow materialization and must run before the
    structuring validation snapshot. New proofs and AST mutations belong in
    ``structuring/return_chains.py``. The remaining legacy postprocess callbacks
    are dynamic angr/codegen adapters and migration debt; postprocess must never
    become the first layer that makes these semantics visible.
    """
    cfunc: object
    root: object
    from inertia.postprocess import decompiler_postprocess_stage as _postprocess_stage

    codegen._inertia_return_chains_structuring_pass_ran_8616 = True
    changed = _materialize_structuring_terminal_call_result_return_8616(project, codegen)
    stored_return_result = materialize_stored_call_return_early_exit_8616(project, codegen)
    changed = stored_return_result.changed or changed
    terminal_value_result = _terminal_register_values.materialize_linear_terminal_return_value_8616(
        project,
        codegen,
        _current_structuring_function_8616(project, codegen),
        recover_proven_value=_postprocess_stage._linear_terminal_ax_return_expr_8616,
        expressions_equivalent=_same_c_expression_8616,
    )
    codegen._inertia_terminal_return_value_materialization_result_8616 = terminal_value_result
    changed = terminal_value_result.changed or changed
    cfunc = getattr(codegen, "cfunc", None)
    root = getattr(cfunc, "statements", None)
    tagged_return_result = materialize_tagged_terminal_return_values_8616(
        project,
        codegen,
        _current_structuring_function_8616(project, codegen),
        expressions_equivalent=_same_c_expression_8616,
    )
    changed = tagged_return_result.changed or changed
    label_terminal_result = materialize_label_terminal_return_chains_8616(
        project,
        codegen,
        LabelTerminalReturnCallbacks8616(
            typed_conditions=functools.partial(
                _label_terminal_typed_conditions_8616, codegen,
            ),
            recover_return_expr=recover_branch_target_return_expression_8616,
            expressions_equivalent=_same_c_expression_8616,
            iter_c_nodes_deep=_iter_c_nodes_deep_8616,
        ),
    )
    changed = label_terminal_result.changed or changed
    changed = bool(_postprocess_stage._materialize_missing_terminal_ax_return_8616(project, codegen)) or changed
    codegen._inertia_missing_terminal_ax_return_structuring_pass_ran_8616 = True
    changed = bool(_postprocess_stage._materialize_empty_if_return_branches_8616(project, codegen)) or changed
    changed = bool(_postprocess_stage._materialize_cfg_mask_accumulator_8616(project, codegen)) or changed
    codegen._inertia_cfg_mask_accumulator_structuring_pass_ran_8616 = True
    changed = bool(_postprocess_stage._materialize_stack_byte_pair_return_pass_8616(project, codegen)) or changed
    codegen._inertia_stack_byte_pair_return_structuring_pass_ran_8616 = True
    if root is not None:
        identical_arm_stats = collapse_surplus_identical_assignment_arms_8616(
            root,
            project,
            branch_count=_postprocess_stage._real_conditional_branch_count_for_codegen_8616(
                project,
                codegen,
            ),
            expression_callbacks=_postprocess_stage._expression_fingerprint_callbacks_8616(),
            branch_callbacks=_postprocess_stage._condition_branch_tag_callbacks_8616(
                project,
            ),
        )
        codegen._inertia_identical_assignment_arm_collapse_stats_8616 = (
            identical_arm_stats
        )
        codegen._inertia_identical_assignment_arm_structuring_pass_ran_8616 = True
        changed = identical_arm_stats.materialized_count > 0 or changed
    if materialize_wide_return_predicate:
        changed = bool(
            _materialize_structuring_wide_stack_return_predicate_8616(project, codegen)
        ) or changed
    return changed


@cython.ccall
def _materialize_structuring_void_tail_call_guard_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Structuring-owned repair for CFG-proven void tail-call guards.

    The implementation currently reuses legacy CFG return-expression helpers
    from the postprocess module, but the transformation is intentionally wired
    before structuring validation so postprocess is not the first semantic owner.
    """
    from inertia.postprocess import decompiler_postprocess_stage as _postprocess_stage

    codegen._inertia_void_tail_call_guard_structuring_pass_ran_8616 = True
    return bool(_postprocess_stage._materialize_void_tail_call_guard_from_cfg_8616(project, codegen))


@cython.ccall
def _repair_structuring_loop_exit_return_guards_8616(codegen: AngrCodegenSurface) -> cython.bint:
    """Run structuring-owned loop-exit return guard repair before validation."""
    codegen._inertia_loop_exit_guard_structuring_pass_ran_8616 = True
    return bool(repair_loop_exit_return_guards_8616(codegen, default_loop_exit_return_guard_callbacks_8616()))


@cython.ccall
def _repair_structuring_unresolved_function_exit_gotos_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run structuring-owned unresolved function-exit goto repair before validation."""
    from inertia.postprocess import decompiler_postprocess as _postprocess

    changed = bool(_postprocess._repair_unresolved_function_exit_gotos_8616(project, codegen))
    codegen._inertia_unresolved_exit_goto_structuring_pass_ran_8616 = True
    return changed


@cython.ccall
def _materialize_structuring_pointer_arg_indirect_loads_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Orchestrate Types/Lowering-owned pointer-argument materialization."""
    try:
        target = str(project._inertia_c_target or "portable-flat")
    except AttributeError:
        target = "portable-flat"
    try:
        changed = bool(apply_runtime_segment_lowering_8616(codegen, target=target))
        changed = bool(apply_segmented_load_widening_8616(codegen)) or changed
        changed = bool(materialize_register_indirect_call_target_types_8616(codegen)) or changed
        if os.environ.get("INERTIA_DEBUG_POINTER_MEMORY_IDIOMS") == "1":
            try:
                facts = codegen._inertia_near_pointer_argument_facts_8616
            except AttributeError:
                facts = ()
            try:
                stats = codegen._inertia_near_pointer_argument_stats_8616
            except AttributeError:
                stats = None
            try:
                segment_stats = codegen._inertia_segment_access_lowering_stats_8616
            except AttributeError:
                segment_stats = None
            logging.getLogger(__name__).warning(
                "[pointer-argument-lowering] changed=%r facts=%r stats=%r segment_stats=%r",
                changed,
                facts,
                stats,
                segment_stats,
            )
        return changed
    finally:
        codegen._inertia_pointer_arg_indirect_structuring_pass_ran_8616 = True


@cython.ccall
def _materialize_structuring_callsite_prototypes_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Materialize typed call targets, identities, shared calls, and prototypes.

    Existing calls are bound and split before missing-target recovery so a
    rebased renderer name cannot manufacture a duplicate call. Newly recovered
    calls are rebound before prototype materialization.
    """
    from inertia.postprocess import decompiler_postprocess_calls as _calls

    try:
        _calls._bind_callee_pointer_argument_classifier_8616(
            project,
            callee_pointer_argument_is_proven_8616,
        )
        changed = bool(_calls._attach_callsite_summaries_8616(project, codegen))
        changed = bool(_codegen.split_distinct_condition_call_occurrences_8616(codegen)) or changed
        recovered = bool(_calls._recover_missing_direct_calls_from_evidence_8616(project, codegen))
        changed = recovered or changed
        if recovered:
            changed = bool(_calls._attach_callsite_summaries_8616(project, codegen)) or changed
            changed = bool(_codegen.split_distinct_condition_call_occurrences_8616(codegen)) or changed
        changed = bool(_calls._materialize_callsite_prototypes_8616(project, codegen)) or changed
        return changed
    finally:
        codegen._inertia_call_target_structuring_pass_ran_8616 = True
        codegen._inertia_callsite_prototypes_structuring_pass_ran_8616 = True


@cython.ccall
def _close_final_structuring_callsites_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Materialize late-published typed callsites once at the final boundary."""
    try:
        inventory = codegen._inertia_callsite_summary_inventory_8616
    except AttributeError:
        return False
    if not isinstance(inventory, dict) or not inventory:
        return False
    from inertia.lowering.consumed_stack_address_setup import prune_consumed_stack_address_setup_8616

    changed = _materialize_structuring_callsite_prototypes_8616(project, codegen)
    return prune_consumed_stack_address_setup_8616(project, codegen, codegen.cfunc.statements, inventory) or changed


def _bind_structuring_callsite_consumers_8616(codegen: AngrCodegenSurface) -> None:
    """Bind Types/Lowering replay services before any Structuring mode diverges."""
    from inertia.lowering.callsite_pointer_values import bind_near_pointer_argument_value_lowerer_8616
    from inertia.lowering.near_pointer_argument_values import materialize_near_pointer_argument_value_8616
    from inertia.postprocess import decompiler_postprocess_calls as _calls

    bind_near_pointer_argument_value_lowerer_8616(codegen, materialize_near_pointer_argument_value_8616)
    _calls._bind_call_target_identity_consumer_8616(codegen, canonicalize_callsite_target_identities_8616)
    _calls._bind_call_argument_rematerialization_classifier_8616(
        codegen,
        call_argument_requires_typed_rematerialization_8616,
    )
    _calls._bind_call_argument_setup_liveness_classifier_8616(
        codegen,
        call_argument_setup_is_proven_dead_8616,
    )
    _calls._bind_callsite_argument_replay_consumer_8616(
        codegen,
        _replay_structuring_callsite_arguments_after_regeneration_8616,
    )
    _calls._bind_fixed_stack_probe_frame_lowerer_8616(
        codegen,
        replay_fixed_stack_probe_callsite_artifacts_8616,
    )
    _calls._bind_call_return_frame_argument_lowerer_8616(
        codegen,
        lambda project, codegen: prune_exact_call_return_frame_arguments_8616(
            project,
            codegen,
        ).changed,
    )
    _calls._bind_function_result_observation_provider_8616(
        codegen,
        proven_function_result_observation_8616,
    )
    _calls._bind_segment_address_provenance_attacher_8616(codegen, attach_callsite_segment_address_provenance_8616)
    _calls._bind_segment_push_source_lowerer_8616(codegen, runtime_segment_push_source_cvar_8616)


def _replay_structuring_callsite_arguments_after_regeneration_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    *,
    preserve_setup: cython.bint = False,
) -> cython.bint:
    """Replay source-backed arguments through the owning call-context protocol."""
    def consume() -> cython.bint:
        """Retain the existing typed consumer and its setup-pruning contract."""
        return _replay_unbound_structuring_callsite_arguments_after_regeneration_8616(
            project, codegen, preserve_setup=preserve_setup)

    return run_call_stack_input_aware_lowering_8616(codegen, consume)


@cython.ccall
def _replay_unbound_structuring_callsite_arguments_after_regeneration_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    *,
    preserve_setup: cython.bint = False,
) -> cython.bint:
    """Reconsume typed callsite facts after core replaces the structured AST."""
    from inertia.lowering.far_callback_call_materialization import materialize_binary_far_callback_calls_8616
    from inertia.postprocess import decompiler_postprocess_calls as _calls

    _bind_structuring_callsite_consumers_8616(codegen)
    controls = _calls._ensure_callsite_materialization_controls_8616(codegen)
    previous_consumed_prune = controls._inertia_callsite_disable_consumed_arg_store_prune_8616
    previous_probe_prune = controls._inertia_callsite_disable_stack_probe_setup_prune_8616
    if preserve_setup:
        controls._inertia_callsite_disable_consumed_arg_store_prune_8616 = True
        controls._inertia_callsite_disable_stack_probe_setup_prune_8616 = True
    try:
        changed = bool(
            _calls.replay_callsite_stack_arguments_after_regeneration_8616(
                project,
                codegen,
            )
        )
        far_callback_result = materialize_binary_far_callback_calls_8616(project, codegen)
        changed = far_callback_result.changed or changed
        return finalize_shared_call_occurrences_8616(project, codegen) or changed
    finally:
        controls._inertia_callsite_disable_consumed_arg_store_prune_8616 = previous_consumed_prune
        controls._inertia_callsite_disable_stack_probe_setup_prune_8616 = previous_probe_prune


def _materialize_structuring_callsite_stack_arguments_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Consume typed callsite facts while keeping architectural inputs coherent."""
    def consume() -> cython.bint:
        """Run source-backed argument consumers before rebinding their C context."""
        return _materialize_unbound_structuring_callsite_stack_arguments_8616(project, codegen)

    return run_call_stack_input_aware_lowering_8616(codegen, consume)


@cython.ccall
def _materialize_unbound_structuring_callsite_stack_arguments_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Consume existing typed callsite facts before Structuring validation.

    Call-target discovery remains a frontend responsibility. This bridge
    consumes stack-argument facts but never discovers or guesses calls.
    Exact PUSH effects consumed by materialized arguments are pruned here so
    the Lowering result is part of the Structuring baseline, not a Rewrite
    semantic delta. Stack-probe setup pruning remains disabled because it uses
    a separate compatibility proof.
    """
    from inertia.lowering.far_callback_call_materialization import materialize_binary_far_callback_calls_8616
    from inertia.postprocess import decompiler_postprocess_calls as _calls

    _bind_structuring_callsite_consumers_8616(codegen)
    controls = _calls._ensure_callsite_materialization_controls_8616(codegen)
    previous_stack_probe_setup_prune = controls._inertia_callsite_disable_stack_probe_setup_prune_8616
    controls._inertia_callsite_disable_stack_probe_setup_prune_8616 = True
    try:
        changed = bool(
            _calls._materialize_callsite_stack_arguments_8616(
                project,
                codegen,
            )
        )
        argument_join_changed = materialize_call_argument_joins_8616(project, codegen)
        changed = argument_join_changed or changed
        far_callback_result = materialize_binary_far_callback_calls_8616(project, codegen)
        changed = far_callback_result.changed or changed
        if argument_join_changed or far_callback_result.changed:
            changed = bool(
                prune_materialized_call_push_stack_assignments_8616(
                    project,
                    codegen,
                )
            ) or changed
        changed = bool(_calls._replay_call_target_identity_consumer_8616(project, codegen)) or changed
        return finalize_shared_call_occurrences_8616(project, codegen) or changed
    finally:
        controls._inertia_callsite_disable_stack_probe_setup_prune_8616 = previous_stack_probe_setup_prune
        codegen._inertia_callsite_stack_arguments_structuring_pass_ran_8616 = True


@cython.ccall
def _repair_structuring_synthetic_internal_calls_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Prune no-summary internal-target calls using structuring CFG evidence."""
    changed = repair_synthetic_internal_calls_from_evidence_8616(project, codegen)
    codegen._inertia_synthetic_internal_call_structuring_pass_ran_8616 = True
    return bool(changed)


@cython.ccall
def _materialize_structuring_stdlib_call_chains_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run structuring-owned call-chain materialization before validation."""
    from inertia.postprocess import decompiler_postprocess_calls as _calls

    try:
        return bool(_calls._materialize_stdlib_call_chains_8616(project, codegen))
    finally:
        codegen._inertia_stdlib_call_chains_structuring_pass_ran_8616 = True


@cython.ccall
def _materialize_structuring_loop_idioms_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run structuring-owned loop idiom materializers before validation.

    These passes still reuse legacy instruction/CFG proof helpers while their
    evidence builders are split out, but the transformations materialize loop
    state and therefore belong before the structuring validation snapshot.
    """
    from inertia.postprocess import decompiler_postprocess_stage as _postprocess_stage

    try:
        changed = bool(_postprocess_stage._materialize_global_byte_index_sum_loop_8616(project, codegen))
        return changed
    finally:
        codegen._inertia_loop_idiom_structuring_pass_ran_8616 = True


@cython.ccall
def _materialize_structuring_unconsumed_loop_break_jcc_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run Structuring-owned loop-break JCC materialization exactly once.

    The C AST repair now lives in ``structuring.loop_break_jcc``.  The remaining
    dynamic JCC proof callbacks are still supplied by the legacy postprocess
    module until those proof helpers are split, but execution belongs before the
    structuring validation snapshot.
    """
    from inertia.postprocess import decompiler_postprocess_stage as _postprocess_stage

    try:
        return bool(_postprocess_stage._materialize_unconsumed_loop_break_jcc_8616(project, codegen))
    finally:
        codegen._inertia_unconsumed_loop_break_jcc_structuring_pass_ran_8616 = True


@cython.ccall
def _repair_structuring_switch_loop_exit_returns_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run structuring-owned switch loop-exit return repair before validation."""
    codegen._inertia_switch_loop_exit_return_structuring_pass_ran_8616 = True
    return bool(repair_switch_loop_exit_returns_from_evidence_8616(project, codegen))


@cython.ccall
def _collapse_structuring_switch_loop_tail_breaks_8616(
    project,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Collapse exact switch exits after condition and return materialization."""
    del project
    result = materialize_switch_loop_tail_breaks_8616(codegen.cfunc.statements)
    codegen._inertia_structuring_switch_loop_tail_break_result_8616 = result
    return bool(result.changed)


@cython.ccall
def _materialize_structuring_return_shape_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Consume structuring-proven return shape and its AST form before validation.

    The legacy classifier remains in the postprocess compatibility module while
    its proof helpers are migrated. Structuring invokes it immediately after
    CFG-backed exit-return repair, then materializes void returns while retaining
    call side effects, so rewrite is not the first layer to change the function
    interface or return statement shape.
    """
    from inertia.postprocess import decompiler_postprocess as _postprocess

    changed = bool(_postprocess._classify_return_shape_8616(project, codegen))
    void_returns_changed = bool(_postprocess._prune_void_function_return_values_8616(project, codegen))
    return void_returns_changed or changed


@cython.ccall
def _repair_structuring_conditional_continue_guards_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run structuring-owned conditional-continue guard repair before validation."""
    codegen._inertia_conditional_continue_guard_structuring_pass_ran_8616 = True
    return bool(repair_conditional_continue_guards_from_evidence_8616(project, codegen))


@cython.ccall
def _repair_structuring_pretest_loop_break_guards_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run structuring-owned pretest loop-break guard repair before validation."""
    codegen._inertia_pretest_loop_break_guard_structuring_pass_ran_8616 = True
    return bool(repair_pretest_loop_break_guards_from_evidence_8616(project, codegen))


@cython.ccall
def recover_structuring_canonical_for_loops_8616(codegen: AngrCodegenSurface) -> cython.bint:
    """Replay Structuring-owned canonical loop recovery on a live C AST."""
    return bool(recover_canonical_for_loops_8616(codegen))


@cython.ccall
def _repair_structuring_hoisted_jcc_target_copies_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run structuring-owned hoisted JCC target-copy repair before validation."""
    codegen._inertia_hoisted_jcc_target_copy_structuring_pass_ran_8616 = True
    return bool(repair_hoisted_jcc_target_copies_from_evidence_8616(project, codegen))


DECOMPILER_STRUCTURING_PASSES: object = _build_decompiler_structuring_passes()


@contextlib.contextmanager
def _guard_condition_processor_multibit_bool_predicates_8616(project: AngrProjectSurface) -> Iterator[None]:
    """Normalize multi-bit AIL branch predicates to explicit nonzero Bool ASTs.

    angr's condition processor may return a BV for Register/Load/VirtualVariable
    leaves even when the caller requests ``must_bool=True``. x86 conditional
    branch semantics are explicit nonzero tests for such values, so structuring
    must see a Bool predicate instead of asserting later in short-circuit
    recovery.
    """
    try:
        from angr.analyses.decompiler.condition_processor import ConditionProcessor
    except Exception:
        yield
        return

    condition_processor_cls = cast(Any, ConditionProcessor)
    orig = condition_processor_cls.claripy_ast_from_ail_condition
    if getattr(orig, "_inertia_8616_multibit_bool_guard", False):
        yield
        return

    tally = _MultibitBoolTally8616()

    def _claripy_ast_from_ail_condition_8616(
        self: AngrConditionProcessorSurface,
        condition: object,
        *,
        nobool: cython.bint = False,
        must_bool: cython.bint = False,
        ins_addr: cython.longlong = 0,
    ) -> ClaripyConditionSurface:
        return _multibit_bool_ast_from_ail_8616(
            self,
            condition,
            orig,
            tally,
            nobool=nobool,
            must_bool=must_bool,
            ins_addr=ins_addr,
        )

    cast(Any, _claripy_ast_from_ail_condition_8616)._inertia_8616_multibit_bool_guard = True
    condition_processor_cls.claripy_ast_from_ail_condition = _claripy_ast_from_ail_condition_8616
    try:
        yield
    finally:
        condition_processor_cls.claripy_ast_from_ail_condition = orig
        if tally.normalized_count:
            current = int(getattr(project, "_inertia_condition_predicate_multibit_bool_normalized", 0) or 0)
            project._inertia_condition_predicate_multibit_bool_normalized = current + tally.normalized_count
        if tally.refused_count:
            current = int(getattr(project, "_inertia_condition_predicate_multibit_bool_refused", 0) or 0)
            project._inertia_condition_predicate_multibit_bool_refused = current + tally.refused_count


@cython.dataclasses.dataclass
class _MultibitBoolTally8616:
    """Mutable normalization/refusal counts for the bool-predicate monkeypatch."""

    normalized_count: cython.longlong = 0
    refused_count: cython.longlong = 0


@cython.ccall
def _multibit_bool_ast_from_ail_8616(
    self: AngrConditionProcessorSurface,
    condition: object,
    orig: Callable[..., ClaripyConditionSurface],
    tally: _MultibitBoolTally8616,
    *,
    nobool: cython.bint = False,
    must_bool: cython.bint = False,
    ins_addr: cython.longlong = 0,
) -> ClaripyConditionSurface:
    """Return a Bool predicate for multi-bit AIL branch conditions."""
    result: object
    import claripy

    from inertia.structuring.symbolic_ite import convert_symbolic_ite_8616

    result = convert_symbolic_ite_8616(self, condition, must_bool=must_bool)
    if result is None:
        result = orig(self, condition, nobool=nobool, must_bool=must_bool, ins_addr=ins_addr)
    if must_bool and isinstance(result, claripy.ast.Bool):
        from inertia.structuring.symbolic_condition_origin import preserve_symbolic_condition_origin_8616

        return preserve_symbolic_condition_origin_8616(self, condition, result)
    if not must_bool or isinstance(result, claripy.ast.Bool):
        return result
    if isinstance(result, claripy.ast.BV):
        size = int(result.size())
        if size > 0:
            tally.normalized_count += 1
            return operator.ne(result, claripy.BVV(0, size))
    tally.refused_count += 1
    return result


@cython.ccall
def _semantic_validation_pass_names_8616() -> tuple[str, ...]:
    return (
        "_simplify_structured_expressions_8616",
        "_segmented_memory_reasoning_8616",
        "_array_expression_matching_8616",
        "_structuring_codegen_8616",
        "_canonical_for_loop_recovery_8616",
        "_widening_copy_propagation_8616",
    )


@cython.ccall
def _function_complexity_for_structuring_validation_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> tuple[cython.longlong, cython.longlong]:
    block_addr: object
    blocks: object
    bytes_: object
    cached: object
    func_addr: object
    function: object
    functions: object
    info: object
    block: object
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    try:
        functions = getattr(getattr(project, "kb", None), "functions", None)
        function = (
            functions.function(func_addr, create=False)
            if functions is not None and isinstance(func_addr, int) and func_addr >= 0
            else None
        )
        if function is None:
            return 0, 0
        info = getattr(function, "info", None)
        if isinstance(info, MutableMapping):
            cached = info.get("_inertia_function_complexity")
            if isinstance(cached, MutableMapping):
                blocks = cached.get("blocks")
                bytes_ = cached.get("bytes")
                if isinstance(blocks, int) and isinstance(bytes_, int):
                    return max(0, blocks), max(0, bytes_)
        local_blocks = tuple((getattr(function, "_local_blocks", {}) or {}).values())
        blocks = local_blocks or tuple(getattr(function, "blocks", ()) or ())
        if blocks:
            block_count = 0
            byte_count = 0
            for block in blocks:
                block_addr = getattr(block, "addr", None)
                if isinstance(block_addr, int):
                    block_count += 1
                byte_count += int(
                    getattr(block, "size", 0)
                    or len(getattr(block, "bytes", b"") or b"")
                    or len(getattr(block, "bytestr", b"") or b"")
                )
            return block_count, byte_count
        return len(getattr(function, "block_addrs_set", ()) or ()), 0
    except Exception:
        return 0, 0


@cython.ccall
def _structuring_pass_validation_skip_reason_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface
) -> StructuringPassValidationSkipReason8616 | None:
    blocks, bytes_ = _function_complexity_for_structuring_validation_8616(project, codegen)
    if blocks >= _STRUCTURING_PASS_VALIDATION_LARGE_BLOCK_THRESHOLD_8616:
        return StructuringPassValidationSkipReason8616.LARGE_FUNCTION_BLOCK_COUNT
    if bytes_ >= _STRUCTURING_PASS_VALIDATION_LARGE_BYTE_THRESHOLD_8616:
        return StructuringPassValidationSkipReason8616.LARGE_FUNCTION_BYTE_SIZE
    return None


@cython.ccall
def _large_function_for_structuring_pass_validation_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    return _structuring_pass_validation_skip_reason_8616(project, codegen) is not None


@cython.ccall
def _current_structuring_function_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> object | None:
    active_addr: object
    active_function: object
    func_addr: object
    function: object
    functions: object
    original_delta: object
    candidate_addr: object
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if not isinstance(func_addr, int):
        return None
    candidate_addrs: list[cython.longlong] = []
    if _structuring_project_maps_addr_8616(project, func_addr):
        candidate_addrs.append(func_addr)
    original_delta = getattr(project, "_inertia_original_linear_delta", None)
    if isinstance(original_delta, int) and original_delta:
        candidate_addrs.extend((func_addr - original_delta, func_addr + original_delta))
    candidate_addrs.append(func_addr)
    active_function = getattr(project, "_inertia_active_structuring_function_8616", None)
    active_addr = getattr(active_function, "addr", None)
    if isinstance(active_addr, int) and active_addr in candidate_addrs:
        return active_function
    functions = getattr(getattr(project, "kb", None), "functions", None)
    if functions is None:
        return None
    seen: set[cython.longlong] = set()
    for candidate_addr in candidate_addrs:
        if candidate_addr in seen or candidate_addr < 0:
            continue
        seen.add(candidate_addr)
        with contextlib.suppress(Exception):
            function = functions.function(addr=candidate_addr, create=False)
            if function is not None:
                return cast(object, function)
    return None


@contextlib.contextmanager
def active_structuring_function_8616(
    project: AngrProjectSurface,
    function: object,
) -> Iterator[None]:
    """Expose the exact active angr function to Structuring for one analysis."""
    previous: object
    attribute = "_inertia_active_structuring_function_8616"
    had_previous = hasattr(project, attribute)
    previous = getattr(project, attribute, None)
    setattr(project, attribute, function)
    try:
        yield
    finally:
        if had_previous:
            setattr(project, attribute, previous)
        else:
            with contextlib.suppress(Exception):
                delattr(project, attribute)


@cython.ccall
def _structuring_project_maps_addr_8616(project: AngrProjectSurface, addr: cython.longlong) -> cython.bint:
    """Return whether an address belongs to the active angr loader mapping."""
    loader: object
    main_object: object
    max_addr: object
    min_addr: object
    loader = getattr(project, "loader", None)
    main_object = getattr(loader, "main_object", None)
    min_addr = getattr(main_object, "min_addr", None)
    max_addr = getattr(main_object, "max_addr", None)
    return isinstance(min_addr, int) and isinstance(max_addr, int) and min_addr <= addr <= max_addr


def _bind_direct_stack_move_branch_ownership_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    function: object,
) -> None:
    """Bind Structuring-owned direct-stack-move placement to an angr codegen."""
    if function is None:
        return
    cast(Any, codegen)._inertia_direct_stack_move_ownership_replayed_8616 = False

    def replay() -> cython.bint:
        """Reapply proven control-flow ownership after a lowering replay."""
        stable_generation: object
        generation_before = None
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] BIND pre-gen wall=%.2f\n" % time.perf_counter())
        generation_before = direct_stack_replay_scheduling_generation_8616(
            codegen,
            function,
        )
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] BIND post-gen wall=%.2f\n" % time.perf_counter())
        stable_generation = getattr(
            codegen,
            "_inertia_direct_stack_ownership_replay_stable_generation_8616",
            None,
        )
        if (
            isinstance(stable_generation, DirectStackReplayGeneration8616)
            and operator.eq(stable_generation, generation_before)
        ):
            codegen._inertia_direct_stack_ownership_replay_skip_count_8616 = (
                int(
                    getattr(
                        codegen,
                        "_inertia_direct_stack_ownership_replay_skip_count_8616",
                        0,
                    )
                    or 0
                )
                + 1
            )
            cast(Any, codegen)._inertia_direct_stack_move_ownership_replayed_8616 = True
            return False
        branch_changed = materialize_direct_stack_move_branch_ownership_8616(
            project,
            codegen,
            function,
        )
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] BO branch-own wall=%.2f\n" % time.perf_counter())
        loop_entry_changed = materialize_direct_stack_move_loop_entry_ownership_8616(
            project,
            codegen,
            function,
        )
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] BO loop-entry wall=%.2f\n" % time.perf_counter())
        loop_tail_changed = materialize_direct_stack_move_loop_tail_ownership_8616(
            project,
            codegen,
            function,
        )
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] BO loop-tail wall=%.2f\n" % time.perf_counter())
        cast(Any, codegen)._inertia_direct_stack_move_ownership_replayed_8616 = True
        ownership_changed = bool(
            branch_changed or loop_entry_changed or loop_tail_changed
        )
        codegen._inertia_direct_stack_ownership_replay_stable_generation_8616 = (
            generation_before if not ownership_changed else None
        )
        if timing_output_enabled() and os.environ.get("INERTIA_TAIL_VALIDATION_STDERR_JSON") != "1":
            print(
                f"[{time.strftime('%H:%M:%S')}] direct-stack ownership replay: "
                f"branch={branch_changed} loop_entry={loop_entry_changed} loop_tail={loop_tail_changed}",
                file=sys.stderr,
                flush=True,
            )
        return ownership_changed

    cast(Any, codegen)._inertia_direct_stack_move_branch_ownership_replay_8616 = replay

    def place(
        move_fact: DirectStackMoveFact8616,
        assignment: CAssignment,
    ) -> cython.bint:
        """Place one Lowering-built stack move at its structured CFG owner."""
        return bool(
            place_direct_stack_move_linear_prefix_assignment_8616(
                project,
                codegen,
                function,
                move_fact,
                assignment,
            )
            or place_direct_stack_move_assignment_8616(
                project,
                codegen,
                function,
                move_fact,
                assignment,
            )
            or place_direct_stack_move_loop_entry_assignment_8616(
                project,
                codegen,
                function,
                move_fact,
                assignment,
            )
            or place_direct_stack_move_loop_tail_assignment_8616(
                project,
                codegen,
                function,
                move_fact,
                assignment,
            )
        )

    cast(Any, codegen)._inertia_direct_stack_move_branch_placement_service_8616 = place


@cython.ccall
def _apply_structuring_direct_stack_materialization_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Prune frame scaffolding, then materialize direct effects before validation."""
    func_addr: object
    function: object
    from inertia.structuring.instruction_fragment_placement import apply_instruction_fragment_placement_8616

    started = time.perf_counter()
    function = _current_structuring_function_8616(project, codegen)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] DS resolved wall=%.2f\n" % time.perf_counter())
    if not getattr(codegen, "_inertia_typed_conditions_transferred", False):
        func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
        if isinstance(func_addr, int):
            transfer_typed_conditions_to_codegen_8616(project, func_addr, codegen)
        codegen._inertia_typed_conditions_transferred = True
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] DS typed-transfer wall=%.2f\n" % time.perf_counter())
    _bind_direct_stack_move_branch_ownership_8616(project, codegen, function)
    fragment_placement_changed = apply_instruction_fragment_placement_8616(project, codegen)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] DS frag-place wall=%.2f\n" % time.perf_counter())
    component_started = time.perf_counter()
    control_stack_escape_changed = materialize_proven_control_stack_escape_8616(
        codegen,
        project,
        function=function,
    )
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] DS ctl-escape wall=%.2f\n" % time.perf_counter())
    callee_saved_changed = prune_callee_saved_stack_spills_8616(
        codegen,
        project,
        function=function,
    )
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] DS callee-spills wall=%.2f\n" % time.perf_counter())
    callee_saved_elapsed = time.perf_counter() - component_started
    changed = fragment_placement_changed or control_stack_escape_changed or callee_saved_changed
    component_started = time.perf_counter()
    mov_changed = materialize_direct_stack_mov_instructions_8616(
        codegen,
        project=project,
        function=function,
        allow_stack_slot_fallback=True,
    )
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] DS mov wall=%.2f\n" % time.perf_counter())
    mov_elapsed = time.perf_counter() - component_started
    changed = mov_changed or changed
    component_started = time.perf_counter()
    incdec_changed = materialize_direct_stack_incdec_instructions_8616(
        codegen,
        project=project,
        function=function,
    )
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] DS incdec wall=%.2f\n" % time.perf_counter())
    incdec_elapsed = time.perf_counter() - component_started
    changed = incdec_changed or changed
    component_started = time.perf_counter()
    global_incdec_changed = materialize_direct_global_incdec_instructions_8616(
        codegen,
        project=project,
        function=function,
    )
    global_incdec_elapsed = time.perf_counter() - component_started
    changed = global_incdec_changed or changed
    codegen._inertia_direct_global_incdec_materialization_structuring_pass_ran_8616 = True
    branch_changed = False
    loop_entry_changed = False
    ownership_replayed = bool(
        getattr(codegen, "_inertia_direct_stack_move_ownership_replayed_8616", False)
    )
    if function is not None and not ownership_replayed:
        branch_changed = materialize_direct_stack_move_branch_ownership_8616(
            project,
            codegen,
            function,
        )
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] DS branch-own wall=%.2f\n" % time.perf_counter())
        changed = branch_changed or changed
        loop_entry_changed = materialize_direct_stack_move_loop_entry_ownership_8616(
            project,
            codegen,
            function,
        )
        changed = loop_entry_changed or changed
    codegen._inertia_direct_stack_materialization_structuring_pass_ran_8616 = True
    if changed:
        codegen._inertia_codegen_decl_refresh_required_8616 = True
    if timing_output_enabled() and os.environ.get("INERTIA_TAIL_VALIDATION_STDERR_JSON") != "1":
        print(
            f"[{time.strftime('%H:%M:%S')}] structuring direct-stack replay: "
            f"changed={bool(changed)} callee_saved={bool(callee_saved_changed)} "
            f"mov={bool(mov_changed)} incdec={bool(incdec_changed)} "
            f"global_incdec={bool(global_incdec_changed)} branch={bool(branch_changed)} "
            f"loop_entry={bool(loop_entry_changed)} "
            f"components=callee_saved:{callee_saved_elapsed:.3f},"
            f"mov:{mov_elapsed:.3f},incdec:{incdec_elapsed:.3f},"
            f"global_incdec:{global_incdec_elapsed:.3f} "
            f"({time.perf_counter() - started:.3f}s)",
            file=sys.stderr,
            flush=True,
        )
    return bool(changed)


@cython.ccall
def _prime_structuring_segment_global_semantics_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Consume proven segment/global facts before Structuring validation."""
    synthetic_globals: object
    collect_indexed_address_collector_parity_8616(project, codegen)
    # Synthetic-global maps are dynamic metadata on the angr project/codegen boundary.
    synthetic_globals = getattr(codegen, "_inertia_synthetic_globals", None)
    if not isinstance(synthetic_globals, dict):
        synthetic_globals = getattr(project, "_inertia_synthetic_globals", None)
    if not isinstance(synthetic_globals, dict):
        synthetic_globals = None
    result = run_segment_global_materialization_8616(
        project,
        codegen,
        synthetic_globals,
        include_runtime_segment=True,
        cod_metadata=cod_metadata_for_codegen_8616(project, codegen),
    )
    codegen._inertia_segment_global_structuring_prime_ran_8616 = True
    if result.changed:
        codegen._inertia_codegen_decl_refresh_required_8616 = True
    return bool(result.changed)


@cython.ccall
def _replay_structuring_lowering_before_validation_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    *, prepared: _PreparedStructuringStackSemantics8616 | None = None,
) -> cython.bint:
    """Replay proof-consuming Lowering after Structuring rebuilds C subtrees.

    Structuring may clone condition calls or regenerate their argument
    expressions after the first Types/Lowering pass. Bind callsite identity
    before arguments, then rebind conditions after every subtree-rebuilding
    Lowering consumer has run.
    """
    changed = materialize_annotated_stack_prototype_8616(project, codegen)
    changed = bool(_materialize_structuring_callsite_prototypes_8616(project, codegen)) or changed
    changed = materialize_call_return_conditions_8616(project, codegen) or changed
    changed = bool(_materialize_structuring_callsite_stack_arguments_8616(project, codegen)) or changed
    changed = lower_unobserved_call_result_assignments_8616(codegen) or changed
    changed = bool(redirect_argument_region_reads_8616(codegen).changed) or changed
    changed = replay_call_return_switch_selectors_8616(codegen) or changed
    changed = bool(_materialize_structuring_pointer_arg_indirect_loads_8616(project, codegen)) or changed
    changed = bool(_materialize_structuring_stdlib_call_chains_8616(project, codegen)) or changed
    # Callsite replay can recreate BP-indexed pointer helpers from exact PUSH
    # evidence. Re-run the SS owner before global lowering so those addresses
    # cannot retain a stale DS carrier through Structuring validation.
    changed = bool(
        _apply_structuring_stable_stack_semantics_8616(project, codegen)
        if prepared is None
        else _continue_structuring_stack_semantics_8616(project, codegen, prepared)
    ) or changed
    advance_direct_stack_consumer_generation_8616(codegen)
    changed = bool(_apply_structuring_direct_stack_materialization_8616(project, codegen)) or changed
    changed = bool(materialize_software_interrupt_calls_8616(codegen)) or changed
    changed = bool(materialize_software_interrupt_status_outputs_8616(codegen)) or changed
    changed = lower_unobserved_call_result_assignments_8616(codegen) or changed
    changed = bool(redirect_argument_region_reads_8616(codegen).changed) or changed
    changed = bool(_prime_structuring_segment_global_semantics_8616(project, codegen)) or changed
    function = _current_structuring_function_8616(project, codegen)
    changed = bool(
        prune_frame_prologue_stack_assignments_8616(project, codegen, function=function)
    ) or changed
    changed = bool(_replay_materialized_call_stack_metadata_8616(project, codegen)) or changed
    changed = bool(prune_unused_structured_insert_intrinsics_8616(codegen)) or changed
    changed = bool(lower_structured_insert_intrinsics_8616(codegen)) or changed
    changed = bool(materialize_signed_global_declarations_8616(project, codegen)) or changed
    changed = materialize_loop_carried_terminal_return_8616(project, codegen).changed or changed
    changed = bool(apply_condition_scalar_types_8616(project, codegen)) or changed
    changed = materialize_explicit_scalar_char_types_8616(codegen) or changed
    changed = materialize_call_return_conditions_8616(project, codegen) or changed
    changed = finalize_typed_register_locals_8616(codegen).changed or changed
    return changed


@dataclasses.dataclass(frozen=True, )
class _PreparedStructuringStackSemantics8616:
    """Local sequencing receipt; never stored on codegen or used as a proof.

    A baseline has just run the ordinary authenticated prefix. Intervening
    segment consumers may read these immutable projections; replacement means
    the normal prefix must run again. Final validation retains its own fresh
    native/source/effect checks, independently of this orchestration receipt.
    """

    project: AngrProjectSurface
    codegen: AngrCodegenSurface
    projection: CallSemanticProjection8616
    function: object
    declared_entry: DeclaredEntryInput8616 | None
    alias_surface: object

    def matches(self, project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
        """Require the identical coherent projections in this one operation."""
        current_aliases: object
        resolved: object
        if project is not self.project or codegen is not self.codegen:
            return False
        resolved = _vex_ir.codegen_function_8616(project, codegen)
        current_aliases = _structuring_prefix_alias_surface_8616(codegen)
        if (
            resolved is None or resolved[0] is not self.function
            or _retained_input_8616(codegen) is not self.declared_entry
            or current_aliases is None
            or any(left is not right for left, right in builtins.iter(zip(self.alias_surface, current_aliases, strict=True)))
        ):
            return False
        try:
            return bool(
                codegen._inertia_call_semantic_projection_8616 is self.projection
                and codegen._inertia_raw_vex_ir_artifact_8616 is self.projection.source_ir
                and codegen._inertia_call_stack_effect_artifact_8616 is self.projection.effects
                and codegen._inertia_call_output_artifact_8616 is self.projection.outputs
                and self.projection.matches_codegen(
                    codegen._inertia_vex_ir_artifact, codegen._inertia_vex_ir_function_ssa,
                )
            )
        except AttributeError:
            # Optional owned extensions on the third-party angr codegen.
            return False


@cython.ccall
def _structuring_prefix_alias_surface_8616(codegen: AngrCodegenSurface) -> object:
    """Retain opaque identities of nine immutable IR/Alias producer outputs.

    The receipt sequences consumers only; these objects never replace the
    producing owners' typed evidence or authenticate semantic behavior.
    """
    numeric_returns: object
    numeric_returns = numeric_stack_pointer_return_inventory_8616(codegen)
    if numeric_returns is None:
        return None
    try:
        return (
            codegen._inertia_indexed_address_evidence_8616,
            codegen._inertia_indexed_address_copy_evidence_8616,
            codegen._inertia_indexed_loop_range_evidence_8616,
            codegen._inertia_indexed_address_alias_evidence_8616,
            codegen._inertia_indexed_address_alias_access_evidence_8616,
            codegen._inertia_indexed_address_alias_copy_evidence_8616,
            codegen._inertia_indexed_loop_range_alias_evidence_8616,
            codegen._inertia_stack_memory_ssa_alias_artifact,
            numeric_returns,
        )
    except AttributeError:
        return None


@contextlib.contextmanager
def _timed_owner(owner: object) -> Iterator[None]:
    """Expose one semantic owner's inclusive cost in the existing timing mode."""
    started = time.perf_counter()
    try:
        yield
    finally:
        elapsed = time.perf_counter() - started
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            # The durable per-process file survives the worker's tempdir
            # cleanup; stderr owner lines do not.
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _to_f:
                _to_f.write("[pass] OWNER %s elapsed=%.2f\n" % (owner, elapsed))
        if timing_output_enabled() and os.environ.get("INERTIA_TAIL_VALIDATION_STDERR_JSON") != "1":
            print(
                f"[{time.strftime('%H:%M:%S')}] structuring semantic owner: {owner} "
                f"({elapsed:.3f}s)",
                file=sys.stderr,
                flush=True,
            )


@cython.ccall
def _native_prefix_input_bound_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface,
    entry: NativeNearCallPipeline8616, function: object | None,
) -> cython.bint:
    """Keep the original entry, installed source and consuming function after callbacks."""
    resolved: object
    resolved = _vex_ir.codegen_function_8616(project, codegen)
    if resolved is None or resolved[0] is not function:
        return False
    return (
        operator.eq(resolved[1], entry.bundle.artifact.function_addr)
        and _retained_input_8616(codegen) is entry
        and entry._source_current(project)
    )


@cython.ccall
def _fresh_native_projection_bound_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface,
    retained_entry: NativeNearCallPipeline8616,
    prior_projection: object | None, original_function: object | None,
) -> cython.bint:
    """Require bound outputs and freshly authenticate a retained projection.

    The Semantics owner can restore the same checked projection after raw IR
    reattachment. Object novelty alone therefore cannot decide admission.
    A retained result must still match the restored outputs and reauthenticate;
    an early return leaving raw input attached cannot satisfy that binding.
    """
    native_before: object
    scoped: object
    try:
        projection = codegen._inertia_call_semantic_projection_8616
        current_ir = codegen._inertia_vex_ir_artifact
        current_ssa = codegen._inertia_vex_ir_function_ssa
    except AttributeError:
        # These owned attachments may be absent on third-party angr codegen.
        return False
    if not isinstance(projection, CallSemanticProjection8616):
        return False
    if not _native_prefix_input_bound_8616(project, codegen, retained_entry, original_function):
        return False
    retained_projection = projection is prior_projection
    if retained_projection:
        from inertia.ir.near_call_jump_scope import _native_census_facts_8616

        native_before = _native_census_facts_8616(retained_entry.scope)
        if native_before is None or not projection.complete:
            return False
        # Reauthentication invokes proof callbacks. Keep the attachment and
        # native entry checks after them, not only before their execution.
        try:
            if (
                codegen._inertia_call_semantic_projection_8616 is not projection
                or codegen._inertia_vex_ir_artifact is not current_ir
                or codegen._inertia_vex_ir_function_ssa is not current_ssa
            ):
                return False
        except AttributeError:
            return False
        if not _native_prefix_input_bound_8616(project, codegen, retained_entry, original_function):
            return False
        if operator.ne(_native_census_facts_8616(retained_entry.scope), native_before):
            return False
    scoped = projection.scoped_input
    return (
        scoped is not None
        and scoped.project is project
        and scoped.function is original_function
        and scoped.source_ir is retained_entry.bundle.artifact
        and scoped.scope is retained_entry.scope
        and scoped.view is retained_entry.view
        and projection.source_ir is retained_entry.bundle.artifact
        and projection.matches_codegen(current_ir, current_ssa)
    )


@cython.ccall
def _prepare_structuring_stack_semantics_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface,
) -> _PreparedStructuringStackSemantics8616 | None:
    """Run the canonical authenticated IR-to-Alias prefix exactly once."""
    aliases: object
    original: object
    resolved: object
    retained_entry: object
    try:
        prior_projection = codegen._inertia_call_semantic_projection_8616
    except AttributeError:
        prior_projection = None
    retained_entry = None
    original_function = None
    with _timed_owner("vex_ir"):
        if isinstance(_retained_input_8616(codegen), NativeNearCallPipeline8616):
            original = _vex_ir.codegen_function_8616(project, codegen)
            original_function = None if original is None else original[0]
            retained_entry = _vex_ir._apply_retained_native_entry_artifact_8616(
                project, codegen,
            )
        if retained_entry is None:
            _vex_ir.apply_x86_16_vex_ir_artifact(project, codegen)
    with _timed_owner("indexed_address_ir"):
        _indexed_address_ir.apply_x86_16_indexed_address_evidence_8616(project, codegen)
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] PS indexed-ir wall=%.2f\n" % time.perf_counter())
    if retained_entry is not None and not _native_prefix_input_bound_8616(
        project, codegen, retained_entry, original_function,
    ):
        raise PipelineHardError(
            "retained native entry changed during indexed address evidence"
        )
    with _timed_owner("call_stack_effects"):
        apply_x86_16_call_stack_effects_8616(project, codegen)
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] PS call-stack-effects wall=%.2f\n" % time.perf_counter())
    with _timed_owner("numeric_stack_pointer_return_evidence"):
        apply_numeric_stack_pointer_return_inventory_8616(codegen)
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] PS sp-return-inv wall=%.2f\n" % time.perf_counter())
    if retained_entry is not None and not _fresh_native_projection_bound_8616(
        project, codegen, retained_entry, prior_projection, original_function,
    ):
        raise PipelineHardError(
            "retained native entry produced no fresh bound semantic projection"
        )
    with _timed_owner("indexed_address_aliases"):
        _indexed_address_aliases.apply_x86_16_indexed_address_aliases_8616(project, codegen)
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] PS indexed-alias wall=%.2f\n" % time.perf_counter())
    with _timed_owner("stack_memory_ssa_alias"):
        _stack_memory_ssa.apply_x86_16_stack_memory_ssa_alias_artifact(project, codegen)
    try:
        projection = codegen._inertia_call_semantic_projection_8616
    except AttributeError:
        return None
    if not isinstance(projection, CallSemanticProjection8616):
        return None
    resolved = _vex_ir.codegen_function_8616(project, codegen)
    aliases = _structuring_prefix_alias_surface_8616(codegen)
    if resolved is None or aliases is None:
        return None
    prepared = _PreparedStructuringStackSemantics8616(
        project, codegen, projection, resolved[0], _retained_input_8616(codegen), aliases,
    )
    if prepared.matches(project, codegen):
        from inertia.ir.function_readiness_contracts import FunctionLifecycleStage8616
        from inertia.pipeline.function_readiness import record_function_stage_evidence_8616

        record_function_stage_evidence_8616(
            project,
            resolved[1],
            FunctionLifecycleStage8616.ALIAS,
            producer="x86_16_structuring_prefix",
            upstream=(
                (FunctionLifecycleStage8616.IR, projection.source_ir),
                (FunctionLifecycleStage8616.IR, codegen._inertia_vex_ir_function_ssa),
            ),
            outputs=(projection.effects, projection.outputs, ) + tuple(aliases),
        )
        return prepared
    return None


@cython.ccall
def _apply_structuring_stable_stack_semantics_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Prepare and lower an independent stable-stack consumption.

    The whole prepare+lower pair runs inside one callee-resolution session so
    the second round reuses the first round's retained closures (each hit
    still fully revalidates) instead of re-proving every shared callee.
    """
    from inertia.ir.entry_domain_call_preservation import (
        entry_domain_call_resolution_scope_8616,
    )

    with entry_domain_call_resolution_scope_8616(project):
        _prepare_structuring_stack_semantics_8616(project, codegen)
        return _lower_prepared_structuring_stack_semantics_8616(project, codegen)


@cython.ccall
def _continue_structuring_stack_semantics_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface,
    prepared: object,
) -> cython.bint:
    """Continue this baseline, repreparing if intervening owners changed input."""
    import time as _cp_time

    _cp_t = _cp_time.perf_counter()
    _cp_reprepared = prepared is None or not prepared.matches(project, codegen)
    if _cp_reprepared:
        _prepare_structuring_stack_semantics_8616(project, codegen)
    _cp_low_t = _cp_time.perf_counter()
    _cp_result = _lower_prepared_structuring_stack_semantics_8616(project, codegen)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _cp_f:
            _cp_f.write("[pass] CP match+prep=%.2f rep=%s lower=%.2f\n"
                        % (_cp_low_t - _cp_t, _cp_reprepared,
                           _cp_time.perf_counter() - _cp_low_t))
    return _cp_result


def _lower_prepared_structuring_stack_semantics_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface,
) -> cython.bint:
    """Consume the current IR/Alias projections through Widening and Lowering."""
    alias_facts: object
    call_stack_input_lowering: object
    memory_ssa_lowering: object
    numeric_return_lowering: object
    resolved: object
    wide_call_output_lowering: object
    widening_outputs: object
    from inertia.ir.function_readiness_contracts import FunctionLifecycleStage8616
    from inertia.pipeline.function_readiness import (
        assert_function_stage_ready_8616,
        drop_function_stage_evidence_8616,
        record_function_stage_evidence_8616,
    )

    resolved = _vex_ir.codegen_function_8616(project, codegen)
    function_addr = None if resolved is None else resolved[1]
    if isinstance(function_addr, int):
        assert_function_stage_ready_8616(
            project,
            function_addr,
            FunctionLifecycleStage8616.ALIAS,
            layer="structuring_lowering",
        )
    changed = False
    import time as _ct_time

    _ct_marks: list = []
    _ct_t = _ct_time.perf_counter()
    with _timed_owner("carry_borrow_widening"):
        apply_carry_borrow_widening_pipeline_8616(project, codegen)
    _ct_marks.append(("carry-borrow", _ct_time.perf_counter() - _ct_t)); _ct_t = _ct_time.perf_counter()
    with _timed_owner("cfg_execution_ownership"):
        codegen._inertia_cfg_execution_ownership_8616 = _cfg_ownership.build_cfg_ownership_artifact(codegen)
    _ct_marks.append(("cfg-own", _ct_time.perf_counter() - _ct_t)); _ct_t = _ct_time.perf_counter()
    with _timed_owner("stack_memory_object_widening"):
        apply_x86_16_stack_memory_object_widening_8616(project, codegen)
    _ct_marks.append(("smem-widen", _ct_time.perf_counter() - _ct_t)); _ct_t = _ct_time.perf_counter()
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        _ct_parts: list = []
        for _ct_name, _ct_dt in _ct_marks:
            _ct_parts.append("%s=%.2f" % (_ct_name, _ct_dt))
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _ct_f:
            _ct_f.write("[pass] CT2 %s\n" % (" ".join(_ct_parts),))
    import time as _we_time

    _we_t = _we_time.perf_counter()
    widening_outputs = _completed_widening_outputs_8616(codegen)
    _we_widening = _we_time.perf_counter() - _we_t
    _we_t = _we_time.perf_counter()
    if isinstance(function_addr, int):
        drop_function_stage_evidence_8616(project, function_addr, FunctionLifecycleStage8616.WIDENING)
        drop_function_stage_evidence_8616(project, function_addr, FunctionLifecycleStage8616.TYPES)
        drop_function_stage_evidence_8616(project, function_addr, FunctionLifecycleStage8616.STRUCTURING)
        _we_drop_t = _we_time.perf_counter()
        if widening_outputs is not None:
            record_function_stage_evidence_8616(
                project, function_addr, FunctionLifecycleStage8616.WIDENING,
                producer="x86_16_widening_producers",
                upstream=((FunctionLifecycleStage8616.ALIAS, widening_outputs[1].source_alias),),
                outputs=widening_outputs,
            )
        _we_record_t = _we_time.perf_counter()
        assert_function_stage_ready_8616(
            project, function_addr, FunctionLifecycleStage8616.WIDENING,
            layer="structuring_lowering",
        )
        _we_assert_t = _we_time.perf_counter()
    else:
        _we_drop_t = _we_record_t = _we_assert_t = _we_time.perf_counter()
    _we_evidence = _we_time.perf_counter() - _we_t
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _we_f:
            _we_f.write("[pass] WE widening=%.2f drop=%.2f record=%.2f assert=%.2f\n"
                        % (_we_widening, _we_drop_t - _we_t,
                           _we_record_t - _we_drop_t, _we_assert_t - _we_record_t))
    before_materialized = int(getattr(codegen, "_inertia_semantic_stack_materialized_count", 0) or 0)
    import time as _ct3_time

    _ct3_t = _ct3_time.perf_counter()
    with _timed_owner("stack_memory_ssa_lowering"):
        memory_ssa_lowering = lower_x86_16_stack_memory_ssa_alias_artifact(codegen)
    with _timed_owner("wide_call_output_lowering"):
        wide_call_output_lowering = (
            lower_wide_call_output_stack_assignments_8616(codegen)
            if memory_ssa_lowering is not None
            else None
        )
    if wide_call_output_lowering is not None:
        changed = bool(wide_call_output_lowering.stats.changed_count) or changed
    with _timed_owner("carry_borrow_bit_lowering"):
        changed = lower_carry_borrow_bit_values_8616(codegen) or changed
    if memory_ssa_lowering is None:
        with _timed_owner("semantic_alias_transfer"):
            transfer_semantic_alias_facts_to_codegen_8616(project, codegen)
        # Dynamic boundary: legacy codegen carries transferred Alias facts as optional metadata.
        alias_facts = getattr(codegen, "_inertia_semantic_alias_facts", None)
        if isinstance(alias_facts, list) and alias_facts:
            with _timed_owner("alias_fact_stack_lowering"):
                lower_stack_accesses_from_alias_facts_8616(codegen, alias_facts)
    after_materialized = int(getattr(codegen, "_inertia_semantic_stack_materialized_count", 0) or 0)
    changed = changed or after_materialized > before_materialized
    with _timed_owner("positive_bp_argument_interface"):
        changed = bool(materialize_positive_bp_arguments_8616(project, codegen)) or changed
    with _timed_owner("runtime_ss_segment_helper_lowering"):
        changed = bool(lower_runtime_ss_segment_helpers_to_stack_8616(codegen, project=project)) or changed
    with _timed_owner("stable_ss_linear_lowering"):
        changed = bool(lower_stable_ss_linear_stack_dereferences_8616(codegen, project=project)) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _ct3_f:
            _ct3_f.write("[pass] CT3 ssa-tail=%.2f\n"
                         % (_ct3_time.perf_counter() - _ct3_t,))
    with _timed_owner("numeric_stack_pointer_return_lowering"):
        import time as _nr_time

        _nr_t = _nr_time.perf_counter()
        numeric_return_lowering = apply_numeric_stack_pointer_return_lowering_8616(codegen)
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _nr_f:
                _nr_f.write("[pass] NR numeric-return=%.2f\n"
                            % (_nr_time.perf_counter() - _nr_t,))
    if numeric_return_lowering is not None:
        changed = numeric_return_lowering.changed or changed
    with _timed_owner("dead_register_carrier_prune"):
        changed = bool(prune_unread_stack_lowered_register_carriers_8616(codegen)) or changed
    # Consume binary-proven fixed stack probes (and publish their consumed
    # callsite record) before the call-input gate demands one structured call
    # per source CALL site: a removed probe call legitimately has none, and
    # the Types gate reads exactly that record. Without this, every function
    # carrying a compiler stack-probe prologue refuses all call positions.
    import time as _pg_time

    _pg_t0 = _pg_time.perf_counter()
    _pg_had_inventory = getattr(codegen, "_inertia_callsite_summary_inventory_8616", None)
    ensure_callsite_summary_inventory_8616(codegen)
    _pg_ensure = _pg_time.perf_counter()
    with _timed_owner("fixed_stack_probe_callsite_lowering"):
        changed = bool(
            lower_fixed_stack_probe_callsite_artifacts_8616(project, codegen)
        ) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pg_f:
            _pg_f.write("[pass] PG pre-had=%s ensure=%.2f probe=%.2f fn=0x%x\n"
                        % (isinstance(_pg_had_inventory, dict) and len(_pg_had_inventory),
                           _pg_ensure - _pg_t0, _pg_time.perf_counter() - _pg_ensure,
                           int(function_addr or 0)))
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        _inventory = getattr(
            codegen, "_inertia_callsite_summary_inventory_8616", None)
        _consumed = getattr(
            codegen, "_inertia_probe_consumed_callsites_8616", None)
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write(
                "[pass] PSP inventory=%d probe-helper=%d consumed=%s fn=0x%x\n"
                % (len(_inventory) if isinstance(_inventory, dict) else -1,
                   sum(1 for _s in iter((_inventory or {}).values())
                       if getattr(_s, "stack_probe_helper", None))
                   if isinstance(_inventory, dict) else -1,
                   sorted(hex(_a) for _a in iter(_consumed))
                   if isinstance(_consumed, frozenset) else "missing",
                   int(function_addr or 0)))
    # A register zeroing idiom (``x ^ x``) reads no value: fold it, and lower the
    # call capture it alone kept alive to the standalone call, before the
    # call-input gate binds the call's context.
    with _timed_owner("self_xor_zero_identity_lowering"):
        changed = bool(lower_self_xor_zero_identities_8616(codegen).changed) or changed
    # Argument-region machine loads a unified spill variable swallowed read the
    # caller-pushed parameter, not the spill: redirect them after the argument
    # interface materialized the parameters.
    with _timed_owner("argument_region_read_redirect"):
        changed = bool(redirect_argument_region_reads_8616(codegen).changed) or changed
    with _timed_owner("call_stack_input_lowering"):
        call_stack_input_lowering = apply_call_stack_input_lowering_8616(codegen)
    changed = bool(call_stack_input_lowering is not None and call_stack_input_lowering.changed) or changed
    with _timed_owner("terminal_return_render_projection"):
        render_projection = project_terminal_return_renderability_8616(codegen)
        cast(Any, codegen)._inertia_terminal_return_render_projection_8616 = render_projection
        changed = render_projection.changed or changed
    codegen._inertia_stable_stack_semantics_structuring_pass_ran_8616 = True
    if isinstance(function_addr, int) and memory_ssa_lowering is not None:
        record_function_stage_evidence_8616(
            project, function_addr, FunctionLifecycleStage8616.TYPES,
            producer="x86_16_stack_memory_lowering",
            upstream=tuple(
                (FunctionLifecycleStage8616.WIDENING, artifact)
                for artifact in iter((widening_outputs or ()))
            ),
            outputs=(memory_ssa_lowering, wide_call_output_lowering, numeric_return_lowering,
                     call_stack_input_lowering, render_projection),
        )
    if changed:
        codegen._inertia_codegen_decl_refresh_required_8616 = True
    return changed


def _apply_structuring_pointer_memory_idioms_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Run lowering-owned pointer-memory idiom materialization before validation."""
    from inertia.postprocess import decompiler_postprocess_stage as _postprocess_stage

    callbacks = PointerMemoryIdiomCallbacks8616(
        linear_function_insns=_postprocess_stage._linear_function_insns_for_codegen_8616,
        word_pair_pointer_accumulation_loop=_postprocess_stage._materialize_word_pair_pointer_accumulation_loop_8616,
        word_pointer_first_gt_loop=_postprocess_stage._materialize_word_pointer_first_gt_loop_8616,
        word_pointer_rotate3=_postprocess_stage._materialize_word_pointer_rotate3_8616,
        pointer_swap=lambda project, codegen, insns, index_by_addr: _postprocess_stage._materialize_pointer_swap_8616(
            project,
            codegen,
            insns,
            index_by_addr,
            splice_pointer_swap=splice_proven_pointer_swap_statements_8616,
        ),
    )
    try:
        changed = materialize_pointer_memory_idioms_from_evidence_8616(project, codegen, callbacks)
        if changed:
            codegen._inertia_codegen_decl_refresh_required_8616 = True
            codegen._inertia_force_codegen_regeneration_8616 = True
        return bool(changed)
    finally:
        codegen._inertia_pointer_memory_idiom_lowering_pass_ran_8616 = True


@cython.ccall
def _replay_structuring_gp_state_after_late_cleanup_8616(
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Rebind typed GP projections after late Structuring cleanup mutates C AST."""
    try:
        replay_count = codegen._inertia_structuring_gp_state_cleanup_replay_count_8616
    except AttributeError:
        replay_count = 0
    codegen._inertia_structuring_gp_state_cleanup_replay_count_8616 = (
        int(replay_count or 0) + 1
    )
    return lower_architectural_gp_register_state_8616(codegen)


@cython.ccall
def _prime_validation_pipeline_prefix_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface,
) -> tuple[cython.bint, _PreparedStructuringStackSemantics8616 | None]:
    """Run consumers and retain this operation's original preparation receipt."""
    func_addr: object
    changed = False
    prepared = _prepare_structuring_stack_semantics_8616(project, codegen)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] PFX prepare-stack wall=%.2f\n" % time.perf_counter())
    import time as _seg_time

    _seg_marks: list = []
    _seg_t = _seg_time.perf_counter()
    _segment_stack_restore.apply_x86_16_segment_stack_restore_artifact(project, codegen)
    _seg_marks.append(("restore-art", _seg_time.perf_counter() - _seg_t)); _seg_t = _seg_time.perf_counter()
    _segment_stack_restore.apply_x86_16_stack_register_restore_artifact_8616(
        project,
        codegen,
    )
    _seg_marks.append(("reg-restore", _seg_time.perf_counter() - _seg_t)); _seg_t = _seg_time.perf_counter()
    changed = bool(prune_proven_segment_stack_restore_carriers_8616(project, codegen)) or changed
    _seg_marks.append(("carrier-prune", _seg_time.perf_counter() - _seg_t)); _seg_t = _seg_time.perf_counter()
    apply_pipeline_segment_state_8616(project, codegen)
    _seg_marks.append(("seg-state", _seg_time.perf_counter() - _seg_t)); _seg_t = _seg_time.perf_counter()
    _segment_contract.apply_x86_16_segment_function_contract(project, codegen)
    _seg_marks.append(("fn-contract", _seg_time.perf_counter() - _seg_t)); _seg_t = _seg_time.perf_counter()
    _segment_function_summary.apply_x86_16_segment_function_summary(project, codegen)
    _seg_marks.append(("fn-summary", _seg_time.perf_counter() - _seg_t)); _seg_t = _seg_time.perf_counter()
    from inertia.lowering.real_mode_linear import (
        lower_stable_ds_es_linear_global_dereferences_8616,
    )

    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        _seg_parts: list = []
        for _seg_name, _seg_dt in _seg_marks:
            _seg_parts.append("%s=%.2f" % (_seg_name, _seg_dt))
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _seg_f:
            _seg_f.write("[pass] SEG %s\n" % (" ".join(_seg_parts),))
    changed = bool(_continue_structuring_stack_semantics_8616(project, codegen, prepared)) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] PFX continue-stack wall=%.2f\n" % time.perf_counter())
    changed = bool(_apply_structuring_direct_stack_materialization_8616(project, codegen)) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] P8 stackmat wall=%.2f\n" % time.perf_counter())
    changed = bool(_prime_structuring_segment_global_semantics_8616(project, codegen)) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] P8 seeglob wall=%.2f\n" % time.perf_counter())
    if changed:
        codegen._inertia_codegen_decl_refresh_required_8616 = True
    _lin_t = _seg_time.perf_counter()
    lower_stable_ds_es_linear_global_dereferences_8616(codegen, project=project)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _lin_f:
            _lin_f.write("[pass] LIN linear-derefs=%.2f\n"
                         % (_seg_time.perf_counter() - _lin_t,))
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] P8 linear-deref wall=%.2f\n" % time.perf_counter())
    _segmented_mem.apply_x86_16_segmented_memory_reasoning(codegen)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] P8 segmem-reasoning wall=%.2f\n" % time.perf_counter())
    # SS projection creates typed byte lanes. Recompose their proven word
    # values before condition ownership compares shared-epilogue return arms.
    changed = materialize_word_projection_recompositions_8616(codegen) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] P8 word-proj wall=%.2f\n" % time.perf_counter())
    # Keep structuring-tail validation stable: if priming already applied
    # SS stack lowering and alias-fact lowering, skip re-running it in the
    # structuring body to avoid representation-only drift.
    codegen._inertia_ss_stack_lowered = True
    if not getattr(codegen, "_inertia_typed_conditions_transferred", False):
        func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
        if isinstance(func_addr, int):
            transfer_typed_conditions_to_codegen_8616(project, func_addr, codegen)
        codegen._inertia_typed_conditions_transferred = True
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] P8 typed-transfer wall=%.2f\n" % time.perf_counter())
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if isinstance(func_addr, int):
        changed = bool(_materialize_structuring_wide_stack_return_predicate_8616(project, codegen)) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] P8 wide-stack-ret wall=%.2f\n" % time.perf_counter())
        changed = bool(run_structuring_condition_cleanup_8616(project, codegen, func_addr)) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] PFX cond-cleanup wall=%.2f\n" % time.perf_counter())
    else:
        _structuring_conditions.apply_structuring_condition_materialization_8616(project, codegen)
    changed = materialize_annotated_stack_prototype_8616(project, codegen) or changed
    changed = bool(_materialize_structuring_pointer_arg_indirect_loads_8616(project, codegen)) or changed
    changed = bool(_materialize_structuring_callsite_prototypes_8616(project, codegen)) or changed
    changed = materialize_call_return_conditions_8616(project, codegen) or changed
    changed = bool(_materialize_structuring_callsite_stack_arguments_8616(project, codegen)) or changed
    # Callsite lowering publishes return-use evidence consumed by JCC
    # condition materialization; replay conditions only after that contract exists.
    changed = bool(_structuring_conditions.apply_structuring_condition_materialization_8616(project, codegen)) or changed
    changed = materialize_call_return_conditions_8616(project, codegen) or changed
    changed = bool(_materialize_structuring_selector_return_branches_8616(project, codegen)) or changed
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] PFX condmat+callret2+selector wall=%.2f\n" % time.perf_counter())
    changed = bool(
        _materialize_structuring_return_chains_8616(
            project,
            codegen,
            materialize_wide_return_predicate=False,
        )
    ) or changed
    # Call lowering may rebuild condition/loop subtrees from an older angr
    # tree. Replay already-proven direct stack effects before establishing
    # the Structuring validation baseline.
    advance_direct_stack_consumer_generation_8616(codegen)
    changed = bool(_apply_structuring_direct_stack_materialization_8616(project, codegen)) or changed
    changed = bool(_prime_structuring_segment_global_semantics_8616(project, codegen)) or changed
    changed = bool(_repair_structuring_synthetic_internal_calls_8616(project, codegen)) or changed
    changed = bool(_materialize_structuring_stdlib_call_chains_8616(project, codegen)) or changed
    changed = bool(reconcile_callsite_interface_declarations_8616(project, codegen)) or changed
    # Pointer-memory idioms are Types/Lowering facts. Materialize them
    # before loop Structuring and its per-pass validation baselines. The
    # post-Structuring replay remains an idempotence guard for rebuilt ASTs.
    changed = bool(_apply_structuring_pointer_memory_idioms_8616(project, codegen)) or changed
    changed = bool(_materialize_structuring_loop_idioms_8616(project, codegen)) or changed
    changed = bool(_repair_structuring_loop_exit_return_guards_8616(codegen)) or changed
    changed = bool(_repair_structuring_unresolved_function_exit_gotos_8616(project, codegen)) or changed
    changed = bool(_materialize_structuring_unconsumed_loop_break_jcc_8616(project, codegen)) or changed
    changed = bool(_repair_structuring_conditional_continue_guards_8616(project, codegen)) or changed
    changed = bool(_repair_structuring_pretest_loop_break_guards_8616(project, codegen)) or changed
    changed = bool(_repair_structuring_hoisted_jcc_target_copies_8616(project, codegen)) or changed
    changed = bool(_materialize_structuring_return_shape_8616(project, codegen)) or changed
    return changed, prepared


@cython.ccall
def _prime_terminal_return_shape_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    terminal_call_return_changed: cython.bint,
) -> cython.bint:
    """Replay return-shape materialization only when terminal call-result changed."""
    if not terminal_call_return_changed:
        return False
    return bool(_materialize_structuring_return_shape_8616(project, codegen))


@cython.ccall
def _prime_return_closure_segment_replay_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    switch_exit_changed: cython.bint,
    terminal_call_return_changed: cython.bint,
    terminal_return_shape_changed: cython.bint,
) -> cython.bint:
    """Replay segment/global semantics when the return closure mutated the AST."""
    if not structuring_return_closure_requires_segment_replay_8616(
        switch_exit_changed=switch_exit_changed,
        terminal_call_return_changed=terminal_call_return_changed,
        terminal_return_shape_changed=terminal_return_shape_changed,
    ):
        return False
    return bool(_prime_structuring_segment_global_semantics_8616(project, codegen))


@cython.ccall
def _prime_validation_pipeline_suffix_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface, changed: cython.bint
) -> cython.bint:
    """Run the post-return-closure carriers, refresh, and publish phases."""
    callsite_stats: object
    changed = bool(prune_unread_stack_lowered_register_carriers_8616(codegen)) or changed
    # Loop, return, callsite, and Lowering replay above may replace C AST
    # subtrees after the early condition cleanup. Refresh exact owned
    # condition facts last so the validation baseline cannot retain stale
    # register carriers or pre-materialization guard expressions.
    changed = bool(_replay_structuring_lowering_after_condition_refresh_8616(project, codegen)) or changed
    # The refresh above may rebuild a condition from its typed CFG fact and
    # reintroduce pre-lowering stack or segment carriers. Match the
    # per-pass finalizer's refresh-then-Lowering order before fingerprinting.
    # The final Lowering replay can create a proven wide stack owner after
    # the preceding condition refresh. Rebind typed conditions once more
    # so their 16-bit projections consume that owner before fingerprinting.
    changed = bool(_replay_structuring_lowering_after_condition_refresh_8616(project, codegen)) or changed
    # Alias-backed copy propagation is Widening, not a semantic Structuring
    # delta. The declared pass remains an idempotent replay after the final
    # proof-consuming Lowering pass.
    changed = bool(_run_structuring_widening_copy_propagation_8616(codegen)) or changed
    changed = bool(prune_unread_stack_lowered_register_carriers_8616(codegen)) or changed
    # Later Structuring passes may replace the C AST while retaining the
    # selector-return marker. Reassert the exact CFG-proven projection last,
    # before validation captures the authoritative Structuring baseline.
    changed = bool(_materialize_structuring_selector_return_branches_8616(project, codegen)) or changed
    late_flag_cleanup = _structuring_conditions.prune_dead_flag_assignments_after_structuring_8616(
        project,
        codegen,
    )
    changed = late_flag_cleanup.changed or changed
    # The late FLAGS owner can retain or restore angr's pointer-shaped
    # high-byte register views inside packed-FLAGS expressions. Reconsume
    # those typed GP projections before the validation baseline is frozen.
    changed = _replay_structuring_gp_state_after_late_cleanup_8616(codegen) or changed
    # The terminal far-return frame pop is machine return semantics; its
    # structured CS carrier must leave the AST before the validation
    # baseline is frozen. Subtree rebuilds are re-pruned by the pass-table
    # copy of the same evidence-owned consumer.
    changed = (
        bool(consume_terminal_far_return_boundary_carriers_8616(project, codegen)) or changed
    )
    # Publish the callsite materialization contract before any per-pass
    # validation baseline is captured. Rebased direct slices can otherwise
    # expose complete generated calls while leaving validation with only
    # stale missing-callsite carriers.
    callsite_stats = getattr(codegen, "_inertia_callsite_materialization_stats", None)
    if callsite_stats is not None:
        codegen._inertia_callsite_materialization_complete_8616 = bool(
            int(getattr(callsite_stats, "classified_fact_count", 0) or 0) <= int(
                getattr(callsite_stats, "materialized_count", 0) or 0
            )
            and int(getattr(callsite_stats, "failure_count", 0) or 0) == 0
        )
    if changed:
        codegen._inertia_codegen_decl_refresh_required_8616 = True

    return changed


@cython.ccall
def _prime_structuring_validation_semantics_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    """Prime proven Structuring consumers and report every resulting AST change."""
    if getattr(codegen, "_inertia_structuring_validation_semantics_primed", False):
        return False
    consumer_generation_scope = begin_direct_stack_consumer_generation_scope_8616(
        codegen
    )
    try:
        # One synchronous baseline owns this receipt. C-subtree rebuilding does
        # not invalidate unchanged IR/Alias projections; actual input changes
        # still force the ordinary authenticated prefix to run again.
        changed, prepared = _prime_validation_pipeline_prefix_8616(project, codegen)
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] PRIME prefix wall=%.2f\n" % time.perf_counter())
        # Structuring passes above may rebuild subtrees from angr nodes that
        # predate typed segmented-global materialization. Replay the owning
        # Lowering stage before establishing the validation baseline.
        changed |= bool(_replay_structuring_lowering_before_validation_8616(project, codegen, prepared=prepared))
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] PRIME lowering-replay wall=%.2f\n" % time.perf_counter())
        switch_exit_changed = bool(
            _repair_structuring_switch_loop_exit_returns_8616(project, codegen)
        )
        changed |= switch_exit_changed
        terminal_call_return_changed = bool(
            _materialize_structuring_terminal_call_result_return_8616(
                project,
                codegen,
            )
        )
        changed |= terminal_call_return_changed
        terminal_return_shape_changed = _prime_terminal_return_shape_8616(
            project, codegen, terminal_call_return_changed
        )
        changed |= terminal_return_shape_changed
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] PRIME terminal-shape wall=%.2f\n" % time.perf_counter())
        # Final return/prototype shaping may rebuild expressions from an older
        # angr subtree after the general Lowering replay. Consume any recreated
        # segmented-global expressions at their owning Types/Lowering layer
        # before establishing the Structuring validation baseline.
        changed |= _prime_return_closure_segment_replay_8616(
            project,
            codegen,
            switch_exit_changed,
            terminal_call_return_changed,
            terminal_return_shape_changed,
        )
        changed = _prime_validation_pipeline_suffix_8616(project, codegen, changed)
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write("[pass] PRIME end wall=%.2f\n" % time.perf_counter())
        if changed:
            codegen._inertia_codegen_decl_refresh_required_8616 = True
    except PipelineHardError:
        raise
    except Exception as ex:
        changed = True
        log = logging.getLogger(__name__)
        report = log.warning if os.environ.get("INERTIA_DEBUG_POINTER_MEMORY_IDIOMS") == "1" else log.debug
        report(
            "Structuring validation semantic priming failed function=%#x: %s",
            int(cast(Any, codegen).cfunc.addr),
            ex,
        )
    finally:
        end_direct_stack_consumer_generation_scope_8616(
            codegen,
            consumer_generation_scope,
        )
        codegen._inertia_structuring_validation_semantics_primed = True
    return changed


@cython.ccall
def _refresh_structuring_condition_semantics_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> _condition_refresh.StructuringConditionRefreshResult8616:
    """Delegate condition refresh to its typed, closed Structuring owner."""
    func_addr: object
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if not isinstance(func_addr, int):
        return _condition_refresh.StructuringConditionRefreshResult8616.stable()
    try:
        return _condition_refresh.refresh_structuring_condition_semantics_8616(
            project,
            codegen,
        )
    except PipelineHardError:
        raise
    except Exception as ex:
        logging.getLogger(__name__).debug(
            "Structuring condition semantic refresh failed function=%#x: %s",
            func_addr,
            ex,
        )
        return _condition_refresh.StructuringConditionRefreshResult8616.unclosed()


@cython.ccall
def _replay_structuring_lowering_after_condition_refresh_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Replay Lowering only when condition materialization changed the AST."""
    result = _refresh_structuring_condition_semantics_8616(project, codegen)
    lowering_changed = (
        bool(_replay_structuring_lowering_before_validation_8616(project, codegen))
        if result.requires_broad_lowering_replay
        else False
    )
    return lowering_changed or result.changed


@cython.ccall
def run_structuring_condition_cleanup_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface, func_addr: cython.longlong) -> cython.bint:
    """Transfer proven condition facts and run condition cleanup sequencing.

    This is the public stage-owned boundary for the condition cleanup sequence
    historically spelled out in CLI rewrite pass lists.  It transfers
    ``ConditionIR`` facts, then delegates materialization and legacy flag
    cleanup through ``structuring.condition_materialization``.
    """
    transferred = 0
    if not getattr(codegen, "_inertia_typed_conditions_transferred", False):
        transferred = int(transfer_typed_conditions_to_codegen_8616(project, func_addr, codegen) or 0)
        codegen._inertia_typed_conditions_transferred = True
    cleanup = _structuring_conditions.cleanup_structuring_conditions_after_replay_8616(project, codegen)
    try:
        codegen._inertia_condition_cleanup_structuring_pass_ran_8616 = True
        codegen._inertia_structuring_condition_cleanup_8616 = {
            "transferred_count": transferred,
            "typed_conditions_changed": cleanup.materialization.typed_conditions_changed,
            "decoded_jcc_changed": cleanup.materialization.decoded_jcc_changed,
            "flag_condition_pairs_changed": cleanup.flag_condition_pairs_changed,
            "flag_bit_values_changed": cleanup.flag_bit_values_changed,
            "interval_guards_changed": cleanup.interval_guards_changed,
            "unused_flag_assignments_pruned": cleanup.unused_flag_assignments_pruned,
            "overwritten_flag_assignments_pruned": cleanup.overwritten_flag_assignments_pruned,
            "changed": cleanup.changed,
            "owner": "structuring.stage",
        }
    except Exception:
        pass
    return bool(cleanup.changed)


@cython.ccall
def _regenerate_structuring_text_safely_8616(codegen: AngrCodegenSurface, *, context: object) -> cython.bint:
    """Render pending Structuring output under its checked Types-input lease.

    Contract failures propagate: publishing stale text after an AST mutation
    would hide the actual semantics from executable consumers.
    """
    cfunc: object
    cfunc = codegen.cfunc
    if cfunc is None:
        return False
    with function_structuring_production_scope_8616(codegen.project, cfunc.addr, codegen):
        rendered = codegen.render_text(cfunc)
    if isinstance(rendered, tuple):
        rendered = rendered[0] if rendered and isinstance(rendered[0], str) else ""
    if not isinstance(rendered, str) or not rendered.strip():
        raise PipelineHardError(f"Structuring render produced no text: {context}")
    codegen.text = rendered
    mark_cfunction_ast_render_authority_8616(codegen)
    codegen._inertia_structuring_text_regenerated_8616 = (
        int(getattr(codegen, "_inertia_structuring_text_regenerated_8616", 0) or 0) + 1
    )
    codegen._inertia_structuring_text_regeneration_context_8616 = context
    return True


@cython.ccall
def _is_structuring_call_chain_materialization_delta_8616(
    codegen: AngrCodegenSurface,
    validation: object,
) -> cython.bint:
    """Accept a typed call-chain rebuild that replaces missing callsite carriers.

    Structuring can rebuild a guarded call chain after lowering has already
    classified its callsites. Tail validation sees old ``missing-callsite``
    placeholders disappear and proven callees appear; it may also see a
    neutral condition shell replaced by a call-return condition. This is safe
    only when the relevant materializer reports complete evidence consumption
    and every helper added by the AST rebuild corresponds to an old carrier.
    The predicate deliberately does not infer meaning from rendered C text.
    """
    delta: object
    gate: object
    helpers: object
    register_delta: object
    if not isinstance(validation, dict):
        return False
    gate = _call_chain_evidence_gate_8616(codegen)
    if gate is None:
        return False
    call_return_materialization_proven, call_return_stats = gate
    delta = validation.get("delta")
    if not isinstance(delta, dict):
        return False
    touched = {
        key
        for key, field in builtins.iter(delta.items())
        if isinstance(field, dict) and ((field.get("added") or ()) or (field.get("removed") or ()))
    }
    if touched - {"conditions", "helper_calls", "register_writes", "control_flow_effects"}:
        return False
    register_delta = delta.get("register_writes")
    if _call_chain_store_bridge_accept_8616(
        codegen,
        register_delta,
        touched,
        call_return_materialization_proven,
        call_return_stats,
    ):
        return True
    helpers = _call_chain_helper_deltas_8616(delta)
    if helpers is None:
        return False
    added_helpers, _removed_helpers = helpers
    if not _call_chain_condition_gate_8616(delta, added_helpers, call_return_materialization_proven):
        return False
    return _call_chain_residual_gate_8616(delta, register_delta, call_return_materialization_proven)


@cython.ccall
def _call_chain_evidence_gate_8616(
    codegen: AngrCodegenSurface,
) -> object:
    """Return (call-return-proven, stats) when the materialization evidence is complete."""
    call_return_stats: object
    stats: object
    summaries: object
    call_return_stats = getattr(codegen, "_inertia_call_return_condition_stats_8616", None)
    call_return_materialization_proven = (
        int(getattr(call_return_stats, "classified_fact_count", 0) or 0) > 0
        and int(getattr(call_return_stats, "materialized_count", 0) or 0)
        >= int(getattr(call_return_stats, "classified_fact_count", 0) or 0)
        and int(getattr(call_return_stats, "failure_count", 0) or 0) == 0
    )
    stats = getattr(codegen, "_inertia_callsite_materialization_stats", None)
    if stats is not None:
        classified = int(getattr(stats, "classified_fact_count", 0) or 0)
        materialized = int(getattr(stats, "materialized_count", 0) or 0)
        failures = int(getattr(stats, "failure_count", 0) or 0)
        if (classified <= 0 or materialized < classified or failures != 0) and not call_return_materialization_proven:
            return None
    else:
        summaries = getattr(codegen, "_inertia_callsite_summaries", None)
        if not (
            isinstance(summaries, dict)
            and summaries
            and bool(getattr(codegen, "_inertia_callsite_stack_arguments_structuring_pass_ran_8616", False))
        ) and not call_return_materialization_proven:
            return None
    return call_return_materialization_proven, call_return_stats


@cython.ccall
def _call_chain_store_bridge_accept_8616(
    codegen: AngrCodegenSurface,
    register_delta: object,
    touched: object,
    call_return_materialization_proven: cython.bint,
    call_return_stats: object,
) -> cython.bint:
    """Accept a pure register-writes delta covered by proven store-bridge carriers."""
    arch: object
    project: object
    registers: object
    store_bridge_count = int(getattr(call_return_stats, "store_bridge_materialized_count", 0) or 0)
    return_registers = tuple(getattr(call_return_stats, "store_bridge_return_registers", ()) or ())
    if not (
        call_return_materialization_proven
        and store_bridge_count > 0
        and touched == {"register_writes"}
        and isinstance(register_delta, dict)
        and not tuple(register_delta.get("added") or ())
    ):
        return False
    project = getattr(codegen, "project", None)
    arch = getattr(project, "arch", None)
    registers = getattr(arch, "registers", None)
    allowed_register_tokens = _return_register_alias_tokens_8616(registers, return_registers)
    removed_registers = tuple(register_delta.get("removed") or ())
    return bool(removed_registers) and set(removed_registers) <= allowed_register_tokens


def _return_register_alias_tokens_8616(registers: object, return_registers: object) -> object:
    """Return reg: token aliases covering each proven store-bridge return register."""
    register: object
    return_register: object
    allowed: set[str] = set()
    if not isinstance(registers, dict):
        return allowed
    for return_register in return_registers:
        register = registers.get(return_register)
        if not isinstance(register, tuple) or len(register) < 2:
            continue
        offset, width = tuple(register[:2])
        if not isinstance(offset, int) or not isinstance(width, int):
            continue
        allowed.update(
            f"reg:{name.lower()}"
            for name, alias in builtins.iter(registers.items())
            if isinstance(name, str)
            and isinstance(alias, tuple)
            and len(alias) >= 2
            and operator.eq(alias[0], offset)
            and isinstance(alias[1], int)
            and alias[1] >= width
        )
    return allowed


@cython.ccall
def _call_chain_target_token_8616(item: object, prefix: object) -> object:
    """Normalize one helper token to its lowercase call target."""
    value = item[len(prefix) :]
    if value.startswith("addr:"):
        value = value[len("addr:") :]
    value = value.split(":", 1)[0]
    return value.lower()


def _call_chain_helper_deltas_8616(
    delta: object,
) -> object:
    """Return added/removed helper tokens only for a carrier-rebuild shape."""
    helper_delta: object
    helper_delta = delta.get("helper_calls")
    if not isinstance(helper_delta, dict):
        return None
    added_helpers = tuple(str(item) for item in builtins.iter(tuple(helper_delta.get("added") or ())))
    removed_helpers = tuple(str(item) for item in builtins.iter(tuple(helper_delta.get("removed") or ())))
    if not added_helpers or not removed_helpers:
        return None
    if not all(item.startswith("addr:") for item in iter(added_helpers)):
        return None
    if not all(item.startswith("missing-callsite:addr:") for item in iter(removed_helpers)):
        return None
    if operator.ne(Counter(_call_chain_target_token_8616(item, "addr:") for item in iter(added_helpers)), Counter(
        _call_chain_target_token_8616(item, "missing-callsite:") for item in iter(removed_helpers)
    )):
        return None
    return added_helpers, removed_helpers


def _call_chain_condition_gate_8616(
    delta: object,
    added_helpers: object,
    call_return_materialization_proven: cython.bint,
) -> cython.bint:
    """Gate added call conditions against the proven helper-target multiset."""
    condition_delta: object
    condition: object
    helper_target: object
    if not call_return_materialization_proven:
        return True
    condition_delta = delta.get("conditions")
    if not isinstance(condition_delta, dict):
        return False
    added_conditions = tuple(str(item) for item in builtins.iter(tuple(condition_delta.get("added") or ())))
    removed_conditions = tuple(str(item) for item in builtins.iter(tuple(condition_delta.get("removed") or ())))
    if not (added_conditions or removed_conditions):
        return True
    if not added_conditions:
        return False
    helper_targets = Counter(_call_chain_target_token_8616(item, "addr:") for item in iter(added_helpers))
    condition_targets: Counter[str] = Counter()
    for condition in added_conditions:
        for helper_target in helper_targets:
            marker = f"call:addr:{helper_target}"
            occurrences = condition.count(marker)
            condition_targets[helper_target] += occurrences
        if not any(condition.count(f"call:addr:{target}") for target in iter(helper_targets)):
            return False
    if condition_targets != helper_targets:
        return False
    return not any(
        condition not in {"CmpNE(const:1,const:0)", "CmpNE(const:True,const:0)"}
        for condition in iter(removed_conditions)
    )


def _call_chain_residual_gate_8616(
    delta: object,
    register_delta: object,
    call_return_materialization_proven: cython.bint,
) -> cython.bint:
    """Gate residual register/control-flow effects for the call-chain rebuild."""
    control_delta: object
    if isinstance(register_delta, dict):
        if tuple(register_delta.get("added") or ()):
            return False
        if set(register_delta.get("removed") or ()) - {"reg:ax"}:
            return False
    control_delta = delta.get("control_flow_effects")
    if isinstance(control_delta, dict):
        effects: object = tuple(control_delta.get("added") or ()) + tuple(control_delta.get("removed") or ())
        allowed_prefixes = tuple((
            "for-body-calls:",
            "if-body-calls:",
            "if-else-body-calls:",
            "if:",
        )) if call_return_materialization_proven else tuple(("if-else-body-calls:",))
        if not effects or not all(isinstance(item, str) and item.startswith(allowed_prefixes) for item in iter(effects)):
            return False
    return True


@cython.ccall
def _accept_structuring_delta_8616(validation: object, spec_name: object) -> cython.bint:
    """Mark a validation delta as accepted-stable and return True."""
    validation["changed"] = False
    validation["status"] = "stable"
    validation["summary_text"] = "no observable whole-tail changes"
    validation.pop("delta", None)
    validation["verdict"] = build_x86_16_tail_validation_verdict(
        f"structuring:{spec_name}", validation
    )
    return True


@cython.ccall
def _bump_validation_accept_8616(codegen: AngrCodegenSurface, name: object) -> None:
    """Increment a dynamic codegen boundary validation-accept counter."""
    setattr(codegen, name, int(getattr(codegen, name, 0) or 0) + 1)


@cython.ccall
def _append_validation_delta_8616(
    codegen: AngrCodegenSurface, name: object, entry: object
) -> None:
    """Append one accepted-delta record to a dynamic codegen boundary tuple."""
    previous = getattr(codegen, name, ()) or ()
    accepted: list[dict[str, object]] = list(previous)
    accepted.append(entry)
    setattr(codegen, name, tuple(accepted))


_VOID_TAIL_CALL_ALLOWED_PREFIXES_8616 = ("if-body-calls:", "if-else-body-calls:else:")


@cython.ccall
def _void_tail_call_targets_8616(effect: object) -> tuple[cython.longlong, ...]:
    """Extract addr:0x call targets from one allowed control-flow effect string."""
    if not effect.startswith(_VOID_TAIL_CALL_ALLOWED_PREFIXES_8616):
        return ()
    targets: list[cython.longlong] = []
    offset = 0
    token = "addr:0x"
    while True:
        pos = effect.find(token, offset)
        if pos < 0:
            break
        start = pos + len(token)
        end = start
        while end < len(effect) and effect[end].lower() in "0123456789abcdef":
            end += 1
        if end > start:
            targets.append(int(effect[start:end], 16))
        offset = end
    return tuple(targets)


@cython.ccall
def _void_tail_call_target_multiset_8616(effects: object) -> Counter[cython.longlong]:
    """Return the call-target multiset for a list of effects, empty on disallowed shapes."""
    effect: object
    targets: Counter[cython.longlong] = Counter()
    for effect in effects:
        effect_targets = _void_tail_call_targets_8616(effect)
        if not effect_targets:
            return Counter()
        targets.update(effect_targets)
    return targets


@cython.ccall
def _void_tail_call_suffix_diamond_delta_8616(
    added: object, removed: object
) -> cython.bint:
    """Return whether added/removed call effects share the same target multiset."""
    added_targets = _void_tail_call_target_multiset_8616(added)
    removed_targets = _void_tail_call_target_multiset_8616(removed)
    return bool(added_targets) and added_targets == removed_targets


def _void_tail_call_guard_structuring_delta_8616(
    codegen: AngrCodegenSurface, validation: object
) -> cython.bint:
    """Return whether the delta matches a proven void tail-call guard materialization."""
    control_delta: object
    decision: object
    delta: object
    field_delta: object
    field_name: object
    if int(getattr(codegen, "_inertia_void_tail_call_guard_materialized_8616", 0) or 0) <= 0:
        return False
    delta = validation.get("delta")
    if not isinstance(delta, dict):
        return False
    for field_name in (
        "conditions",
        "global_writes",
        "helper_calls",
        "register_writes",
        "returns",
        "segmented_writes",
        "stack_writes",
    ):
        field_delta = delta.get(field_name)
        if not isinstance(field_delta, dict):
            continue
        if tuple(field_delta.get("added", ()) or ()) or tuple(field_delta.get("removed", ()) or ()):
            return False
    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, dict):
        return False
    added = tuple(str(item) for item in builtins.iter(tuple(control_delta.get("added", ()) or ())))
    removed = tuple(str(item) for item in builtins.iter(tuple(control_delta.get("removed", ()) or ())))
    if not added or not removed:
        return False
    decision = getattr(codegen, "_inertia_void_tail_call_guard_decision_8616", None)
    if operator.eq(decision, _VoidTailCallGuardDecision8616.MATERIALIZE_SUFFIX_DIAMOND.value):
        return _void_tail_call_suffix_diamond_delta_8616(added, removed)

    if not all(item.startswith("if-body-calls:") for item in iter(added)):
        return False
    allowed_removed_prefixes = ("if-else-body-calls:else:",)
    allowed_removed_exact = {"if:else"}
    return all(
        item in allowed_removed_exact or item.startswith(allowed_removed_prefixes)
        for item in iter(removed)
    )


@cython.ccall
def _accept_callsite_completeness_delta_8616(
    codegen: AngrCodegenSurface,
    validation: object,
    spec_name: object,
    before_summary: object,
    after_summary: object,
) -> cython.bint:
    """Classify the callsite completeness delta and accept it when complete."""
    if before_summary is None or after_summary is None:
        return False
    completeness = classify_callsite_completeness_delta_8616(
        before_summary,
        after_summary,
        validation,
    )
    codegen._inertia_structuring_callsite_completeness_delta_8616 = completeness
    validation["callsite_completeness_delta"] = completeness.as_dict()
    if not completeness.accepted:
        return False
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_identical_return_guard_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Consume the identical-return-guard collapse result and accept a clean delta."""
    identical_return_result: object
    identical_return_result = getattr(
        codegen, "_inertia_identical_return_guard_collapse_result_8616", None
    )
    identical_return_validation = consume_identical_return_guard_validation_delta_8616(
        identical_return_result,
        validation,
    )
    codegen._inertia_identical_return_guard_validation_result_8616 = identical_return_validation
    if not (
        identical_return_validation.accepted
        and not identical_return_validation.residual_changed
    ):
        return False
    validation["verdict"] = build_x86_16_tail_validation_verdict(
        f"structuring:{spec_name}",
        validation,
    )
    return True


@cython.ccall
def _accept_frame_prune_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept a callee-saved frame prune delta when the record proves it."""
    frame_prune_record: object
    frame_prune_record = getattr(
        codegen, "_inertia_callee_saved_frame_prune_record_8616", None
    )
    if not callee_saved_frame_prune_delta_8616(
        frame_prune_record
        if isinstance(frame_prune_record, CalleeSavedFramePruneRecord8616)
        else None,
        validation,
    ):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_callee_saved_frame_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_switch_tail_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Consume the switch loop-tail break result and accept a clean delta."""
    switch_tail_result: object
    switch_tail_result = getattr(
        codegen, "_inertia_structuring_switch_loop_tail_break_result_8616", None
    )
    switch_tail_validation = consume_switch_loop_tail_break_validation_delta_8616(
        switch_tail_result
        if isinstance(switch_tail_result, SwitchLoopTailBreakResult8616)
        else None,
        validation,
    )
    if not switch_tail_validation.accepted:
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_switch_loop_tail_break_validation_accepts_8616"
    )
    if not switch_tail_validation.residual_changed:
        validation["summary_text"] = "no observable whole-tail changes"
        validation.pop("delta", None)
        validation["verdict"] = build_x86_16_tail_validation_verdict(
            f"structuring:{spec_name}", validation
        )
        return True
    validation["verdict"] = build_x86_16_tail_validation_verdict(
        f"structuring:{spec_name}", validation
    )
    return False


@cython.ccall
def _codegen_function_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> object:
    """Resolve the angr function for the current codegen boundary, if available."""
    func_addr: object
    functions: object
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    functions = getattr(getattr(project, "kb", None), "functions", None)
    if not isinstance(func_addr, int) or functions is None:
        return None
    with contextlib.suppress(Exception):
        return functions.function(addr=func_addr, create=False)
    return None


@cython.ccall
def _accept_terminal_return_delta_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    validation: object,
    spec_name: object,
) -> cython.bint:
    """Consume the terminal return-value materialization result and accept its delta."""
    terminal_return_materialization: object
    terminal_return_materialization = getattr(
        codegen, "_inertia_terminal_return_value_materialization_result_8616", None
    )
    if not isinstance(
        terminal_return_materialization,
        _terminal_register_values.TerminalReturnValueMaterializationResult8616,
    ):
        terminal_return_materialization = None
    terminal_return_validation = terminal_return_value_validation_delta_8616(
        project,
        codegen,
        terminal_return_materialization,
        validation,
    )
    codegen._inertia_terminal_return_value_validation_result_8616 = terminal_return_validation
    if not terminal_return_validation.accepted:
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_terminal_return_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_selector_return_delta_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    validation: object,
    spec_name: object,
    is_selector_delta: Callable[..., cython.bint],
) -> cython.bint:
    """Accept a selector-return expression-chain materialization delta."""
    delta: object
    if not is_selector_delta(project, None, codegen, validation):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_selector_return_validation_accepts_8616"
    )
    delta = validation.get("delta")
    if isinstance(delta, dict):
        _append_validation_delta_8616(
            codegen,
            "_inertia_structuring_selector_return_validation_deltas_8616",
            {
                "conditions": delta.get("conditions"),
                "control_flow_effects": delta.get("control_flow_effects"),
                "helper_calls": delta.get("helper_calls"),
                "returns": delta.get("returns"),
                "stage": f"structuring:{spec_name}",
            },
        )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_call_chain_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept a structuring call-chain materialization delta."""
    if not _is_structuring_call_chain_materialization_delta_8616(codegen, validation):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_call_chain_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_wide_stack_predicate_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept a proven wide-stack return-predicate delta."""
    wide_predicate_result: object
    wide_predicate_result = getattr(
        codegen,
        "_inertia_wide_stack_return_predicate_result_8616",
        None,
    )
    if not wide_stack_return_predicate_validation_delta_is_proven_8616(
        wide_predicate_result,
        validation,
    ):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_wide_stack_predicate_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_dword_zero_test_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept the dword global zero-test materialization delta when proven."""
    record: object
    record = getattr(codegen, "_inertia_dword_global_zero_test_materialization_record_8616", None)
    if not (
        isinstance(record, DwordGlobalZeroTestMaterializationRecord8616)
        and dword_global_zero_test_precision_delta_8616(
            record.materialized_count,
            record.evidence,
            validation,
        )
    ):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_dword_zero_test_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_indexed_read_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept the indexed global-read carrier materialization delta when proven."""
    record: object
    record = getattr(codegen, "_inertia_indexed_global_read_carrier_record_8616", None)
    if not (
        isinstance(record, IndexedGlobalReadCarrierMaterializationRecord8616)
        and indexed_global_read_carrier_precision_delta_8616(record, validation)
    ):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_indexed_global_read_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


def _accept_indexed_global_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept the indexed segmented-global materialization delta when proven."""
    record: object
    record = getattr(codegen, "_inertia_indexed_global_materialization_record_8616", None)
    accepted = (
        isinstance(record, IndexedSegmentedGlobalMaterializationRecord8616)
        and all(isinstance(item, IndexedSegmentedGlobalEvidence8616) for item in iter(record.evidence))
        and indexed_segmented_global_precision_delta_8616(
            record.materialized_count,
            record.evidence,
            validation,
        )
    )
    if os.environ.get("INERTIA_DEBUG_SEGMENTED_GLOBAL_LOADS"):
        logging.getLogger(__name__).warning(
            "[structuring-indexed-validation] accepted=%s record=%r delta=%r",
            accepted,
            record,
            validation.get("delta"),
        )
    if not accepted:
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_indexed_global_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_pointer_swap_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept the pointer-swap splice delta when it is precision-only."""
    stats: object
    stats = getattr(codegen, "_inertia_pointer_swap_splice_stats_8616", None)
    if not (
        isinstance(stats, PointerSwapSpliceStats8616)
        and pointer_swap_validation_delta_is_precision_only_8616(stats, validation)
    ):
        return False
    codegen._inertia_structuring_pointer_swap_validation_accepts_8616 = 1
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _pointer_memory_arm_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> bool | None:
    """Return accept for a proven pointer-memory idiom delta, refuse on segmented writes."""
    delta: object
    fact: object
    facts: object
    facts = getattr(codegen, "_inertia_pointer_memory_idiom_facts_8616", ())
    fact = (
        facts[0]
        if isinstance(facts, tuple)
        and len(facts) == 1
        and isinstance(facts[0], PointerMemoryIdiomMaterializationFact8616)
        else None
    )
    if fact is None:
        return None
    delta = validation.get("delta")
    segmented_delta = delta.get("segmented_writes") if isinstance(delta, dict) else None
    segmented_changed = isinstance(segmented_delta, dict) and bool(
        segmented_delta.get("added") or segmented_delta.get("removed")
    )
    if pointer_memory_loop_validation_delta_is_precision_only_8616(fact, validation):
        codegen._inertia_structuring_pointer_memory_validation_accepts_8616 = 1
        return _accept_structuring_delta_8616(validation, spec_name)
    if segmented_changed:
        return False
    return None


@cython.ccall
def _accept_void_tail_call_guard_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept a proven void tail-call guard materialization delta."""
    delta: object
    if not _void_tail_call_guard_structuring_delta_8616(codegen, validation):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_void_tail_call_guard_validation_accepts_8616"
    )
    delta = validation.get("delta")
    if isinstance(delta, dict):
        _append_validation_delta_8616(
            codegen,
            "_inertia_structuring_void_tail_call_guard_validation_deltas_8616",
            {
                "control_flow_effects": delta.get("control_flow_effects"),
                "stage": f"structuring:{spec_name}",
            },
        )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_loop_header_guard_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept a loop-header duplicate-guard removal delta for gated passes."""
    facts = (
        loop_header_duplicate_guard_removal_facts_8616(codegen)
        if spec_name in {"_unconsumed_loop_break_jcc_materialization_8616", "final"}
        else ()
    )
    if not loop_header_duplicate_guard_removal_delta_8616(facts, validation):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_loop_header_duplicate_guard_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_loop_exit_guard_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept a loop-exit return-guard repair delta when repaired guards exist."""
    stats: object
    stats = getattr(codegen, "_inertia_loop_exit_guard_stats_8616", None)
    repaired = int(stats.get("repaired", 0) or 0) if isinstance(stats, dict) else 0
    if not (repaired > 0 and loop_exit_return_guard_repair_delta_8616(repaired, validation)):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_loop_exit_return_guard_validation_accepts_8616"
    )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_stack_move_update_delta_8616(
    codegen: AngrCodegenSurface,
    validation: object,
    spec_name: object,
    is_move_delta: Callable[..., cython.bint],
    is_update_delta: Callable[..., cython.bint],
) -> cython.bint:
    """Accept a direct stack move/update materialization delta."""
    delta: object
    previous: object
    move_accepted = is_move_delta(codegen, validation)
    update_accepted = is_update_delta(codegen, validation)
    if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
        logging.getLogger(__name__).warning(
            "[structuring-stack-validation] move=%s update=%s stats=%r evidence=%r delta=%r",
            move_accepted,
            update_accepted,
            getattr(codegen, "_inertia_direct_stack_move_lowering_8616", None),
            getattr(codegen, "_inertia_direct_stack_move_evidence_8616", None),
            validation.get("delta"),
        )
    if not (move_accepted or update_accepted):
        return False
    if move_accepted:
        _bump_validation_accept_8616(
            codegen, "_inertia_structuring_direct_stack_move_validation_accepts_8616"
        )
    if update_accepted:
        _bump_validation_accept_8616(
            codegen, "_inertia_structuring_direct_stack_update_validation_accepts_8616"
        )
    delta = validation.get("delta")
    if isinstance(delta, dict):
        entry = {
            "conditions": delta.get("conditions"),
            "control_flow_effects": delta.get("control_flow_effects"),
            "segmented_writes": delta.get("segmented_writes"),
            "stack_writes": delta.get("stack_writes"),
            "stage": f"structuring:{spec_name}",
        }
        previous = getattr(
            codegen,
            "_inertia_structuring_direct_stack_move_validation_deltas_8616"
            if move_accepted
            else "_inertia_structuring_direct_stack_update_validation_deltas_8616",
            (),
        )
        accepted = tuple(tuple(previous) + (entry,)) if previous else tuple((entry,))
        if move_accepted:
            codegen._inertia_structuring_direct_stack_move_validation_deltas_8616 = accepted
        if update_accepted:
            codegen._inertia_structuring_direct_stack_update_validation_deltas_8616 = accepted
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_precision_closure_delta_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept a condition-precision or closure-complete validation delta."""
    closure: object
    precision_result = condition_precision_validation_delta_8616(codegen, validation)
    closure = getattr(codegen, "_inertia_structuring_condition_evidence_closure_8616", None)
    closure_result = validate_condition_closure_delta_8616(closure, validation)
    codegen._inertia_structuring_condition_closure_validation_result_8616 = closure_result
    closure_complete = (
        closure is not None and bool(closure.required_keys) and closure.complete
    )
    if not (
        (precision_result.accepted and closure_complete)
        or (spec_name == "final" and closure_result.accepted)
    ):
        return False
    if precision_result.accepted:
        codegen._inertia_structuring_condition_precision_validation_accepts_8616 = 1
    if closure_result.accepted:
        codegen._inertia_structuring_condition_closure_validation_accepts_8616 = 1
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _accept_jcc_condition_delta_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    validation: object,
    function: object,
    spec_name: object,
    is_jcc_delta: Callable[..., cython.bint],
) -> cython.bint:
    """Accept a JCC condition materialization delta when proven."""
    delta: object
    if not is_jcc_delta(
        project,
        codegen,
        validation,
        function=function,
    ):
        return False
    _bump_validation_accept_8616(
        codegen, "_inertia_structuring_jcc_condition_validation_accepts_8616"
    )
    delta = validation.get("delta")
    if isinstance(delta, dict):
        _append_validation_delta_8616(
            codegen,
            "_inertia_structuring_jcc_condition_validation_deltas_8616",
            {
                "conditions": delta.get("conditions"),
                "control_flow_effects": delta.get("control_flow_effects"),
                "stage": f"structuring:{spec_name}",
            },
        )
    return _accept_structuring_delta_8616(validation, spec_name)


@cython.ccall
def _postprocess_delta_predicates_8616(
    codegen: AngrCodegenSurface,
    validation: object,
    spec_name: object,
) -> object:
    """Debug-log the loop-guard context and import postprocess delta predicates."""
    if os.environ.get("INERTIA_DEBUG_LOOP_GUARD_VALIDATION") == "1":
        logging.getLogger(__name__).warning(
            "[structuring-loop-guard-validation] pass=%s branch_facts=%r "
            "removal_facts=%r delta=%r semantic_failures=%r callsite_completeness=%r",
            spec_name,
            loop_branch_guard_facts_8616(codegen),
            loop_header_duplicate_guard_removal_facts_8616(codegen),
            validation.get("delta"),
            validation.get("semantic_failures"),
            validation.get("callsite_completeness_delta"),
        )
    try:
        from inertia.postprocess.decompiler_postprocess_stage import (
            _is_cfg_return_expr_chain_materialization_delta_8616,
            _is_direct_stack_move_materialization_delta_8616,
            _is_direct_stack_update_materialization_delta_8616,
            _is_jcc_condition_materialization_validation_delta_8616,
        )
    except Exception:
        return None
    return (
        _is_cfg_return_expr_chain_materialization_delta_8616,
        _is_direct_stack_move_materialization_delta_8616,
        _is_direct_stack_update_materialization_delta_8616,
        _is_jcc_condition_materialization_validation_delta_8616,
    )


@cython.ccall
def _accept_result_consumption_deltas_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept deltas proven by consumed structuring results."""
    return (
        _accept_identical_return_guard_delta_8616(codegen, validation, spec_name)
        or _accept_frame_prune_delta_8616(codegen, validation, spec_name)
        or _accept_switch_tail_delta_8616(codegen, validation, spec_name)
    )


@cython.ccall
def _accept_materialization_deltas_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    validation: object,
    spec_name: object,
    is_selector_delta: Callable[..., cython.bint],
) -> cython.bint:
    """Accept deltas proven by materialization records and predicates."""
    return (
        _accept_terminal_return_delta_8616(project, codegen, validation, spec_name)
        or _accept_selector_return_delta_8616(
            project, codegen, validation, spec_name, is_selector_delta
        )
        or _accept_call_chain_delta_8616(codegen, validation, spec_name)
        or _accept_wide_stack_predicate_delta_8616(codegen, validation, spec_name)
    )


@cython.ccall
def _accept_indexed_write_deltas_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> bool | None:
    """Accept indexed/pointer write deltas; None keeps the ladder running."""
    if _accept_dword_zero_test_delta_8616(codegen, validation, spec_name):
        return True
    if _accept_indexed_read_delta_8616(codegen, validation, spec_name):
        return True
    if _accept_indexed_global_delta_8616(codegen, validation, spec_name):
        return True
    if _accept_pointer_swap_delta_8616(codegen, validation, spec_name):
        return True
    return _pointer_memory_arm_8616(codegen, validation, spec_name)


@cython.ccall
def _accept_loop_repair_deltas_8616(
    codegen: AngrCodegenSurface, validation: object, spec_name: object
) -> cython.bint:
    """Accept deltas proven by void tail-call and loop-guard repairs."""
    return (
        _accept_void_tail_call_guard_delta_8616(codegen, validation, spec_name)
        or _accept_loop_header_guard_delta_8616(codegen, validation, spec_name)
        or _accept_loop_exit_guard_delta_8616(codegen, validation, spec_name)
    )


@cython.ccall
def _accept_residual_deltas_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    validation: object,
    function: object,
    spec_name: object,
    is_move_delta: Callable[..., cython.bint],
    is_update_delta: Callable[..., cython.bint],
    is_jcc_delta: Callable[..., cython.bint],
) -> cython.bint:
    """Accept stack-update, condition-closure, or JCC materialization deltas."""
    if _accept_stack_move_update_delta_8616(
        codegen, validation, spec_name, is_move_delta, is_update_delta
    ):
        return True
    if _accept_precision_closure_delta_8616(codegen, validation, spec_name):
        return True
    return _accept_jcc_condition_delta_8616(
        project, codegen, validation, function, spec_name, is_jcc_delta
    )


@cython.ccall
def _try_accept_structuring_validation_delta_from_evidence_8616(
    project: AngrProjectSurface,
    codegen: AngrCodegenSurface,
    validation: object,
    *,
    spec_name: object,
    before_summary: TailValidationCallsiteSummary8616 | None = None,
    after_summary: TailValidationCallsiteSummary8616 | None = None,
) -> cython.bint:
    """Accept a structuring delta only through an existing consumed-evidence validator."""
    indexed_verdict: object
    predicates: object
    if not isinstance(validation, dict) or x86_16_tail_validation_result_preserves_behavior(validation):
        return False
    if _accept_callsite_completeness_delta_8616(
        codegen, validation, spec_name, before_summary, after_summary
    ):
        return True
    predicates = _postprocess_delta_predicates_8616(codegen, validation, spec_name)
    if predicates is None:
        return False
    is_cfg_return_delta, is_move_delta, is_update_delta, is_jcc_delta = predicates

    if _accept_result_consumption_deltas_8616(codegen, validation, spec_name):
        return True
    function = _codegen_function_8616(project, codegen)
    if _accept_materialization_deltas_8616(
        project, codegen, validation, spec_name, is_cfg_return_delta
    ):
        return True
    indexed_verdict = _accept_indexed_write_deltas_8616(codegen, validation, spec_name)
    if indexed_verdict is not None:
        return indexed_verdict
    if _accept_loop_repair_deltas_8616(codegen, validation, spec_name):
        return True
    return _accept_residual_deltas_8616(
        project,
        codegen,
        validation,
        function,
        spec_name,
        is_move_delta,
        is_update_delta,
        is_jcc_delta,
    )


@cython.ccall
def _maybe_validate_structuring_pass_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface, spec_name: object
) -> Callable[[bool], None] | None:
    skip_reason: object
    if not bool(getattr(project, "_inertia_tail_validation_enabled", True)):
        return None
    validate_all = os.environ.get("INERTIA_VALIDATE_ALL_STRUCTURING_PASSES") == "1"
    skip_reason = _structuring_pass_validation_skip_reason_8616(project, codegen)
    if not validate_all and skip_reason is not None:
        codegen._inertia_structuring_pass_validation_skipped_large_function_8616 = True
        codegen._inertia_structuring_pass_validation_skip_reason_8616 = skip_reason
        return None
    if not validate_all and spec_name not in _semantic_validation_pass_names_8616():
        return None

    mode = "live_out"
    _prime_structuring_validation_semantics_8616(project, codegen)
    _ensure_structuring_typed_conditions_transferred_8616(project, codegen)
    _materialize_structuring_selector_return_branches_8616(project, codegen)
    before_fingerprint = fingerprint_x86_16_tail_validation_boundary(project, codegen, mode=mode)
    before_summary = collect_x86_16_tail_validation_summary(
        project,
        codegen,
        mode=mode,
        boundary_fingerprint=before_fingerprint,
    )
    return _StructuringPassValidation8616(
        project,
        codegen,
        spec_name,
        mode,
        before_fingerprint,
        before_summary,
    ).finalize


@cython.dataclasses.dataclass
class _StructuringPassValidation8616:
    """Per-pass tail-validation closure bound to its captured baseline."""

    project: AngrProjectSurface
    codegen: AngrCodegenSurface
    spec_name: object
    mode: object
    before_fingerprint: object
    before_summary: X86_16TailValidationSummary

    @cython.ccall
    def finalize(self, pass_changed: cython.bint) -> None:
        """Close the per-pass tail-validation comparison and publish its result."""
        # Only a reported AST mutation needs closure. Semantic no-op passes are
        # still validated, but cannot invalidate the already-primed surface.
        if pass_changed:
            self._replay_changed_pass_repairs()
        after_fingerprint = fingerprint_x86_16_tail_validation_boundary(
            self.project, self.codegen, mode=self.mode
        )
        after_summary = collect_x86_16_tail_validation_summary(
            self.project,
            self.codegen,
            mode=self.mode,
            boundary_fingerprint=after_fingerprint,
        )
        validation = build_x86_16_tail_validation_cached_result(
            owner=None,
            stage=f"structuring:{self.spec_name}",
            mode=self.mode,
            before_fingerprint=self.before_fingerprint,
            after_fingerprint=after_fingerprint,
            before_summary=self.before_summary,
            after_summary=after_summary,
            semantic_failure_scope=TailSemanticFailureScope8616.INTRODUCED,
        )
        validation["verdict"] = build_x86_16_tail_validation_verdict(
            f"structuring:{self.spec_name}", validation
        )
        self._publish(validation, after_summary)

    @cython.ccall
    def _replay_changed_pass_repairs(self) -> None:
        """Re-run proof-consuming repairs after a reported AST mutation."""
        if self.spec_name == "_unconsumed_loop_break_jcc_materialization_8616":
            _materialize_structuring_unconsumed_loop_break_jcc_8616(
                self.project,
                self.codegen,
            )
        _replay_structuring_lowering_after_condition_refresh_8616(self.project, self.codegen)
        _repair_structuring_switch_loop_exit_returns_8616(self.project, self.codegen)
        _materialize_structuring_selector_return_branches_8616(self.project, self.codegen)

    @cython.ccall
    def _publish(
        self,
        validation: object,
        after_summary: TailValidationCallsiteSummary8616 | None,
    ) -> None:
        """Attempt evidence acceptance, store the result, and mark failures."""
        existing: object
        codegen = self.codegen
        existing = getattr(codegen, "_inertia_structuring_pass_validation", None)
        if not isinstance(existing, dict):
            existing = {}
            codegen._inertia_structuring_pass_validation = existing
        if _try_accept_structuring_validation_delta_from_evidence_8616(
            self.project,
            codegen,
            validation,
            spec_name=self.spec_name,
            before_summary=self.before_summary,
            after_summary=after_summary,
        ):
            logging.getLogger(__name__).warning(
                "structuring pass validation delta accepted from consumed evidence function=%#x pass=%s verdict=%s",
                getattr(getattr(codegen, "cfunc", None), "addr", -1) or -1,
                self.spec_name,
                validation.get("verdict"),
            )
        existing[self.spec_name] = validation
        if x86_16_tail_validation_result_preserves_behavior(validation):
            return
        if os.environ.get("INERTIA_DEBUG_TV_SUMMARY") == "1":
            logging.getLogger(__name__).warning(
                "structuring validation details function=%#x pass=%s delta=%r semantic_failures=%r",
                getattr(getattr(codegen, "cfunc", None), "addr", -1) or -1,
                self.spec_name,
                validation.get("delta"),
                validation.get("semantic_failures"),
            )
        logging.getLogger(__name__).warning(
            "structuring pass validation changed function=%#x pass=%s verdict=%s",
            getattr(getattr(codegen, "cfunc", None), "addr", -1) or -1,
            self.spec_name,
            validation.get("verdict"),
        )
        codegen._inertia_structuring_validation_failed = True
        codegen._inertia_structuring_validation_failure_pass = self.spec_name
        codegen._inertia_structuring_validation_failure_error = (
            validation.get("summary_text") or f"tail-validation status={validation.get('status', 'unknown')}"
        )


@cython.ccall
def _decompiler_structuring_passes_for_function(
    project: AngrProjectSurface, codegen: AngrCodegenSurface
) -> object:
    func: object
    func_addr: object
    info: object
    profile: object
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if func_addr is None:
        return DECOMPILER_STRUCTURING_PASSES

    func = project.kb.functions.function(addr=func_addr, create=False)
    if func is None:
        return DECOMPILER_STRUCTURING_PASSES

    info = getattr(func, "info", None)
    if not isinstance(info, dict):
        return DECOMPILER_STRUCTURING_PASSES

    profile = info.get("x86_16_decompilation_profile", {})
    if isinstance(profile, dict) and profile.get("wrapper_like"):
        return DECOMPILER_STRUCTURING_PASSES

    return DECOMPILER_STRUCTURING_PASSES


def describe_x86_16_decompiler_structuring_stage() -> tuple[tuple[str, cython.bint], ...]:
    """Return the configured 16-bit structuring pass names and project needs."""
    return tuple((spec.name, spec.needs_project) for spec in iter(DECOMPILER_STRUCTURING_PASSES))


@cython.dataclasses.dataclass
class _NotShiftConditionRestore8616:
    """Rewrite ``~(x) >> k`` conditions back to ``(x >> k) == 0`` comparisons."""

    codegen: AngrCodegenSurface

    @staticmethod
    def _unwrap(expr: object) -> object:
        while isinstance(expr, CTypeCast):
            expr = getattr(expr, "expr", None)
        return expr

    @cython.ccall
    def _constant_int(self, expr: object) -> int | None:
        value: object
        expr = self._unwrap(expr)
        value = getattr(expr, "value", None)
        return int(value) if isinstance(value, int) else None

    @cython.ccall
    def _restore_expr(self, expr: object) -> object:
        expr = self._unwrap(expr)
        if isinstance(expr, CBinaryOp):
            return self._restore_binop(expr)
        if isinstance(expr, CUnaryOp):
            operand, operand_changed = self._restore_expr(expr.operand)
            if operand_changed:
                cast(Any, expr).operand = operand
            return expr, operand_changed
        if isinstance(expr, CTypeCast):
            inner, inner_changed = self._restore_expr(expr.expr)
            if inner_changed:
                cast(Any, expr).expr = inner
            return expr, inner_changed
        return expr, False

    @cython.ccall
    def _restore_binop(self, expr: CBinaryOp) -> tuple[object, cython.bint]:
        restored: object
        lhs, lhs_changed = self._restore_expr(expr.lhs)
        rhs, rhs_changed = self._restore_expr(expr.rhs)
        if lhs_changed:
            expr.lhs = lhs
        if rhs_changed:
            expr.rhs = rhs
        if expr.op in {"Shr", "Sar"}:
            restored = self._restored_not_shift(expr)
            if restored is not None:
                return restored, True
        return expr, lhs_changed or rhs_changed

    @cython.ccall
    def _restored_not_shift(self, expr: CBinaryOp) -> CBinaryOp | None:
        lhs_node = self._unwrap(expr.lhs)
        shift = self._constant_int(expr.rhs)
        if not (
            isinstance(lhs_node, CUnaryOp)
            and lhs_node.op == "Not"
            and isinstance(shift, int)
            and shift > 0
        ):
            return None
        restored_shift = CBinaryOp(
            expr.op,
            lhs_node.operand,
            expr.rhs,
            codegen=self.codegen,
            tags=expr.tags,
        )
        return CBinaryOp(
            "CmpEQ",
            restored_shift,
            CConstant(0, SimTypeShort(False), codegen=self.codegen),
            codegen=self.codegen,
            tags=lhs_node.tags or expr.tags,
        )

    @cython.ccall
    def _visit(self, node: object) -> cython.bint:
        changed = self._visit_condition_attrs(node)
        changed = self._visit_condition_pairs(node) or changed
        changed = self._visit_children(node) or changed
        return changed

    @cython.ccall
    def _visit_condition_attrs(self, node: object) -> cython.bint:
        condition: object
        attr: object
        changed = False
        for attr in ("condition", "cond"):
            condition = getattr(node, attr, None)
            if condition is None:
                continue
            new_condition, condition_changed = self._restore_expr(condition)
            if condition_changed:
                setattr(node, attr, new_condition)
                changed = True
        return changed

    @cython.ccall
    def _visit_condition_pairs(self, node: object) -> cython.bint:
        body: object
        pairs: object
        condition: object
        pairs = getattr(node, "condition_and_nodes", None)
        if not pairs:
            return False
        new_pairs = []
        pair_changed = False
        child_changed = False
        for condition, body in pairs:
            new_condition, condition_changed = self._restore_expr(condition)
            pair_changed = pair_changed or condition_changed
            if body is not None:
                child_changed = self._visit(body) or child_changed
            new_pairs.append((new_condition, body))
        if pair_changed:
            cast(Any, node).condition_and_nodes = new_pairs
        return pair_changed or child_changed

    @cython.ccall
    def _visit_children(self, node: object) -> cython.bint:
        child: object
        else_node: object
        attr: object
        statement: object
        changed = False
        for attr in ("body", "else_node"):
            child = getattr(node, attr, None)
            if child is not None:
                changed = self._visit(child) or changed
        if isinstance(node, CStatements):
            for statement in tuple(node.statements or ()):
                changed = self._visit(statement) or changed
        elif isinstance(node, CIfElse):
            else_node = node.else_node
            if else_node is not None:
                changed = self._visit(else_node) or changed
        return changed


@cython.ccall
def _restore_not_shift_conditions_structuring_8616(codegen: AngrCodegenSurface) -> cython.bint:
    cfunc: object
    root: object
    attr: object
    cfunc = getattr(codegen, "cfunc", None)
    roots = []
    seen_roots: set[cython.longlong] = set()
    for attr in ("body", "statements", "stmt"):
        root = getattr(cfunc, attr, None)
        if root is None or id(root) in seen_roots:
            continue
        roots.append(root)
        seen_roots.add(id(root))
    if not roots:
        return False

    restore = _NotShiftConditionRestore8616(codegen)
    changed = False
    for root in roots:
        changed = restore._visit(root) or changed
    if changed:
        codegen._inertia_not_shift_condition_restored_count_8616 = (
            int(getattr(codegen, "_inertia_not_shift_condition_restored_count_8616", 0) or 0) + 1
        )
        codegen._inertia_codegen_decl_refresh_required_8616 = True
        codegen._inertia_force_codegen_regeneration_8616 = True
    return changed


@cython.dataclasses.dataclass
class _StructuringCodegenRun8616:
    """One structuring-codegen run: gates, pass loop, and cycle tracking."""

    project: AngrProjectSurface
    codegen: AngrCodegenSurface
    func_addr: object
    cycle_at_entry: object
    known_cycle_path: object = None
    changed: cython.bint = False
    last_changed_pass: object = None
    lowering_replay_impact: StructuringLoweringReplayImpact8616 = (
        StructuringLoweringReplayImpact8616.NONE
    )
    last_spec_changed: cython.bint = False

    def run(self) -> cython.bint:
        """Run the gated structuring pipeline and report AST change."""
        spec: object
        if not self._alias_gate():
            return False
        if not self._stack_lowering_gate():
            return False
        if not self._contract_gate():
            return False
        self._reset_state()
        codegen = self.codegen
        pass_specs = _decompiler_structuring_passes_for_function(self.project, codegen)
        codegen._inertia_structuring_passes = tuple(spec.name for spec in iter(pass_specs))
        structuring_start = time.perf_counter()
        _all_pass_probe = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
        for spec in pass_specs:
            _spec_t0 = time.perf_counter() if _all_pass_probe else 0.0
            if not self._run_one_pass(spec, structuring_start):
                if _all_pass_probe:
                    with open(_all_pass_probe, "a") as _sp_f:
                        _sp_f.write("[pass] SPEC %s elapsed=%.2f (stopped)\n" % (
                            spec.name, time.perf_counter() - _spec_t0))
                break
            if _all_pass_probe and time.perf_counter() - _spec_t0 > 0.2:
                with open(_all_pass_probe, "a") as _sp_f:
                    _sp_f.write("[pass] SPEC %s elapsed=%.2f changed=%s pid=%d fn=%s\n" % (
                        spec.name, time.perf_counter() - _spec_t0, bool(self.last_spec_changed),
                        os.getpid(), hex(self.func_addr if isinstance(self.func_addr, int) else 0)))
            if self.last_spec_changed:
                self.changed = True
                self.last_changed_pass = spec.name
                self.lowering_replay_impact = self.lowering_replay_impact.merged(
                    spec.lowering_replay_impact
                )
                codegen._inertia_last_structuring_pass = spec.name
        codegen._inertia_structuring_changed = self.changed
        codegen._inertia_structuring_lowering_replay_impact_8616 = self.lowering_replay_impact
        # Flush deferred FIS contracts: one check at the phase boundary
        # instead of N per-render checks. See flush_fis_contracts_8616.
        from inertia.semantics.function_interface_surface import (
            flush_fis_contracts_8616 as _flush_fis,
        )
        _flush_fis(codegen)
        self.project._inertia_decompiler_stage = "structuring"
        return self.changed

    @cython.ccall
    def _alias_gate(self) -> cython.bint:
        """Block structuring when the SS stack alias surface is incomplete."""
        codegen = self.codegen
        if self.cycle_at_entry:
            logging.getLogger(__name__).warning(
                "structuring entered with cyclic C AST function=%#x path=%s",
                self.func_addr if isinstance(self.func_addr, int) else -1,
                " -> ".join(self.cycle_at_entry),
            )
        try:
            with span("x86_16.structuring.codegen.alias_complete", function=self.func_addr):
                _assert_alias_complete_8616(codegen)
        except PipelineHardError as ex:
            codegen._inertia_structuring_failed = True
            codegen._inertia_structuring_failure_pass = "alias_completeness_gate"
            codegen._inertia_structuring_failure_error = str(ex)
            logging.getLogger(__name__).warning(
                "structuring blocked by incomplete SS alias function=%#x: %s",
                getattr(getattr(codegen, "cfunc", None), "addr", 0),
                ex,
            )
            return False
        return True

    @cython.ccall
    def _stack_lowering_gate(self) -> cython.bint:
        """Lower SS stack facts into variables before structuring runs."""
        alias_facts: object
        codegen = self.codegen
        if getattr(codegen, "_inertia_ss_stack_lowered", False):
            return True
        try:
            with span("x86_16.structuring.codegen.stack_lowering", function=self.func_addr):
                changed = bool(_apply_structuring_stable_stack_semantics_8616(self.project, codegen))
                alias_facts = getattr(codegen, "_inertia_semantic_alias_facts", None)
                annotate_current_span(
                    changed=bool(changed),
                    alias_facts=len(alias_facts) if isinstance(alias_facts, list) else 0,
                    materialized=int(getattr(codegen, "_inertia_semantic_stack_materialized_count", 0) or 0),
                )
                if changed:
                    codegen._inertia_codegen_decl_refresh_required_8616 = True
        except PipelineHardError:
            raise
        except Exception as ex:
            codegen._inertia_structuring_failed = True
            codegen._inertia_structuring_failure_pass = "stack_alias_materialization_and_ss_linear_lowering"
            codegen._inertia_structuring_failure_error = f"{type(ex).__name__}: {ex}"
            logging.getLogger(__name__).warning(
                "stack lowering from facts failed function=%#x stage=%s: %s: %s",
                getattr(getattr(codegen, "cfunc", None), "addr", 0),
                "stack_alias_materialization_and_ss_linear_lowering",
                type(ex).__name__,
                ex,
            )
            return False
        codegen._inertia_ss_stack_lowered = True
        cycle_after_stack = _c_ast_cycle_path_8616(
            getattr(getattr(codegen, "cfunc", None), "statements", None)
        )
        self.known_cycle_path = cycle_after_stack
        if cycle_after_stack and not self.cycle_at_entry:
            logging.getLogger(__name__).warning(
                "structuring stack lowering introduced C AST cycle function=%#x path=%s",
                self.func_addr if isinstance(self.func_addr, int) else -1,
                " -> ".join(cycle_after_stack),
            )
        return True

    @cython.ccall
    def _contract_gate(self) -> cython.bint:
        """Require completed Types and closed semantic lanes before structuring."""
        from inertia.ir.function_readiness_contracts import FunctionLifecycleStage8616
        from inertia.pipeline.contracts import assert_pipeline_contracts_8616

        with span("x86_16.structuring.codegen.contracts", function=self.func_addr):
            assert_pipeline_contracts_8616(
                self.codegen, required_stage=FunctionLifecycleStage8616.TYPES,
            )
        return True

    @cython.ccall
    def _reset_state(self) -> None:
        codegen = self.codegen
        codegen._inertia_structuring_failed = False
        codegen._inertia_structuring_failure_pass = None
        codegen._inertia_structuring_failure_error = None
        codegen._inertia_structuring_validation_failed = False
        codegen._inertia_structuring_validation_failure_pass = None
        codegen._inertia_structuring_validation_failure_error = None
        codegen._inertia_last_structuring_pass = None

    @cython.ccall
    def _run_one_pass(self, spec: DecompilerStructuringPassSpec, structuring_start: cython.double) -> cython.bint:
        """Run one pass under validation; return False when the loop must break."""
        codegen = self.codegen
        self.last_spec_changed = False
        try:
            spec_changed = self._execute_pass(spec, structuring_start)
        except PipelineHardError:
            raise
        except Exception as ex:
            codegen._inertia_structuring_failed = True
            codegen._inertia_structuring_failure_pass = spec.name
            codegen._inertia_structuring_failure_error = str(ex)
            logging.getLogger(__name__).warning(
                "Skipping 86_16 structuring pass %s after %s: %s",
                spec.name,
                self.last_changed_pass or "no earlier structuring",
                ex,
                exc_info=True,
            )
            return False
        self.last_spec_changed = bool(spec_changed)
        if spec_changed:
            codegen._inertia_ast_tree_version = (
                getattr(codegen, "_inertia_ast_tree_version", 0) + 1
            )
        return True

    @cython.ccall
    def _execute_pass(self, spec: DecompilerStructuringPassSpec, structuring_start: cython.double) -> cython.bint:
        """Execute one structuring pass body with validation and cycle tracking."""
        project = self.project
        codegen = self.codegen
        cycle_before_pass = self.known_cycle_path
        project._inertia_decompiler_stage = f"structuring:{spec.name}"
        # Structuring must remain semantics-preserving under tail validation.
        # Expression simplification is allowed in postprocess; in structuring it
        # can rewrite boundary-visible conditions (e.g. 32-bit compare forms),
        # so keep this step analysis-only here.
        if spec.name == "_simplify_structured_expressions_8616":
            return False
        pass_started = time.perf_counter()
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write(
                    "[pass] begin %s wall=%.2f\n" % (spec.name, pass_started)
                )
        if timing_output_enabled() and os.environ.get("INERTIA_TAIL_VALIDATION_STDERR_JSON") != "1":
            sys.stderr.write(
                f"[{time.strftime('%H:%M:%S')}] structuring pass: {spec.name} (+{time.perf_counter() - structuring_start:.1f}s)\n"
            )
            sys.stderr.flush()
        spec_changed = self._run_pass_body(spec)
        cycle_after_pass = _c_ast_cycle_path_8616(
            getattr(getattr(codegen, "cfunc", None), "statements", None)
        )
        self.known_cycle_path = cycle_after_pass
        if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
            with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
                _pt_file.write(
                    "[pass] end %s elapsed=%.3f changed=%s\n"
                    % (spec.name, time.perf_counter() - pass_started, bool(spec_changed))
                )
        if timing_output_enabled() and os.environ.get("INERTIA_TAIL_VALIDATION_STDERR_JSON") != "1":
            sys.stderr.write(
                f"[{time.strftime('%H:%M:%S')}] structuring pass done: {spec.name} "
                f"changed={bool(spec_changed)} elapsed={time.perf_counter() - pass_started:.3f}s\n"
            )
            sys.stderr.flush()
        if cycle_after_pass and not cycle_before_pass:
            logging.getLogger(__name__).warning(
                "structuring pass introduced C AST cycle function=%#x pass=%s path=%s",
                self.func_addr if isinstance(self.func_addr, int) else -1,
                spec.name,
                " -> ".join(cycle_after_pass),
            )
        return bool(spec_changed)

    @cython.ccall
    def _run_pass_body(self, spec: DecompilerStructuringPassSpec) -> cython.bint:
        """Invoke the pass under its span and per-pass validation closure."""
        finalize_validation: object
        codegen = self.codegen
        _xpt_dbg = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
        _xpt_t0 = time.perf_counter() if _xpt_dbg else 0.0
        with span(f"x86_16.structuring.pass.{spec.name}", function=self.func_addr):
            if (
                spec.applicable is not None
                and os.environ.get("INERTIA_VALIDATE_ALL_STRUCTURING_PASSES") != "1"
                and spec.applicable(codegen) is False
            ):
                annotate_current_span(applicable=False, changed=False)
                if _xpt_dbg:
                    with open(_xpt_dbg, "a") as _xpt_f:
                        _xpt_f.write("[pass] XPT %s probe=%.2f body=0.00 validate=0.00\n" % (
                            spec.name, time.perf_counter() - _xpt_t0))
                return False
            finalize_validation = _maybe_validate_structuring_pass_8616(
                self.project, codegen, spec.name
            )
            _xpt_t1 = time.perf_counter() if _xpt_dbg else 0.0
            spec_changed = spec.func(self.project, codegen) if spec.needs_project else spec.func(codegen)
            _xpt_t2 = time.perf_counter() if _xpt_dbg else 0.0
            annotate_current_span(changed=bool(spec_changed))
            if _xpt_dbg:
                with open(_xpt_dbg, "a") as _xpt_f:
                    _xpt_f.write("[pass] XPT %s probe=%.2f body=%.2f validate=%.2f\n" % (
                        spec.name, _xpt_t1 - _xpt_t0, _xpt_t2 - _xpt_t1,
                        time.perf_counter() - _xpt_t2))
            if finalize_validation is not None:  # noqa: SIM102
                if spec_changed or spec.name in _semantic_validation_pass_names_8616():
                    # Validation is meaningful only when this pass changed the AST.
                    # For non-semantic no-op passes, semantic output is unchanged;
                    # skipping validation keeps speed while preserving correctness.
                    with span(
                        f"x86_16.structuring.pass_validation.{spec.name}",
                        function=self.func_addr,
                    ):
                        finalize_validation(bool(spec_changed))
                        annotate_current_span(
                            failed=bool(getattr(codegen, "_inertia_structuring_validation_failed", False))
                        )
        return bool(spec_changed)


@cython.ccall
def _structuring_codegen_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> cython.bint:
    func_addr: object
    if getattr(codegen, "cfunc", None) is None:
        return False
    if not bool(getattr(project, "_inertia_structuring_enabled", True)):
        codegen._inertia_structuring_passes = ()
        codegen._inertia_structuring_changed = False
        codegen._inertia_structuring_failed = False
        codegen._inertia_last_structuring_pass = None
        return False

    # Alias-completeness gate: structuring cannot run with provisional SS stack.
    # AGENTS rule #1: SS:BP+offset → stack slot → variable, never guess.
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    cycle_at_entry = _c_ast_cycle_path_8616(getattr(getattr(codegen, "cfunc", None), "statements", None))
    run = _StructuringCodegenRun8616(
        project,
        codegen,
        func_addr,
        cycle_at_entry,
        known_cycle_path=cycle_at_entry,
    )
    return run.run()


@cython.ccall
def _ensure_structuring_typed_conditions_transferred_8616(project: AngrProjectSurface, codegen: AngrCodegenSurface) -> None:
    """Make typed condition evidence available before validation baselines.

    Tail validation compares C surfaces at the structuring boundary.  Typed
    condition transfer is evidence attachment, not a structuring mutation, so it
    must happen before the baseline snapshot.  Otherwise validation reports a
    false guard delta when the same AST is fingerprinted first without decoded
    branch evidence and later with it.
    """
    func_addr: object
    if getattr(codegen, "_inertia_typed_conditions_transferred", False):
        return
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    if isinstance(func_addr, int):
        try:
            transfer_typed_conditions_to_codegen_8616(project, func_addr, codegen)
        except Exception as error:
            # Evidence attachment must not abort structuring, but a refused
            # transfer is published with its cause: the function then carries
            # no typed conditions and its guards render through the flags.
            publish_typed_condition_transfer_failure_8616(codegen, func_addr, error)
    codegen._inertia_typed_conditions_transferred = True


@cython.ccall
def _ensure_decompiler_prototype_8616(self: AngrDecompilerSurface) -> None:
    """Install a fallback prototype when angr left the function untyped."""
    arch: object
    func: object
    prototype: object
    func = getattr(self, "func", None) or getattr(self, "function", None)
    if func is None:
        return
    prototype = getattr(func, "prototype", None)
    needs_fallback = (
        prototype is None or not hasattr(prototype, "returnty") or getattr(prototype, "returnty", None) is None
    )
    if not needs_fallback:
        return
    arch = getattr(getattr(self, "project", None), "arch", None)
    fallback = SimTypeFunction([], SimTypeBottom())
    if arch is not None:
        fallback = fallback.with_arch(arch)
    func.prototype = fallback


@cython.ccall
def _run_angr_core_decompile_8616(self: AngrDecompilerSurface) -> cython.double:
    """Run angr's core decompiler under the bool-predicate guard; return elapsed."""
    orig: object
    orig = getattr(_decompile_structuring_8616, "_orig_decompiler_decompile", None)
    if orig is None:
        orig = Decompiler._decompile
        cast(Any, _decompile_structuring_8616)._orig_decompiler_decompile = orig
    structuring_started = time.perf_counter()
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] CORE begin wall=%.2f pid=%d func=%s\n" % (
                structuring_started, os.getpid(),
                hex(getattr(getattr(self, "function", None) or getattr(self, "func", None), "addr", 0) or 0)))
    self.project._inertia_decompiler_stage = "core"
    _ensure_decompiler_prototype_8616(self)
    with span(
        "x86_16.structuring.angr_core",
        function=getattr(getattr(self, "function", None) or getattr(self, "func", None), "addr", None),
    ), _guard_condition_processor_multibit_bool_predicates_8616(self.project):
        orig(self)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write(
                "[pass] CORE end wall=%.2f elapsed=%.2f pid=%d func=%s\n"
                % (time.perf_counter(), time.perf_counter() - structuring_started, os.getpid(),
                   hex(getattr(getattr(self, "function", None) or getattr(self, "func", None), "addr", 0) or 0))
            )
    return time.perf_counter() - structuring_started


@cython.ccall
def _populate_structuring_info_8616(
    self: AngrDecompilerSurface,
    info: MutableMapping[str, object],
    structuring_elapsed: cython.double,
    changed: cython.bint,
    tail_validation: object = None,
) -> object:
    """Publish the common per-function structuring diagnostics payload."""
    structuring_info = cast(
        dict[str, object], info.setdefault("x86_16_decompiler_structuring", {})
    )
    structuring_info["elapsed"] = structuring_elapsed
    if tail_validation is not None:
        structuring_info["tail_validation_timings"] = tail_validation["timings"]
    structuring_info["last_pass"] = getattr(self.codegen, "_inertia_last_structuring_pass", None)
    structuring_info["changed"] = bool(changed)
    structuring_info["failed"] = bool(getattr(self.codegen, "_inertia_structuring_failed", False))
    structuring_info["failure_pass"] = getattr(self.codegen, "_inertia_structuring_failure_pass", None)
    structuring_info["failure_error"] = getattr(
        self.codegen, "_inertia_structuring_failure_error", None
    )
    structuring_info["validation_failed"] = bool(
        getattr(self.codegen, "_inertia_structuring_validation_failed", False)
    )
    structuring_info["validation_failure_pass"] = getattr(
        self.codegen, "_inertia_structuring_validation_failure_pass", None
    )
    structuring_info["validation_failure_error"] = getattr(
        self.codegen, "_inertia_structuring_validation_failure_error", None
    )
    structuring_info["pass_names"] = getattr(self.codegen, "_inertia_structuring_passes", ())
    structuring_info["last_stage"] = getattr(self.project, "_inertia_decompiler_stage", None)
    if tail_validation is not None:
        structuring_info["tail_validation_verdict"] = tail_validation["verdict"]
        structuring_info["tail_validation_cache_hit"] = tail_validation["cache_hit"]
    structuring_info["struct_merging_stats"] = getattr(
        self.codegen, "_inertia_struct_merging_stats", None
    )
    structuring_info["struct_merging_changed"] = bool(
        getattr(self.codegen, "_inertia_struct_merging_changed", False)
    )
    return structuring_info


@cython.ccall
def _decompile_structuring_unvalidated_8616(
    self: AngrDecompilerSurface, structuring_elapsed: cython.double
) -> None:
    """Run structuring without tail validation and publish diagnostics."""
    function: object
    info: object
    changed = _structuring_codegen_8616(self.project, self.codegen)
    changed = _restore_not_shift_conditions_structuring_8616(self.codegen) or changed
    changed = _apply_structuring_pointer_memory_idioms_8616(self.project, self.codegen) or changed
    changed = finalize_shared_call_occurrences_8616(self.project, self.codegen) or changed
    changed = _materialize_structuring_selector_return_branches_8616(
        self.project,
        self.codegen,
    ) or changed
    identical_return_guards = collapse_pure_identical_return_guards_8616(
        getattr(self.codegen.cfunc, "statements", None)
    )
    self.codegen._inertia_identical_return_guard_collapse_result_8616 = (
        identical_return_guards
    )
    changed = identical_return_guards.changed or changed
    changed = (
        bool(_run_structuring_widening_copy_propagation_8616(self.codegen))
        or changed
    )
    changed = (
        bool(prune_unread_stack_lowered_register_carriers_8616(self.codegen))
        or changed
    )
    late_flag_cleanup = (
        _structuring_conditions.prune_dead_flag_assignments_after_structuring_8616(
            self.project,
            self.codegen,
        )
    )
    changed = late_flag_cleanup.changed or changed
    function = getattr(self, "function", None) or getattr(self, "func", None)
    if function is not None:
        info = getattr(function, "info", None)
        if isinstance(info, MutableMapping):
            _populate_structuring_info_8616(self, info, structuring_elapsed, changed)
    self.codegen._inertia_tail_validation_snapshot = None
    self.project._inertia_decompiler_stage = "structuring_done"


@cython.dataclasses.dataclass
class _ValidatedStructuringFlags8616:
    """Named per-phase change flags consumed by the lowering-replay policy."""

    selector_return: cython.bint = False
    return_chains: cython.bint = False
    loop_exit_guard: cython.bint = False
    unresolved_exit_goto: cython.bint = False
    unconsumed_loop_break_jcc: cython.bint = False
    conditional_continue: cython.bint = False
    pretest_loop_guard: cython.bint = False
    canonical_for: cython.bint = False
    hoisted_jcc_target_copy: cython.bint = False
    void_tail_call_guard: cython.bint = False
    return_shape: cython.bint = False
    condition_broad_replay: cython.bint = False
    restored_not_shift: cython.bint = False
    pointer_memory: cython.bint = False
    shared_call: cython.bint = False
    terminal_call_return: cython.bint = False
    final_condition_broad_replay: cython.bint = False
    final_loop_break_jcc: cython.bint = False
    boolean_ite: cython.bint = False



@cython.ccall
def _validated_codegen_run_8616(
    self: AngrDecompilerSurface,
    func_addr: object,
    prime_changed: cython.bint,
) -> tuple[cython.bint, StructuringLoweringReplayImpact8616]:
    """Run structuring codegen and report the pass-declared lowering replay impact."""
    lowering_replay_impact: object
    with span("x86_16.structuring.codegen", function=func_addr):
        changed = bool(_structuring_codegen_8616(self.project, self.codegen)) or prime_changed
        annotate_current_span(
            changed=bool(changed),
            last_pass=getattr(self.codegen, "_inertia_last_structuring_pass", None),
        )
    lowering_replay_impact = getattr(
        self.codegen,
        "_inertia_structuring_lowering_replay_impact_8616",
        StructuringLoweringReplayImpact8616.FULL_AST,
    )
    return changed, lowering_replay_impact

@cython.ccall
def _validated_guard_repair_phases_8616(
    self: AngrDecompilerSurface,
    func_addr: object,
    changed: cython.bint,
    flags: _ValidatedStructuringFlags8616,
) -> cython.bint:
    """Run the selector/return/loop-guard repair spans and accumulate changes."""
    with span("x86_16.structuring.selector_return", function=func_addr):
        flags.selector_return = bool(
            _materialize_structuring_selector_return_branches_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.selector_return or changed
        annotate_current_span(changed=flags.selector_return)
    with span("x86_16.structuring.return_chains", function=func_addr):
        flags.return_chains = bool(
            _materialize_structuring_return_chains_8616(
                self.project,
                self.codegen,
                materialize_wide_return_predicate=False,
            )
        )
        changed = flags.return_chains or changed
        annotate_current_span(changed=flags.return_chains)
    with span("x86_16.structuring.loop_exit_return_guards", function=func_addr):
        flags.loop_exit_guard = bool(
            _repair_structuring_loop_exit_return_guards_8616(self.codegen)
        )
        changed = flags.loop_exit_guard or changed
        annotate_current_span(changed=flags.loop_exit_guard)
    with span("x86_16.structuring.unresolved_exit_gotos", function=func_addr):
        flags.unresolved_exit_goto = bool(
            _repair_structuring_unresolved_function_exit_gotos_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.unresolved_exit_goto or changed
        annotate_current_span(changed=flags.unresolved_exit_goto)
    with span("x86_16.structuring.unconsumed_loop_break_jcc", function=func_addr):
        flags.unconsumed_loop_break_jcc = bool(
            _materialize_structuring_unconsumed_loop_break_jcc_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.unconsumed_loop_break_jcc or changed
        annotate_current_span(changed=flags.unconsumed_loop_break_jcc)
    with span("x86_16.structuring.conditional_continue", function=func_addr):
        flags.conditional_continue = bool(
            _repair_structuring_conditional_continue_guards_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.conditional_continue or changed
        annotate_current_span(changed=flags.conditional_continue)
    with span("x86_16.structuring.pretest_loop_break", function=func_addr):
        flags.pretest_loop_guard = bool(
            _repair_structuring_pretest_loop_break_guards_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.pretest_loop_guard or changed
        annotate_current_span(changed=flags.pretest_loop_guard)
    return changed

@cython.ccall
def _validated_jcc_repair_phases_8616(
    self: AngrDecompilerSurface,
    func_addr: object,
    changed: cython.bint,
    flags: _ValidatedStructuringFlags8616,
) -> cython.bint:
    """Run the canonical-for/JCC/return-shape/void-tail-call repair spans."""
    with span("x86_16.structuring.canonical_for_loops", function=func_addr):
        flags.canonical_for = bool(
            recover_structuring_canonical_for_loops_8616(self.codegen)
        )
        changed = flags.canonical_for or changed
        annotate_current_span(changed=flags.canonical_for)
    with span("x86_16.structuring.hoisted_jcc_target_copy", function=func_addr):
        flags.hoisted_jcc_target_copy = bool(
            _repair_structuring_hoisted_jcc_target_copies_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.hoisted_jcc_target_copy or changed
        annotate_current_span(changed=flags.hoisted_jcc_target_copy)
    with span("x86_16.structuring.return_shape", function=func_addr):
        flags.return_shape = bool(
            _materialize_structuring_return_shape_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.return_shape or changed
        annotate_current_span(changed=flags.return_shape)
    with span("x86_16.structuring.void_tail_call_guard", function=func_addr):
        flags.void_tail_call_guard = bool(
            _materialize_structuring_void_tail_call_guard_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.void_tail_call_guard or changed
        annotate_current_span(changed=flags.void_tail_call_guard)
    return changed

def _validated_refresh_cleanup_phases_8616(
    self: AngrDecompilerSurface,
    func_addr: object,
    changed: cython.bint,
    flags: _ValidatedStructuringFlags8616,
) -> cython.bint:
    """Run condition refresh, pointer-memory, and shared-call cleanup spans."""
    with span("x86_16.structuring.condition_refresh", function=func_addr):
        condition_refresh_result = _refresh_structuring_condition_semantics_8616(
            self.project,
            self.codegen,
        )
        condition_refresh_changed = condition_refresh_result.changed
        flags.condition_broad_replay = bool(
            condition_refresh_result.requires_broad_lowering_replay
        )
        flags.restored_not_shift = bool(
            _restore_not_shift_conditions_structuring_8616(self.codegen)
        )
        changed = bool(condition_refresh_changed or flags.restored_not_shift) or changed
        annotate_current_span(
            changed=bool(condition_refresh_changed),
            not_shift_restored=flags.restored_not_shift,
        )
        record_ast_condition_trace_8616(self.project, self.codegen, stage="structured")
    with span("x86_16.structuring.pointer_memory_lowering", function=func_addr):
        flags.pointer_memory = bool(
            _apply_structuring_pointer_memory_idioms_8616(self.project, self.codegen)
        )
        changed = flags.pointer_memory or changed
        annotate_current_span(changed=flags.pointer_memory)
        if os.environ.get("INERTIA_DEBUG_POINTER_MEMORY_IDIOMS") == "1":
            try:
                pointer_text = str(self.codegen.cfunc.c_repr())
            except (AttributeError, TypeError):
                pointer_text = ""
            logging.getLogger(__name__).warning(
                "[pointer-memory-structuring-final] lines=%r",
                tuple(
                    line.strip()
                    for line in builtins.iter(pointer_text.splitlines())
                    if "[0]" in line or "SEG_U16" in line
                ),
            )
    with span("x86_16.structuring.shared_call_occurrences", function=func_addr):
        flags.shared_call = bool(
            finalize_shared_call_occurrences_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.shared_call or changed
        annotate_current_span(changed=flags.shared_call)
    return changed

@cython.ccall
def _regenerate_if_structuring_changed_8616(
    codegen: AngrCodegenSurface, func_addr: object, changed: cython.bint
) -> None:
    """Regenerate rendered text only when a pass mutated the structured AST."""
    if changed:
        with span("x86_16.structuring.regenerate_text", function=func_addr):
            regenerated = _regenerate_structuring_text_safely_8616(
                codegen,
                context="structuring:post-codegen-ast-mutation",
            )
            annotate_current_span(regenerated=bool(regenerated))


@cython.ccall
def _post_regen_narrow_lowering_replay_8616(
    post_codegen_lowering_replay_impact: StructuringLoweringReplayImpact8616,
    codegen: AngrCodegenSurface,
) -> cython.bint:
    """Run the narrower-than-full post-regeneration lowering replay arms."""
    if (
        post_codegen_lowering_replay_impact
        is StructuringLoweringReplayImpact8616.RETURN_LIVENESS_ONLY
    ):
        return bool(replay_return_liveness_lowering_8616(codegen).changed)
    return False


@cython.ccall
def _materialize_terminal_call_result_return_delta_8616(
    project: AngrProjectSurface, codegen: AngrCodegenSurface
) -> tuple[cython.bint, cython.bint]:
    """Materialize terminal call-result returns; return (flag, combined changed)."""
    terminal_call_return = bool(
        _materialize_structuring_terminal_call_result_return_8616(
            project,
            codegen,
        )
    )
    terminal_call_return_shape_changed = (
        _materialize_structuring_return_shape_8616(
            project,
            codegen,
        )
        if terminal_call_return
        else False
    )
    annotate_current_span(
        changed=terminal_call_return,
        return_shape_changed=bool(terminal_call_return_shape_changed),
    )
    return terminal_call_return, bool(
        terminal_call_return or terminal_call_return_shape_changed
    )


@cython.ccall
def _final_lowering_boundary_changed_8616(flags: _ValidatedStructuringFlags8616) -> cython.bint:
    """Return whether any final boundary flag requires the last lowering replay."""
    return bool(
        flags.terminal_call_return
        or flags.final_loop_break_jcc
        or flags.final_condition_broad_replay
        or flags.boolean_ite
    )


@cython.ccall
def _validated_terminal_mid_phases_8616(
    self: AngrDecompilerSurface,
    func_addr: object,
    changed: cython.bint,
    flags: _ValidatedStructuringFlags8616,
) -> cython.bint:
    """Canonicalize Boolean guards before their final condition refresh."""
    with span("x86_16.structuring.boolean_condition_ites", function=func_addr):
        boolean_ite_stats = normalize_boolean_condition_ites_8616(self.codegen)
        flags.boolean_ite = bool(boolean_ite_stats.changed)
        changed = flags.boolean_ite or changed
        annotate_current_span(
            raw_fact_count=boolean_ite_stats.raw_fact_count,
            classified_fact_count=boolean_ite_stats.classified_fact_count,
            materialized_count=boolean_ite_stats.materialized_count,
            failure_count=boolean_ite_stats.failure_count,
        )
    with span("x86_16.structuring.final_condition_refresh", function=func_addr):
        final_condition_result = _refresh_structuring_condition_semantics_8616(
            self.project,
            self.codegen,
        )
        final_condition_changed = final_condition_result.changed
        flags.final_condition_broad_replay = bool(
            final_condition_result.requires_broad_lowering_replay
        )
        changed = final_condition_changed or changed
        record_ast_condition_trace_8616(self.project, self.codegen, stage="structured-final")
    with span("x86_16.structuring.final_loop_break_jcc_closure", function=func_addr):
        flags.final_loop_break_jcc = bool(
            _materialize_structuring_unconsumed_loop_break_jcc_8616(
                self.project,
                self.codegen,
            )
        )
        changed = flags.final_loop_break_jcc or changed
        annotate_current_span(changed=flags.final_loop_break_jcc)
    return changed

@cython.ccall
def _validated_selector_phases_8616(
    self: AngrDecompilerSurface,
    func_addr: object,
    changed: cython.bint,
) -> cython.bint:
    """Run the final switch-exit and wide-stack predicate spans."""
    with span("x86_16.structuring.final_switch_loop_exit_return", function=func_addr):
        final_switch_exit_changed = _repair_structuring_switch_loop_exit_returns_8616(
            self.project,
            self.codegen,
        )
        changed = bool(final_switch_exit_changed) or changed
        annotate_current_span(changed=bool(final_switch_exit_changed))
    with span("x86_16.structuring.final_wide_stack_predicate", function=func_addr):
        final_wide_predicate_changed = _materialize_structuring_wide_stack_return_predicate_8616(
            self.project,
            self.codegen,
        )
        changed = bool(final_wide_predicate_changed) or changed
        annotate_current_span(changed=bool(final_wide_predicate_changed))
    return changed

@cython.ccall
def _validated_callsite_closure_phases_8616(
    self: AngrDecompilerSurface,
    func_addr: object,
    changed: cython.bint,
) -> cython.bint:
    """Run the identical-return-guard collapse and callsite closure spans."""
    with span("x86_16.structuring.identical_return_guards", function=func_addr):
        identical_return_guards = collapse_pure_identical_return_guards_8616(
            getattr(self.codegen.cfunc, "statements", None)
        )
        self.codegen._inertia_identical_return_guard_collapse_result_8616 = (
            identical_return_guards
        )
        changed = identical_return_guards.changed or changed
        widening_replay_changed = _run_structuring_widening_copy_propagation_8616(
            self.codegen
        )
        changed = bool(widening_replay_changed) or changed
        dead_carrier_changed = prune_unread_stack_lowered_register_carriers_8616(
            self.codegen
        )
        changed = bool(dead_carrier_changed) or changed
        late_flag_cleanup = (
            _structuring_conditions.prune_dead_flag_assignments_after_structuring_8616(
                self.project,
                self.codegen,
            )
        )
        changed = late_flag_cleanup.changed or changed
        # Widening replay, carrier pruning, and FLAGS cleanup can rebuild
        # raw AL/AH-style views after the earlier typed GP replay. Close
        # the same Lowering contract immediately before validation.
        final_gp_state_changed = (
            _replay_structuring_gp_state_after_late_cleanup_8616(self.codegen)
        )
        changed = bool(final_gp_state_changed) or changed
        annotate_current_span(
            raw_fact_count=identical_return_guards.stats.raw_fact_count,
            materialized_count=identical_return_guards.stats.materialized_count,
            failure_count=identical_return_guards.stats.failure_count,
            widening_changed=bool(widening_replay_changed),
            carrier_changed=bool(dead_carrier_changed),
            flags_changed=late_flag_cleanup.changed,
            gp_state_changed=bool(final_gp_state_changed),
        )
    with span("x86_16.structuring.final_callsite_closure", function=func_addr):
        final_callsite_changed = _close_final_structuring_callsites_8616(
            self.project,
            self.codegen,
        )
        changed = bool(final_callsite_changed) or changed
        annotate_current_span(changed=bool(final_callsite_changed))
    return changed

@cython.ccall
def _finalize_shared_call_ownership_8616(
    self: AngrDecompilerSurface, codegen: AngrCodegenSurface
) -> cython.bint:
    """Close shared-call ownership and rerun pointer-memory; return its delta."""
    final_shared_call_changed = finalize_shared_call_occurrences_8616(
        self.project,
        codegen,
    )
    annotate_current_span(changed=bool(final_shared_call_changed))
    if final_shared_call_changed:
        regenerated = _regenerate_structuring_text_safely_8616(
            codegen,
            context="structuring:shared-call-occurrence-normalization",
        )
        annotate_current_span(regenerated=bool(regenerated))
    final_pointer_memory_changed = _apply_structuring_pointer_memory_idioms_8616(
        self.project, codegen
    )
    annotate_current_span(pointer_memory_changed=bool(final_pointer_memory_changed))
    return bool(final_pointer_memory_changed)

@cython.ccall
def _validated_decompile_function_8616(self: AngrDecompilerSurface) -> object:
    """Resolve the angr function for diagnostics, with a kb fallback."""
    addr: object
    function: object
    kb_functions: object
    function = getattr(self, "function", None) or getattr(self, "func", None)
    if function is None and getattr(getattr(self, "codegen", None), "cfunc", None) is not None:
        addr = getattr(self.codegen.cfunc, "addr", None)
        kb_functions = getattr(getattr(self, "project", None), "kb", None)
        kb_functions = getattr(kb_functions, "functions", None)
        if isinstance(addr, int) and kb_functions is not None:
            with contextlib.suppress(Exception):
                function = kb_functions.function(addr, create=False)
    return function

@cython.dataclasses.dataclass
class _StructuringValidationBaseline8616:
    """Tail-validation baseline captured before the structuring pass pipeline."""

    prime_changed: cython.bint
    before_fingerprint: object
    before_summary: X86_16TailValidationSummary
    before_collect_elapsed: cython.double


@cython.ccall
def _structuring_validation_baseline_8616(
    self: AngrDecompilerSurface,
    codegen: AngrCodegenSurface,
    func_addr: object,
    validation_mode: object,
) -> _StructuringValidationBaseline8616:
    """Prime validation semantics and capture the pre-structuring baseline."""
    with span("x86_16.structuring.validation_prime", function=func_addr):
        prime_changed = bool(_prime_structuring_validation_semantics_8616(self.project, codegen))
        annotate_current_span(changed=prime_changed)
        _ensure_structuring_typed_conditions_transferred_8616(self.project, codegen)
    with span("x86_16.structuring.validation.before_fingerprint", function=func_addr):
        before_fingerprint = fingerprint_x86_16_tail_validation_boundary(
            self.project, codegen, mode=validation_mode
        )
    before_collect_started = time.perf_counter()
    with span("x86_16.structuring.validation.before_summary", function=func_addr):
        before_summary = collect_x86_16_tail_validation_summary(
            self.project,
            codegen,
            mode=validation_mode,
            boundary_fingerprint=before_fingerprint,
        )
    return _StructuringValidationBaseline8616(
        prime_changed=prime_changed,
        before_fingerprint=before_fingerprint,
        before_summary=before_summary,
        before_collect_elapsed=time.perf_counter() - before_collect_started,
    )


@cython.ccall
def _validated_structuring_publish_8616(
    self: AngrDecompilerSurface,
    func_addr: object,
    validation_mode: object,
    baseline: _StructuringValidationBaseline8616,
    after_fingerprint: object,
    structuring_elapsed: cython.double,
    changed: cython.bint,
) -> None:
    """Collect the after snapshot, run final tail validation, and publish results."""
    function: object
    info: object
    codegen = self.codegen
    before_fingerprint = baseline.before_fingerprint
    before_summary = baseline.before_summary
    before_collect_elapsed = baseline.before_collect_elapsed
    after_collect_started = time.perf_counter()
    with span("x86_16.structuring.validation.after_summary", function=func_addr):
        after_summary = collect_x86_16_tail_validation_summary(
            self.project,
            codegen,
            mode=validation_mode,
            boundary_fingerprint=after_fingerprint,
        )
    after_collect_elapsed = time.perf_counter() - after_collect_started
    codegen._inertia_structuring_tail_validation_artifacts_8616 = {
        "mode": validation_mode,
        "before_fingerprint": before_fingerprint,
        "before_summary": before_summary,
        "after_fingerprint": after_fingerprint,
        "after_summary": after_summary,
    }
    function = _validated_decompile_function_8616(self)
    owner = getattr(function, "info", None) if function is not None else None
    validation_started = time.perf_counter()
    with span("x86_16.structuring.validation.compare", function=func_addr):
        validation = build_x86_16_tail_validation_cached_result(
            owner=owner if isinstance(owner, MutableMapping) else None,
            stage="structuring",
            mode=validation_mode,
            before_fingerprint=before_fingerprint,
            after_fingerprint=after_fingerprint,
            before_summary=before_summary,
            after_summary=after_summary,
            semantic_failure_scope=TailSemanticFailureScope8616.INTRODUCED,
        )
    validation_compare_elapsed = time.perf_counter() - validation_started
    validation_timings = {
        "collect_before_ms": round(before_collect_elapsed * 1000.0, 3),
        "collect_after_ms": round(after_collect_elapsed * 1000.0, 3),
        "compare_ms": round(validation_compare_elapsed * 1000.0, 3),
        "total_ms": round(
            (before_collect_elapsed + after_collect_elapsed + validation_compare_elapsed) * 1000.0, 3
        ),
    }
    validation["timings"] = validation_timings
    validation["verdict"] = build_x86_16_tail_validation_verdict("structuring", validation)
    log = logging.getLogger(__name__)
    if os.environ.get("INERTIA_DEBUG_CALL_MATERIALIZATION"):
        log.warning(
            "[structuring-tail-validation] function=%#x status=%r changed=%r "
            "cache_hit=%r delta=%r semantic_failures=%r",
            func_addr if isinstance(func_addr, int) else -1,
            validation.get("status"),
            validation.get("changed"),
            validation.get("cache_hit"),
            validation.get("delta"),
            validation.get("semantic_failures"),
        )
    if _try_accept_structuring_validation_delta_from_evidence_8616(
        self.project,
        codegen,
        validation,
        spec_name="final",
        before_summary=before_summary,
        after_summary=after_summary,
    ):
        log.warning(
            "structuring final validation delta accepted from consumed evidence function=%#x verdict=%s",
            getattr(getattr(codegen, "cfunc", None), "addr", -1) or -1,
            validation.get("verdict"),
        )
    final_validation_failed = not x86_16_tail_validation_result_preserves_behavior(validation)
    codegen._inertia_structuring_validation_failed = final_validation_failed
    codegen._inertia_structuring_validation_failure_pass = "final" if final_validation_failed else None
    codegen._inertia_structuring_validation_failure_error = (
        validation.get("summary_text") or f"tail-validation status={validation.get('status', 'unknown')}"
        if final_validation_failed
        else None
    )
    if function is not None:
        info = getattr(function, "info", None)
        if isinstance(info, MutableMapping):
            _populate_structuring_info_8616(
                self,
                info,
                structuring_elapsed,
                changed,
                tail_validation={
                    "timings": validation_timings,
                    "verdict": validation["verdict"],
                    "cache_hit": bool(validation.get("cache_hit", False)),
                },
            )
            persist_x86_16_tail_validation_snapshot(
                function_info=info,
                codegen=codegen,
                stage="structuring",
                validation=validation,
            )
    if not x86_16_tail_validation_result_preserves_behavior(validation):
        log.warning("%s", validation["verdict"])
    else:
        log.info("%s", validation["verdict"])
    self.project._inertia_decompiler_stage = "structuring_done"

@cython.ccall
def _publish_final_structuring_ast_8616(self: AngrDecompilerSurface) -> None:
    """Publish the final AST after every structuring and validation operation."""
    codegen: object
    from inertia.ir.function_readiness_contracts import FunctionLifecycleStage8616
    from inertia.pipeline.function_readiness import record_function_ast_stage_evidence_8616

    codegen = self.codegen
    if codegen is None or codegen.cfunc is None:
        return
    record_function_ast_stage_evidence_8616(
        self.project, codegen.cfunc.addr, FunctionLifecycleStage8616.STRUCTURING,
        codegen, producer="structuring_final_ast",
    )


@cython.ccall
def _decompile_structuring_8616(self: AngrDecompilerSurface) -> None:
    """Produce the final structured AST and publish its observed output version."""
    clinic: object
    func_addr: object
    structuring_elapsed = _run_angr_core_decompile_8616(self)
    if self.project.arch.name != "86_16" or self.codegen is None:
        return
    install_materialized_return_chain_integrity_guard_8616(self.codegen)
    clinic = getattr(self, "clinic", None)
    if clinic is not None:
        self.codegen._clinic = clinic
        from inertia.frontend.x86_16.clinic_scoped_control import (
            handoff_clinic_declared_entry_8616,
        )

        handoff_clinic_declared_entry_8616(clinic, self.codegen, self.project)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] STEP clinic-done wall=%.2f\n" % time.perf_counter())
    _bind_structuring_callsite_consumers_8616(self.codegen)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write("[pass] STEP bind-consumers-done wall=%.2f\n" % time.perf_counter())
    if not bool(getattr(self.project, "_inertia_tail_validation_enabled", True)):
        _decompile_structuring_unvalidated_8616(self, structuring_elapsed)
        _publish_final_structuring_ast_8616(self)
        return

    codegen = self.codegen
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    validation_mode = "live_out"
    baseline = _structuring_validation_baseline_8616(self, codegen, func_addr, validation_mode)
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _pt_file:
            _pt_file.write(
                "[pass] STEP baseline-done wall=%.2f before_collect=%.2fs\n"
                % (time.perf_counter(), baseline.before_collect_elapsed)
            )
    flags = _ValidatedStructuringFlags8616()
    changed, lowering_replay_impact = _validated_codegen_run_8616(
        self, func_addr, baseline.prime_changed
    )
    if operator.eq(lowering_replay_impact, StructuringLoweringReplayImpact8616.FULL_AST):
        with span("x86_16.structuring.direct_stack_materialization", function=func_addr):
            direct_stack_changed = _apply_structuring_direct_stack_materialization_8616(
                self.project,
                codegen,
            )
            changed |= bool(direct_stack_changed)
            annotate_current_span(changed=bool(direct_stack_changed))
        with span("x86_16.structuring.segment_global_after_direct_stack", function=func_addr):
            segment_global_changed = _prime_structuring_segment_global_semantics_8616(
                self.project,
                codegen,
            )
            changed |= bool(segment_global_changed)
            annotate_current_span(changed=bool(segment_global_changed))
    changed = _validated_guard_repair_phases_8616(self, func_addr, changed, flags)
    changed = _validated_jcc_repair_phases_8616(self, func_addr, changed, flags)
    changed = _validated_refresh_cleanup_phases_8616(self, func_addr, changed, flags)
    post_codegen_lowering_replay_impact = (
        structuring_lowering_replay_impact_after_changes_8616(
            lowering_replay_impact,
            return_liveness_changed=flags.return_shape,
            full_ast_changes=(
                flags.selector_return,
                flags.return_chains,
                flags.loop_exit_guard,
                flags.unresolved_exit_goto,
                flags.unconsumed_loop_break_jcc,
                flags.conditional_continue,
                flags.pretest_loop_guard,
                flags.canonical_for,
                flags.hoisted_jcc_target_copy,
                flags.void_tail_call_guard,
                flags.condition_broad_replay,
                flags.restored_not_shift,
                flags.pointer_memory,
                flags.shared_call,
            ),
        )
    )
    _regenerate_if_structuring_changed_8616(codegen, func_addr, changed)
    with span("x86_16.structuring.post_regeneration_lowering_replay", function=func_addr):
        post_regeneration_lowering_changed = (
            _replay_structuring_lowering_before_validation_8616(self.project, codegen)
            if post_codegen_lowering_replay_impact is StructuringLoweringReplayImpact8616.FULL_AST
            else _post_regen_narrow_lowering_replay_8616(
                post_codegen_lowering_replay_impact, codegen
            )
        )
        changed |= bool(post_regeneration_lowering_changed)
        annotate_current_span(
            changed=bool(post_regeneration_lowering_changed),
            replay_impact=post_codegen_lowering_replay_impact.name,
        )
    with span("x86_16.structuring.terminal_call_result_return", function=func_addr):
        flags.terminal_call_return, terminal_call_return_delta = (
            _materialize_terminal_call_result_return_delta_8616(self.project, codegen)
        )
        changed |= terminal_call_return_delta
    changed = _validated_terminal_mid_phases_8616(self, func_addr, changed, flags)
    with span("x86_16.structuring.final_lowering_replay", function=func_addr):
        final_lowering_changed = (
            _replay_structuring_lowering_before_validation_8616(self.project, self.codegen)
            if _final_lowering_boundary_changed_8616(flags)
            else False
        )
        changed |= bool(final_lowering_changed)
        annotate_current_span(changed=bool(final_lowering_changed))
    changed = _validated_selector_phases_8616(self, func_addr, changed)
    with span("x86_16.structuring.final_selector_return_projection", function=func_addr):
        final_selector_return_changed = _materialize_structuring_selector_return_branches_8616(
            self.project,
            codegen,
        )
        changed |= bool(final_selector_return_changed)
        annotate_current_span(changed=bool(final_selector_return_changed))
    changed = _validated_callsite_closure_phases_8616(self, func_addr, changed)
    with span("x86_16.structuring.final_shared_call_ownership", function=func_addr):
        changed |= _finalize_shared_call_ownership_8616(self, codegen)
    with span("x86_16.structuring.return_chain_integrity", function=func_addr):
        return_chain_integrity = require_materialized_return_chain_integrity_8616(
            codegen,
            context="structuring:final-ast",
        )
        annotate_current_span(verdict=return_chain_integrity.verdict.value)
    with span("x86_16.structuring.validation.after_fingerprint", function=func_addr):
        after_fingerprint = fingerprint_x86_16_tail_validation_boundary(
            self.project, codegen, mode=validation_mode
        )
    _validated_structuring_publish_8616(
        self,
        func_addr,
        validation_mode,
        baseline,
        after_fingerprint,
        structuring_elapsed,
        changed,
    )
    _publish_final_structuring_ast_8616(self)


@cython.dataclasses.dataclass
class _SsAliasCensus8616:
    """SS-space tallies from the module alias fact cache."""

    has_ss: cython.bint = False
    has_ss_stable: cython.bint = False
    has_ss_failure: cython.bint = False
    first_ss_failure_reason: object = None


@cython.ccall
def _ss_alias_census_8616(facts: object) -> _SsAliasCensus8616:
    """Census SS-space alias facts, skipping provisional SP-relative failures."""
    fact: object
    from inertia.alias.alias_model_impl import AliasFailure, AliasStorageFacts

    census = _SsAliasCensus8616()
    for fact in facts:
        if isinstance(fact, AliasFailure):
            if fact.space in {"ss", "SS"}:
                census.has_ss = True
                address = fact.address
                if isinstance(address, IRAddress) and operator.eq(address.status, AddressStatus.PROVISIONAL):
                    continue
                census.has_ss_failure = True
                if census.first_ss_failure_reason is None:
                    census.first_ss_failure_reason = fact.reason
        elif isinstance(fact, AliasStorageFacts) and fact.domain.space == "stack":
            census.has_ss = True
            census.has_ss_stable = True
    return census


@cython.ccall
def _assert_alias_complete_8616(codegen: AngrCodegenSurface) -> None:
    """Block structuring when SS stack alias facts are incomplete.

    AGENTS rule #1: SS:BP+offset → stack slot → variable, never guess.
    AGENTS rule #8: validation must be honest — unreviewed SS is not safe.

    Consults the module-level alias fact cache populated during VEX lifting
    (access._inertia_module_alias_fact_cache).  Returns without error when
    no SS accesses are present (e.g. pure register / DS-only functions).

    Raises PipelineHardError if any proven SS access lacks stable stack alias.
    """
    cfunc: object
    facts: object
    from inertia.frontend.x86_16.access import _inertia_module_alias_fact_cache
    from inertia.pipeline.errors import PipelineHardError

    cfunc = getattr(codegen, "cfunc", None)
    func_addr = getattr(cfunc, "addr", None) if cfunc is not None else None
    if not isinstance(func_addr, int):
        return

    facts = _inertia_module_alias_fact_cache.get(func_addr, None)
    if not isinstance(facts, list):
        return  # No facts recorded for this function — likely not yet lifted with typed IR.

    census = _ss_alias_census_8616(facts)
    if not census.has_ss:
        return  # No SS accesses — nothing to block.

    # Only block when SS accesses exist but NONE are successfully classified.
    # Provisional SP-relative AliasFailures (push/pop/ret) are expected and
    # should not prevent structuring when BP-relative stack accesses are resolved.
    if not census.has_ss_stable and census.has_ss_failure:
        raise PipelineHardError(
            f"structuring before stable stack alias: {census.first_ss_failure_reason}",
            layer="structuring",
        )


@cython.ccall
def _decompiler_wrapper_chain_contains_8616(root: object, wrapper_name: object) -> cython.bint:
    """Return whether an angr decompiler wrapper is already in the call chain."""
    current: object
    seen: set[cython.longlong] = set()
    current = root
    while callable(current) and id(current) not in seen:
        seen.add(id(current))
        if operator.eq(getattr(current, "__name__", ""), wrapper_name):
            return True
        current = getattr(current, "_orig_decompiler_decompile", None)
    return False


@cython.ccall
def apply_x86_16_decompiler_structuring() -> None:
    """Install the 16-bit structuring wrapper around angr's decompiler."""
    postprocess_original: object
    current = Decompiler._decompile
    if _decompiler_wrapper_chain_contains_8616(current, "_decompile_structuring_8616"):
        return
    if getattr(current, "__name__", "") == "_decompile_8616":
        postprocess_original = getattr(current, "_orig_decompiler_decompile", None)
        cast(Any, _decompile_structuring_8616)._orig_decompiler_decompile = postprocess_original or current
        cast(Any, current)._orig_decompiler_decompile = _decompile_structuring_8616
        return
    cast(Any, _decompile_structuring_8616)._orig_decompiler_decompile = current
    Decompiler._decompile = _decompile_structuring_8616
