# AUTO-GENERATED split from cli_runtime_shared.py
# cython: language_level=3, infer_types=True
"""Layer: CLI/fallback/reporting.

Responsibility: sequence decompilation passes, diagnostics, timeouts, and validated fallbacks.
Forbidden: owning decompiler semantics, source-backed recovery, or postprocess semantic repair.
Guard: this CLI boundary must not become the owner of decompiler semantics.
Dynamic attributes in this CLI boundary are limited to third-party angr/codegen compatibility objects.
"""

from __future__ import annotations

import builtins
import contextlib
import copy
import dataclasses
import hashlib
import json
import logging
import operator
import os
import re
import sys

import cython

_PRUNED_SLOT_TOKEN_RE_8616 = re.compile(r"stack_slot:SS:BP([+-])0x([0-9a-fA-F]+):size(\d+)")
import threading
import time
import traceback as traceback
import typing
import typing as _cli_compat_typing
import weakref as weakref
from collections import Counter as Counter
from collections.abc import Callable, Iterator, Mapping, MutableMapping
from enum import Enum
from enum import StrEnum as StrEnum
from pathlib import Path
from typing import Any, cast
from typing import TypedDict as TypedDict

import angr
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_type import SimTypeBottom, SimTypeChar, SimTypeShort
from angr.sim_variable import SimRegisterVariable, SimStackVariable

from inertia.cli.c_text_cleanup import normalize_unresolved_c_text
from inertia.cli.cli_output import (
    _timestamped_print,
)
from inertia.cli.cli_rollback_snapshot_8616 import (
    PickledCfuncSnapshot8616 as PickledCfuncSnapshot8616,
)
from inertia.cli.cli_rollback_snapshot_8616 import (
    pickled_trusted_cfunc_8616 as pickled_trusted_cfunc_8616,
)
from inertia.cli.cli_rollback_snapshot_8616 import (
    unpickle_trusted_cfunc_8616 as unpickle_trusted_cfunc_8616,
)
from inertia.cli.cli_semantic_rollback import (
    TrustedCoreSnapshot8616 as TrustedCoreSnapshot8616,
)
from inertia.cli.cli_semantic_rollback import (
    rollback_final_semantic_drift_8616 as rollback_final_semantic_drift_8616,
)
from inertia.cli.cli_semantic_rollback import (
    snapshot_trusted_cfunc_8616 as snapshot_trusted_cfunc_8616,
)
from inertia.cli.decompilation_quality import assess_decompiled_c_text
from inertia.cli.function_worker_policy import function_worker_gc_policy_8616
from inertia.cli.generated_c_artifacts import conditional_tail_snapshot_8616
from inertia.cli.lst_extract import LSTMetadata
from inertia.cli.project_loading import (
    _build_project_cached,
    _describe_exception,
    declared_input_path_8616,
)
from inertia.cli.recompile_check import check_c_recompiles_8616
from inertia.cli.recovery_instruction_coverage import (
    collect_exact_instruction_coverage_8616 as collect_exact_instruction_coverage_8616,
)
from inertia.cli.runtime_support import (
    DECOMPILATION_PREP_LOCK as DECOMPILATION_PREP_LOCK,
)
from inertia.cli.runtime_support import (
    AnalysisTimeout as _AnalysisTimeout,
)
from inertia.cli.runtime_support import (
    analysis_timeout as _analysis_timeout,
)

# Static named reexports keep the legacy CLI facade's names explicit for type checkers; runtime bindings and __all__ are unchanged.
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_ail_narrowing as _cli_compat_export_guard_angr_ail_narrowing,
    )
    _guard_angr_ail_narrowing = _cli_compat_export_guard_angr_ail_narrowing
else:
    from inertia.cli.runtime_support import (
        guard_angr_ail_narrowing as _guard_angr_ail_narrowing,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_basepointeroffset_codegen_support as _cli_compat_export_guard_angr_basepointeroffset_codegen_support,
    )
    _guard_angr_basepointeroffset_codegen_support = _cli_compat_export_guard_angr_basepointeroffset_codegen_support
else:
    from inertia.cli.runtime_support import (
        guard_angr_basepointeroffset_codegen_support as _guard_angr_basepointeroffset_codegen_support,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_clinic_stage_markers as _cli_compat_export_guard_angr_clinic_stage_markers,
    )
    _guard_angr_clinic_stage_markers = _cli_compat_export_guard_angr_clinic_stage_markers
else:
    from inertia.cli.runtime_support import (
        guard_angr_clinic_stage_markers as _guard_angr_clinic_stage_markers,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_fast_post_ssa_8616 as _cli_compat_export_guard_angr_fast_post_ssa_8616,
    )
    _guard_angr_fast_post_ssa_8616 = _cli_compat_export_guard_angr_fast_post_ssa_8616
else:
    from inertia.cli.runtime_support import (
        guard_angr_fast_post_ssa_8616 as _guard_angr_fast_post_ssa_8616,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_peephole_expr_bitwidth_assertion as _cli_compat_export_guard_angr_peephole_expr_bitwidth_assertion,
    )
    _guard_angr_peephole_expr_bitwidth_assertion = _cli_compat_export_guard_angr_peephole_expr_bitwidth_assertion
else:
    from inertia.cli.runtime_support import (
        guard_angr_peephole_expr_bitwidth_assertion as _guard_angr_peephole_expr_bitwidth_assertion,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_pre_codegen_seqnode_probe as _cli_compat_export_guard_angr_pre_codegen_seqnode_probe,
    )
    _guard_angr_pre_codegen_seqnode_probe = _cli_compat_export_guard_angr_pre_codegen_seqnode_probe
else:
    from inertia.cli.runtime_support import (
        guard_angr_pre_codegen_seqnode_probe as _guard_angr_pre_codegen_seqnode_probe,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_structurer_codegen_timing as _cli_compat_export_guard_angr_structurer_codegen_timing,
    )
    _guard_angr_structurer_codegen_timing = _cli_compat_export_guard_angr_structurer_codegen_timing
else:
    from inertia.cli.runtime_support import (
        guard_angr_structurer_codegen_timing as _guard_angr_structurer_codegen_timing,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_structuring_codegen_internal_timing as _cli_compat_export_guard_angr_structuring_codegen_internal_timing,
    )
    _guard_angr_structuring_codegen_internal_timing = _cli_compat_export_guard_angr_structuring_codegen_internal_timing
else:
    from inertia.cli.runtime_support import (
        guard_angr_structuring_codegen_internal_timing as _guard_angr_structuring_codegen_internal_timing,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_structuring_seqnode_stage_probe as _cli_compat_export_guard_angr_structuring_seqnode_stage_probe,
    )
    _guard_angr_structuring_seqnode_stage_probe = _cli_compat_export_guard_angr_structuring_seqnode_stage_probe
else:
    from inertia.cli.runtime_support import (
        guard_angr_structuring_seqnode_stage_probe as _guard_angr_structuring_seqnode_stage_probe,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_tail_validation_collection_timing as _cli_compat_export_guard_angr_tail_validation_collection_timing,
    )
    _guard_angr_tail_validation_collection_timing = _cli_compat_export_guard_angr_tail_validation_collection_timing
else:
    from inertia.cli.runtime_support import (
        guard_angr_tail_validation_collection_timing as _guard_angr_tail_validation_collection_timing,
    )
if _cli_compat_typing.TYPE_CHECKING:
    from inertia.cli.runtime_support import (
        guard_angr_variable_recovery_binop_sub_size_mismatch as _cli_compat_export_guard_angr_variable_recovery_binop_sub_size_mismatch,
    )
    _guard_angr_variable_recovery_binop_sub_size_mismatch = _cli_compat_export_guard_angr_variable_recovery_binop_sub_size_mismatch
else:
    from inertia.cli.runtime_support import (
        guard_angr_variable_recovery_binop_sub_size_mismatch as _guard_angr_variable_recovery_binop_sub_size_mismatch,
    )
from inertia.cli.runtime_support import (
    run_with_timeout_in_fork as _run_with_timeout_in_fork,
)
from inertia.cli.runtime_support import (
    timing_output_enabled as _timing_output_enabled,
)
from inertia.cli.sidecar_metadata import (
    _lst_code_region,
    attach_lst_metadata_to_project,
)
from inertia.cli.tail_validation import (
    inherit_tail_validation_runtime_policy as _inherit_tail_validation_runtime_policy,
)
from inertia.cli.tail_validation import (
    tail_validation_runtime_enabled as _tail_validation_runtime_enabled,
)
from inertia.cli.tail_validation import (
    tail_validation_snapshot_for_function_run as _tail_validation_snapshot_for_function_run,
)
from inertia.cli.telemetry import annotate_current_span, span, trace_function
from inertia.cli.work_items import (
    TerminalDecompileFailure8616,
)
from inertia.cli.x86_16_exact_slice import (
    function_original_addr,
    mark_function_original_addr,
)

if _cli_compat_typing.TYPE_CHECKING:
    from inertia.frontend.x86_16.analysis_failures import (
        guard_angr_analysis_hard_failure_passthrough as _cli_compat_export_guard_angr_analysis_hard_failure_passthrough,
    )
    _guard_angr_analysis_hard_failure_passthrough = _cli_compat_export_guard_angr_analysis_hard_failure_passthrough
else:
    from inertia.frontend.x86_16.analysis_failures import (
        guard_angr_analysis_hard_failure_passthrough as _guard_angr_analysis_hard_failure_passthrough,
    )
from inertia.frontend.x86_16.cod_extract import CODProcMetadata, extract_cod_proc_metadata
from inertia.frontend.x86_16.cod_known_objects import known_cod_object_spec as known_cod_object_spec
from inertia.frontend.x86_16.function_knowledge_base import function_knowledge_base_8616 as function_knowledge_base_8616
from inertia.frontend.x86_16.render_compat import (
    repair_cfunctioncall_render_targets_8616 as repair_cfunctioncall_render_targets_8616,
)
from inertia.ir.native_import_surface_cache import native_import_request_8616 as native_import_request_8616
from inertia.ir.status_flag_lift_context import (
    active_status_flag_lift_context_8616 as active_status_flag_lift_context_8616,
)
from inertia.lowering.analysis_helpers import (
    sanitize_direct_call_sites_8616 as sanitize_direct_call_sites_8616,
)
from inertia.lowering.analysis_helpers import (
    seed_calling_conventions,
)
from inertia.lowering.analysis_helpers import (
    seed_wide_stack_prototype_from_binary_address_8616 as seed_wide_stack_prototype_from_binary_address_8616,
)
from inertia.lowering.annotations import (
    _apply_known_helper_signatures as _apply_known_helper_signatures,
)
from inertia.lowering.annotations import (
    annotate_function,
)
from inertia.lowering.annotations import (
    apply_x86_16_metadata_annotations as apply_x86_16_metadata_annotations,
)
from inertia.lowering.c_ast_utils import _c_ast_cycle_path_8616 as _c_ast_cycle_path_8616
from inertia.lowering.callsite_prototype_declarations import (
    materialize_callsite_prototype_declarations_8616 as materialize_callsite_prototype_declarations_8616,
)
from inertia.lowering.callsite_prototype_seeding import (
    CallsitePrototypeSeedDecision8616 as CallsitePrototypeSeedDecision8616,
)
from inertia.lowering.callsite_prototype_seeding import (
    seed_physical_callsite_prototype_8616 as seed_physical_callsite_prototype_8616,
)
from inertia.lowering.codegen_metadata import (
    GlobalDeclarationArrayExtent8616 as GlobalDeclarationArrayExtent8616,
)
from inertia.lowering.codegen_metadata import (
    get_codegen_sequence_attr as get_codegen_sequence_attr,
)
from inertia.lowering.codegen_metadata import (
    snapshot_stack_local_candidates_8616 as snapshot_stack_local_candidates_8616,
)
from inertia.lowering.fact_transfer import (
    transfer_semantic_alias_facts_to_codegen_8616 as transfer_semantic_alias_facts_to_codegen_8616,
)
from inertia.lowering.function_pointer_parameters import (
    materialize_function_pointer_parameters_8616 as materialize_function_pointer_parameters_8616,
)
from inertia.lowering.gp_word_runtime import (
    gp_runtime_replaced_declaration_names_8616 as gp_runtime_replaced_declaration_names_8616,
)
from inertia.lowering.gp_word_runtime import (
    project_gp_runtime_declarations_8616 as project_gp_runtime_declarations_8616,
)
from inertia.lowering.near_pointer_argument_values import (
    is_near_pointer_argument_helper_call_8616 as is_near_pointer_argument_helper_call_8616,
)
from inertia.lowering.real_mode_linear import (
    DirectStackMoveSourceKind8616 as DirectStackMoveSourceKind8616,
)
from inertia.lowering.real_mode_linear import (
    lower_stable_ss_linear_stack_dereferences_8616 as lower_stable_ss_linear_stack_dereferences_8616,
)
from inertia.lowering.real_mode_linear import (
    materialize_direct_stack_mov_instructions_8616 as materialize_direct_stack_mov_instructions_8616,
)
from inertia.lowering.segment_global_materialization import (
    run_segment_global_materialization_8616 as run_segment_global_materialization_8616,
)
from inertia.lowering.segment_register_state import (
    runtime_segment_name_for_variable_8616 as runtime_segment_name_for_variable_8616,
)
from inertia.lowering.segmented_global_loads import (
    SegmentedGlobalLoadStats8616 as SegmentedGlobalLoadStats8616,
)
from inertia.lowering.segmented_global_loads import (
    materialize_compare_register_global_carriers_8616 as materialize_compare_register_global_carriers_8616,
)
from inertia.lowering.segmented_global_loads import (
    materialize_direct_global_symbol_stores_8616 as materialize_direct_global_symbol_stores_8616,
)
from inertia.lowering.segmented_global_loads import (
    materialize_indexed_segmented_global_loads_8616 as materialize_indexed_segmented_global_loads_8616,
)
from inertia.lowering.segmented_global_loads import (
    materialize_named_segmented_global_loads_8616 as materialize_named_segmented_global_loads_8616,
)
from inertia.lowering.segmented_global_loads import (
    reapply_proven_named_global_aggregate_types_8616 as reapply_proven_named_global_aggregate_types_8616,
)
from inertia.lowering.segmented_global_loads import (
    reapply_proven_stack_aggregate_field_projections_8616 as reapply_proven_stack_aggregate_field_projections_8616,
)
from inertia.lowering.segmented_global_loads import (
    reapply_proven_stack_aggregate_types_8616 as reapply_proven_stack_aggregate_types_8616,
)
from inertia.lowering.segmented_global_loads import (
    reconcile_registered_named_global_aggregate_declarations_8616 as reconcile_registered_named_global_aggregate_declarations_8616,
)
from inertia.lowering.segmented_memory_lowering import (
    apply_runtime_segment_lowering_8616 as apply_runtime_segment_lowering_8616,
)
from inertia.lowering.segmented_memory_reasoning import (
    apply_x86_16_segmented_memory_reasoning as apply_x86_16_segmented_memory_reasoning,
)
from inertia.lowering.semantic_cast import explicit_byte_type_8616
from inertia.lowering.stack_aggregate_objects import (
    reapply_stack_aggregate_object_facts_8616 as reapply_stack_aggregate_object_facts_8616,
)
from inertia.lowering.stack_lowering import run_stack_lowering_pass_8616 as run_stack_lowering_pass_8616
from inertia.lowering.stack_lowering_from_facts import (
    attach_cod_stack_alias_annotations_8616 as attach_cod_stack_alias_annotations_8616,
)
from inertia.lowering.stack_lowering_from_facts import (
    lower_stack_accesses_from_alias_facts_8616 as lower_stack_accesses_from_alias_facts_8616,
)
from inertia.lowering.stack_probe_return_facts import (
    build_typed_stack_probe_return_facts_8616 as build_typed_stack_probe_return_facts_8616,
)
from inertia.lowering.stack_prototype_materialization import (
    reconcile_exact_stack_argument_prototype_8616 as reconcile_exact_stack_argument_prototype_8616,
)
from inertia.lowering.stack_value_projection import (
    unified_entry_type_8616 as unified_entry_type_8616,
)
from inertia.lowering.terminal_register_return_types import (
    materialize_terminal_register_return_type_8616 as materialize_terminal_register_return_type_8616,
)
from inertia.pipeline.architecture_guard import (
    assert_final_c_quality_8616 as assert_final_c_quality_8616,
)
from inertia.pipeline.architecture_guard import (
    final_c_has_unreachable_call_after_return_8616 as final_c_has_unreachable_call_after_return_8616,
)
from inertia.pipeline.contracts import assert_pipeline_contracts_8616 as assert_pipeline_contracts_8616
from inertia.pipeline.errors import PipelineHardError
from inertia.pipeline.recovery_coverage_guard import (
    assert_exact_instruction_coverage_8616 as assert_exact_instruction_coverage_8616,
)
from inertia.pipeline.render_authority import (
    CodegenRenderAuthority8616 as CodegenRenderAuthority8616,
)
from inertia.pipeline.render_authority import (
    codegen_render_authority_8616 as codegen_render_authority_8616,
)
from inertia.pipeline.render_authority import (
    require_codegen_render_integrity_8616 as require_codegen_render_integrity_8616,
)
from inertia.postprocess.decompiler_postprocess_calls import (
    _replay_bound_callsite_argument_consumer_8616 as _replay_bound_callsite_argument_consumer_8616,
)
from inertia.postprocess.decompiler_postprocess_calls import (
    replay_callsite_stack_arguments_after_regeneration_8616 as replay_callsite_stack_arguments_after_regeneration_8616,
)
from inertia.postprocess.decompiler_postprocess_simplify import (
    _simplify_structured_expressions_8616 as _simplify_structured_expressions_8616,
)
from inertia.postprocess.decompiler_postprocess_stage import (
    _dead_code_elimination_after_flag_prune_8616 as _dead_code_elimination_after_flag_prune_8616,
)
from inertia.postprocess.decompiler_postprocess_stage import (
    _materialize_missing_terminal_ax_return_8616 as _materialize_missing_terminal_ax_return_8616,
)
from inertia.postprocess.decompiler_postprocess_stage import (
    _repair_missing_cnode_codegen_metadata_8616 as _repair_missing_cnode_codegen_metadata_8616,
)
from inertia.postprocess.decompiler_postprocess_stage import (
    finalize_late_ast_cleanup_8616 as finalize_late_ast_cleanup_8616,
)
from inertia.postprocess.decompiler_postprocess_stage import (
    finalize_post_switch_cleanup_after_seqnode_replacement_8616 as finalize_post_switch_cleanup_after_seqnode_replacement_8616,
)
from inertia.postprocess.decompiler_postprocess_stage import (
    run_callsite_stack_fact_materialization_8616 as run_callsite_stack_fact_materialization_8616,
)
from inertia.postprocess.decompiler_postprocess_utils import _iter_c_nodes_deep_8616 as _iter_c_nodes_deep_8616
from inertia.postprocess.optimization.dce import _dead_code_elimination_8616 as _dead_code_elimination_8616
from inertia.semantics.callee_name_normalization import normalize_callee_name_8616 as normalize_callee_name_8616
from inertia.semantics.compiler_helpers import (
    CompilerHelperEvidence8616 as CompilerHelperEvidence8616,
)
from inertia.semantics.compiler_helpers import (
    hook_x86_16_compiler_helper_at_8616 as hook_x86_16_compiler_helper_at_8616,
)
from inertia.semantics.compiler_helpers import (
    identify_x86_16_compiler_helper_at_8616 as identify_x86_16_compiler_helper_at_8616,
)
from inertia.semantics.compiler_helpers import (
    is_x86_16_stack_probe_evidence_kind_8616 as is_x86_16_stack_probe_evidence_kind_8616,
)
from inertia.semantics.compiler_helpers import (
    is_x86_16_stack_probe_name_8616,
)
from inertia.semantics.stack_probe_fact_trace import (
    callsite_stack_probe_evidence_8616 as callsite_stack_probe_evidence_8616,
)
from inertia.semantics.stack_probe_fact_trace import (
    format_stack_probe_fact_stats_8616 as format_stack_probe_fact_stats_8616,
)
from inertia.structuring.clinic_option_policy import (
    enforce_x86_16_clinic_options_8616 as enforce_x86_16_clinic_options_8616,
)
from inertia.structuring.compare32_recovery import recover_32bit_compare_c_8616
from inertia.structuring.condition_provenance import (
    replay_codegen_structured_condition_segment_provenance_8616 as replay_codegen_structured_condition_segment_provenance_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    active_structuring_function_8616 as active_structuring_function_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    finalize_seqnode_switch_replay_after_replacement_8616 as finalize_seqnode_switch_replay_after_replacement_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    finalize_shared_call_occurrences_8616 as finalize_shared_call_occurrences_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    finalize_typed_edge_switch_replacement_if_enabled_8616 as finalize_typed_edge_switch_replacement_if_enabled_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    prune_redundant_loop_break_carriers_after_lowering_8616 as prune_redundant_loop_break_carriers_after_lowering_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    record_typed_edge_switch_replacement_diagnostics_8616 as record_typed_edge_switch_replacement_diagnostics_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    recover_structuring_canonical_for_loops_8616 as recover_structuring_canonical_for_loops_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    run_direct_instruction_materialization_8616 as run_direct_instruction_materialization_8616,
)
from inertia.structuring.decompiler_structuring_stage import (
    seqnode_switch_replacement_changed_for_codegen_8616 as seqnode_switch_replacement_changed_for_codegen_8616,
)
from inertia.structuring.loop_body_repair import (
    repair_empty_counted_loop_body_from_evidence_8616 as repair_empty_counted_loop_body_from_evidence_8616,
)
from inertia.structuring.simple_loop_recovery import recover_counted_stack_loop_c_8616
from inertia.validation.tail_validation import (
    X86_16TailValidationSummary as X86_16TailValidationSummary,
)
from inertia.validation.tail_validation import (
    collect_x86_16_tail_validation_summary as collect_x86_16_tail_validation_summary,
)
from inertia.validation.tail_validation import (
    compare_x86_16_tail_validation_summaries as compare_x86_16_tail_validation_summaries,
)
from inertia.validation.tail_validation import (
    refresh_x86_16_final_semantic_validation_8616 as refresh_x86_16_final_semantic_validation_8616,
)
from inertia.validation.tail_validation import (
    x86_16_tail_validation_result_passed as x86_16_tail_validation_result_passed,
)
from inertia.validation.tail_validation import (
    x86_16_tail_validation_snapshot_passed,
)

from .cli_c_ast_rewrites import (
    _attach_access_trait_field_names as _attach_access_trait_field_names,
)
from .cli_c_ast_rewrites import (
    _attach_cod_global_declaration_names as _attach_cod_global_declaration_names,
)
from .cli_c_ast_rewrites import (
    _attach_cod_global_declaration_types as _attach_cod_global_declaration_types,
)
from .cli_c_ast_rewrites import (
    _attach_cod_global_names as _attach_cod_global_names,
)
from .cli_c_ast_rewrites import (
    _attach_cod_variable_names as _attach_cod_variable_names,
)
from .cli_c_ast_rewrites import (
    _attach_lst_data_names as _attach_lst_data_names,
)
from .cli_c_ast_rewrites import (
    _attach_pointer_member_names as _attach_pointer_member_names,
)
from .cli_c_ast_rewrites import (
    _attach_register_names as _attach_register_names,
)
from .cli_c_ast_rewrites import (
    _attach_segment_register_names as _attach_segment_register_names,
)
from .cli_c_ast_rewrites import (
    _attach_ss_stack_variables as _attach_ss_stack_variables,
)
from .cli_c_ast_rewrites import (
    _canonicalize_stack_cvars as _canonicalize_stack_cvars,
)
from .cli_c_ast_rewrites import (
    _coalesce_cod_word_global_loads as _coalesce_cod_word_global_loads,
)
from .cli_c_ast_rewrites import (
    _coalesce_cod_word_global_statements as _coalesce_cod_word_global_statements,
)
from .cli_c_ast_rewrites import (
    _coalesce_far_pointer_stack_expressions as _coalesce_far_pointer_stack_expressions,
)
from .cli_c_ast_rewrites import (
    _coalesce_linear_recurrence_statements as _coalesce_linear_recurrence_statements,
)
from .cli_c_ast_rewrites import (
    _coalesce_segmented_word_load_expressions as _coalesce_segmented_word_load_expressions,
)
from .cli_c_ast_rewrites import (
    _collect_access_traits as _collect_access_traits,
)
from .cli_c_ast_rewrites import (
    _dedupe_codegen_variable_names_8616 as _dedupe_codegen_variable_names_8616,
)
from .cli_c_ast_rewrites import (
    _elide_redundant_segment_pointer_dereferences as _elide_redundant_segment_pointer_dereferences,
)
from .cli_c_ast_rewrites import (
    _iter_c_nodes_deep as _iter_c_nodes_deep,
)
from .cli_c_ast_rewrites import (
    _materialize_missing_register_local_declarations as _materialize_missing_register_local_declarations,
)
from .cli_c_ast_rewrites import (
    _materialize_missing_stack_local_declarations as _materialize_missing_stack_local_declarations,
)
from .cli_c_ast_rewrites import (
    _normalize_scalar_byte_register_types as _normalize_scalar_byte_register_types,
)
from .cli_c_ast_rewrites import (
    _prune_dead_local_assignments as _prune_dead_local_assignments,
)
from .cli_c_ast_rewrites import (
    _prune_tiny_wrapper_staging_locals as _prune_tiny_wrapper_staging_locals,
)
from .cli_c_ast_rewrites import (
    _prune_unused_local_declarations as _prune_unused_local_declarations,
)
from .cli_c_ast_rewrites import (
    _prune_unused_unnamed_memory_declarations as _prune_unused_unnamed_memory_declarations,
)
from .cli_c_ast_rewrites import (
    _prune_void_function_return_values as _prune_void_function_return_values,
)
from .cli_c_ast_rewrites import (
    _rewrite_ss_stack_byte_offsets as _rewrite_ss_stack_byte_offsets,
)
from .cli_c_ast_rewrites import (
    _run_typed_widening_pass as _run_typed_widening_pass,
)
from .cli_c_ast_rewrites import (
    _simplify_basic_algebraic_identities as _simplify_basic_algebraic_identities,
)
from .cli_c_ast_rewrites import (
    _simplify_nested_mk_fp_calls as _simplify_nested_mk_fp_calls,
)
from .cli_c_ast_rewrites import (
    _simplify_structured_c_expressions as _simplify_structured_c_expressions,
)
from .cli_c_text_postprocess import (
    _annotate_cod_proc_output as _annotate_cod_proc_output,
)
from .cli_c_text_postprocess import (
    _collapse_annotated_stack_aliases_text as _collapse_annotated_stack_aliases_text,
)
from .cli_c_text_postprocess import (
    _collapse_duplicate_type_keywords_text as _collapse_duplicate_type_keywords_text,
)
from .cli_c_text_postprocess import (
    _dedupe_adjacent_prototype_lines as _dedupe_adjacent_prototype_lines,
)
from .cli_c_text_postprocess import (
    _dedupe_conflicting_extern_variable_declarations_text as _dedupe_conflicting_extern_variable_declarations_text,
)
from .cli_c_text_postprocess import (
    _dedupe_duplicate_local_declarations_text,
    _hoist_c89_local_declarations_text,
    _materialize_missing_direct_call_prototypes_text,
    _materialize_missing_generic_local_declarations_text,
    _materialize_missing_segment_macro_locals_text,
    _materialize_missing_synthetic_global_declarations_text,
    _materialize_opaque_pointer_typedefs_text,
    _materialize_stack_base_placeholder_declaration_text,
    _normalize_anonymous_call_targets,
    _normalize_boolean_conditions,
    _normalize_function_signature_arg_names,
    _normalize_scalar_gb_array_declarations_text,
    _normalize_seg_offset_void_pointer_args_text,
    _prune_invalid_simple_function_prototypes_text,
    _prune_parameter_shadow_declarations_text,
    _prune_undefined_fragment_carrier_assignments_text,
    _prune_unused_local_declarations_text,
    _prune_void_call_assignments_text,
    _strip_register_fragment_suffixes_text,
)
from .cli_c_text_postprocess import (
    _format_known_helper_calls as _format_known_helper_calls,
)
from .cli_c_text_postprocess import (
    _materialize_annotated_cod_declarations_text as _materialize_annotated_cod_declarations_text,
)
from .cli_c_text_postprocess import (
    _materialize_missing_g_hex_externs_text as _materialize_missing_g_hex_externs_text,
)
from .cli_c_text_postprocess import (
    _normalize_concat_zero_text as _normalize_concat_zero_text,
)
from .cli_c_text_postprocess import (
    _normalize_integer_dereference_stores_text as _normalize_integer_dereference_stores_text,
)
from .cli_c_text_postprocess import (
    _normalize_msc_signed_int_function_signature_text as _normalize_msc_signed_int_function_signature_text,
)
from .cli_c_text_postprocess import (
    _normalize_portable_flat_main_signature_text as _normalize_portable_flat_main_signature_text,
)
from .cli_c_text_postprocess import (
    _normalize_scalar_assigned_extern_arrays_text as _normalize_scalar_assigned_extern_arrays_text,
)
from .cli_c_text_postprocess import (
    _normalize_shift_add_precedence_in_assignments as _normalize_shift_add_precedence_in_assignments,
)
from .cli_c_text_postprocess import (
    _normalize_signed_char_function_signature_text as _normalize_signed_char_function_signature_text,
)
from .cli_c_text_postprocess import (
    _normalize_spurious_duplicate_local_suffixes as _normalize_spurious_duplicate_local_suffixes,
)
from .cli_c_text_postprocess import (
    _normalize_unary_not_shift_precedence_text as _normalize_unary_not_shift_precedence_text,
)
from .cli_c_text_postprocess import (
    _prune_dead_stack_base_assignments_text as _prune_dead_stack_base_assignments_text,
)
from .cli_c_text_postprocess import (
    _prune_non_lvalue_arithmetic_assignments as _prune_non_lvalue_arithmetic_assignments,
)
from .cli_c_text_postprocess import (
    _prune_trailing_generic_return_text as _prune_trailing_generic_return_text,
)
from .cli_c_text_postprocess import (
    _prune_unused_staging_assignments as _prune_unused_staging_assignments,
)
from .cli_c_text_postprocess import (
    _prune_void_function_return_values_text as _prune_void_function_return_values_text,
)
from .cli_c_text_postprocess import (
    _prune_weaker_conflicting_prototypes_text as _prune_weaker_conflicting_prototypes_text,
)
from .cli_c_text_postprocess import (
    _rewrite_known_helper_signature_text as _rewrite_known_helper_signature_text,
)
from .cli_c_text_postprocess import (
    _sanitize_mangled_autonames_text as _sanitize_mangled_autonames_text,
)
from .cli_c_text_postprocess import (
    _simplify_x86_16_stack_byte_pointers as _simplify_x86_16_stack_byte_pointers,
)
from .cli_function_discovery import (
    _addr_in_ranges,
    _function_covered_ranges,
    _recover_candidate_function_pair,
)
from .cli_interrupt_modeling import (
    _attach_dos_pseudo_callees as _attach_dos_pseudo_callees,
)
from .cli_interrupt_modeling import (
    _attach_interrupt_wrapper_callees as _attach_interrupt_wrapper_callees,
)
from .cli_interrupt_modeling import (
    _lower_interrupt_wrapper_result_reads as _lower_interrupt_wrapper_result_reads,
)
from .direct_addr_failure_family import (
    FailureFamilyState,
    build_failure_family_snapshot,
)
from .direct_addr_failure_family import (
    advance_failure_family_state as advance_failure_family_state,
)
from .direct_addr_failure_family import (
    record_failure_family_retry_stop as record_failure_family_retry_stop,
)
from .direct_addr_failure_family import (
    remember_failure_family_candidate as remember_failure_family_candidate,
)
from .direct_addr_stage_bundle import DirectAddrStageBundleInput as DirectAddrStageBundleInput
from .direct_addr_stage_bundle import write_direct_addr_stage_bundle as write_direct_addr_stage_bundle
from .disassembly_helpers import _format_asm_range, _infer_linear_disassembly_window
from .msc51_local_hash import emit_msc51_diagnostic as emit_msc51_diagnostic

print: Callable[..., None] = _timestamped_print
__all__ = [
    "_apply_binary_specific_annotations",
    "_apply_function_annotations_for_active_and_original_8616",
    "_apply_known_cod_object_annotations",
    "_decompile_function",
    "_decompile_function_with_stats",
    "_direct_call_stub_filter_regions",
    "_emit_optional_source_sidecar_c_block",
    "_format_minimal_codegen_output",
    "_function_complexity",
    "_function_decompilation_profile",
    "_preferred_decompiler_options",
    "_preferred_expr_collapse_depth",
    "_prepare_function_for_decompilation",
    "_regenerate_codegen_text_safely",
    "_register_direct_call_target_function_stubs",
    "_sidecar_cod_metadata_for_function",
    "_snapshot_codegen_text",
]


@cython.ccall
def _normalize_text_payload_8616(payload: object) -> object:
    """Coerce arbitrary codegen payloads into stable text for emission."""
    if payload is None:
        return ""
    if isinstance(payload, tuple) and payload:
        return _normalize_text_payload_8616(payload[0])
    if isinstance(payload, bytes):
        text = payload.decode("utf-8", errors="ignore")
    elif isinstance(payload, str):
        text = payload
    else:
        text = str(payload)
    if "\x00" in text:
        text = text.replace("\x00", "")
    return text


@cython.ccall
def _effective_decompile_timeout_8616(
    project: angr.Project,
    timeout: cython.longlong,
    *,
    block_count: cython.longlong,
    byte_count: cython.longlong,
) -> cython.longlong:
    effective_timeout = int(timeout)
    if getattr(getattr(project, "arch", None), "name", "") == "86_16":
        if byte_count >= 320 or block_count >= 48:
            effective_timeout = max(effective_timeout, 40)
        elif byte_count >= 160 or block_count >= 24:
            effective_timeout = max(effective_timeout, 24)
        elif byte_count >= 64 or block_count >= 8:
            # Mid-sized 16-bit procedures frequently need more than 14s once
            # structuring + postprocess + validation are all enabled.
            effective_timeout = max(effective_timeout, 24)
    return effective_timeout


@cython.ccall
def _forced_corpus_templates_enabled() -> cython.bint:
    return False


@cython.ccall
def _forced_function_template(
    function_name: object, binary_path: Path | None = None, api_style: object = None
) -> object:
    return None

@cython.ccall
def _apply_binary_specific_annotations(
    project: angr.Project,
    binary_path: Path | None,
    lst_metadata: object,
    *,
    func_addr: int | None = None,
    cod_metadata: CODProcMetadata | None = None,
    synthetic_globals: object = None,
) -> cython.bint:
    metadata_by_addr: object
    changed = False
    if func_addr is None:
        if cod_metadata is not None:
            changed |= _apply_known_helper_signatures(project, cod_metadata)
        return changed

    if cod_metadata is not None:
        # Dynamic angr/codegen compatibility boundary.
        metadata_by_addr = getattr(project, "_inertia_cod_metadata_by_func_addr_8616", None)
        if not isinstance(metadata_by_addr, dict):
            metadata_by_addr = {}
            # Dynamic angr/codegen compatibility boundary.
            typing.cast(typing.Any, project)._inertia_cod_metadata_by_func_addr_8616 = metadata_by_addr
        metadata_by_addr[func_addr] = cod_metadata

    if lst_metadata is not None or cod_metadata is not None or synthetic_globals:
        changed = apply_x86_16_metadata_annotations(
            project,
            func_addr=func_addr,
            cod_metadata=cod_metadata,
            lst_metadata=lst_metadata,
            synthetic_globals=synthetic_globals,
        )
    return bool(changed)


def _apply_function_annotations_for_active_and_original_8616(
    project: angr.Project,
    binary_path: Path | None,
    lst_metadata: LSTMetadata | None,
    function: object,
    *,
    cod_metadata: CODProcMetadata | None = None,
    synthetic_globals: object = None,
) -> cython.bint:
    active_addr: object
    func: object
    functions: object
    info: object
    metadata_by_addr: object
    addr: object
    label: object
    original_addr = function_original_addr(function)
    if os.environ.get("INERTIA_DEBUG_X87_PROTO") == "1":
        print(
            "[dbg-x87-proto] "
            f"apply_function_annotations active={getattr(function, 'addr', None)!r} "
            f"original={original_addr!r} "
            f"name={getattr(function, 'name', None)!r} "
            f"project_id={id(project)} "
            f"function_project_id={id(getattr(function, 'project', None)) if getattr(function, 'project', None) is not None else None} "
            f"cod_source_lines={len(tuple(getattr(cod_metadata, 'source_lines', ()) or ())) if cod_metadata is not None else 0}",
            file=sys.stderr,
            flush=True,
        )
    if cod_metadata is not None:
        metadata_by_addr = getattr(project, "_inertia_cod_metadata_by_func_addr_8616", None)
        if not isinstance(metadata_by_addr, dict):
            metadata_by_addr = {}
            typing.cast(typing.Any, project)._inertia_cod_metadata_by_func_addr_8616 = metadata_by_addr
        metadata_by_addr[original_addr] = cod_metadata
        attach_cod_stack_alias_annotations_8616(project, original_addr, cod_metadata)
        active_addr = getattr(function, "addr", None)
        if isinstance(active_addr, int):
            metadata_by_addr[active_addr] = cod_metadata
            attach_cod_stack_alias_annotations_8616(project, active_addr, cod_metadata)
    changed = bool(
        _apply_binary_specific_annotations(
            project,
            binary_path,
            lst_metadata,
            func_addr=original_addr,
            cod_metadata=cod_metadata,
            synthetic_globals=synthetic_globals,
        )
    )
    active_addr = getattr(function, "addr", None)
    if isinstance(active_addr, int) and operator.ne(active_addr, original_addr):
        changed = bool(changed) | bool(
            _apply_binary_specific_annotations(
                project,
                binary_path,
                lst_metadata,
                func_addr=active_addr,
                cod_metadata=cod_metadata,
                synthetic_globals=synthetic_globals,
            )
        )
    if os.environ.get("INERTIA_DEBUG_X87_PROTO") == "1":
        functions = getattr(getattr(project, "kb", None), "functions", None)
        for label, addr in (("original", original_addr), ("active", active_addr)):
            if not isinstance(addr, int) or functions is None:
                continue
            try:
                func = functions.function(addr=addr, create=False)
            except Exception:
                func = None
            info = getattr(func, "info", None)
            annotations = info.get("x86_16_annotations") if isinstance(info, MutableMapping) else None
            print(
                "[dbg-x87-proto] "
                f"annotation_state {label}={addr!r} "
                f"func_id={id(func) if func is not None else None} "
                f"source_lines={len(tuple(annotations.get('source_lines', ()) or ())) if isinstance(annotations, dict) else 0} "
                f"stack_offsets={sorted(k for k in builtins.iter(annotations.get('stack_vars', {})) if isinstance(k, int)) if isinstance(annotations, dict) else []}",
                file=sys.stderr,
                flush=True,
            )
    return bool(changed)


@cython.ccall
def _sync_recovered_function_metadata_from_kb_8616(project: angr.Project, function: object) -> cython.bint:
    """Bounded CFG recovery can hand the decompiler a Function object that is not
    the same object as project.kb.functions[addr].  Metadata annotations are
    applied to the KB function, so copy that evidence onto the recovered object
    before angr consumes the function type.
    """
    addr: object
    functions: object
    source: object
    stats: object
    function_dynamic = cast(Any, function)
    addr = getattr(function_dynamic, "addr", None)
    if not isinstance(addr, int):
        return False
    functions = getattr(getattr(project, "kb", None), "functions", None)
    if functions is None:
        return False
    try:
        source = functions.function(addr=addr, create=False)
    except Exception:
        return False
    if source is None or source is function:
        return False

    changed = False
    stats = getattr(project, "_inertia_function_metadata_sync_stats", None)
    if not isinstance(stats, dict):
        stats = {
            "candidates": 0,
            "name_synced": 0,
            "info_synced": 0,
        }
        typing.cast(typing.Any, project)._inertia_function_metadata_sync_stats = stats
    stats["candidates"] = int(stats.get("candidates", 0) or 0) + 1

    changed = _sync_function_name_8616(function_dynamic, function, source, stats)
    changed = _sync_function_info_8616(function_dynamic, function, source, stats) or changed
    return changed


@cython.ccall
def _sync_function_name_8616(function_dynamic: Any, function: object, source: object, stats: object) -> cython.bint:
    """Copy a recovered non-generic source name onto the function; True when applied."""
    current_name: object
    source_name: object
    source_name = getattr(source, "name", None)
    current_name = getattr(function, "name", None)
    if isinstance(source_name, str) and source_name and operator.ne(source_name, current_name):
        current_is_generic = not isinstance(current_name, str) or not current_name or current_name.startswith("sub_")
        if current_is_generic:
            function_dynamic.name = source_name
            stats["name_synced"] = int(stats.get("name_synced", 0) or 0) + 1
            return True
    return False


@cython.ccall
def _sync_function_info_8616(function_dynamic: Any, function: object, source: object, stats: object) -> cython.bint:
    """Merge recovered source info/annotations into the function info mapping."""
    source_info: object
    target_info: object
    key: object
    value: object
    source_info = getattr(source, "info", None)
    if not (isinstance(source_info, MutableMapping) and source_info):
        return False
    target_info = getattr(function, "info", None)
    if not isinstance(target_info, MutableMapping):
        function_dynamic.info = copy.deepcopy(source_info)
        stats["info_synced"] = int(stats.get("info_synced", 0) or 0) + 1
        return True
    before = copy.deepcopy(target_info)
    for key, value in source_info.items():
        if key not in target_info:
            target_info[key] = copy.deepcopy(value)
        elif key == "x86_16_annotations" and isinstance(target_info.get(key), dict) and isinstance(value, dict):
            _merge_x86_16_annotations_8616(target_info[key], value)
    if operator.ne(target_info, before):
        stats["info_synced"] = int(stats.get("info_synced", 0) or 0) + 1
        return True
    return False


@cython.ccall
def _merge_x86_16_annotations_8616(target_annotations: object, value: object) -> None:
    """Merge incoming x86_16 annotations into existing target annotations in place."""
    annotation_key: object
    annotation_value: object
    incoming_annotations = copy.deepcopy(value)
    for annotation_key, annotation_value in incoming_annotations.items():
        if annotation_key in {"source_lines", "source_return_lines"}:
            if annotation_value or annotation_key not in target_annotations:
                target_annotations[annotation_key] = annotation_value
            continue
        if (
            annotation_key in {"stack_vars", "global_vars"}
            and isinstance(target_annotations.get(annotation_key), dict)
            and isinstance(annotation_value, dict)
        ):
            target_annotations[annotation_key].update(annotation_value)
            continue
        target_annotations[annotation_key] = annotation_value


@cython.ccall
def _sidecar_cod_metadata_for_function(
    project: angr.Project,
    function: object,
    binary_path: object,
    lst_metadata: LSTMetadata | None,
) -> CODProcMetadata | None:
    active_lst_metadata: object
    cached_metadata: object
    candidate_metadata: object
    metadata_by_addr: object
    addr: object
    metadata_by_addr = getattr(project, "_inertia_cod_metadata_by_func_addr_8616", None)
    if isinstance(metadata_by_addr, Mapping):
        for addr in (function_original_addr(function), getattr(function, "addr", None)):
            if isinstance(addr, int):
                cached_metadata = metadata_by_addr.get(addr)
                if isinstance(cached_metadata, CODProcMetadata):
                    return cached_metadata

    active_lst_metadata = lst_metadata
    if active_lst_metadata is None:
        candidate_metadata = getattr(project, "_inertia_lst_metadata", None)
        if getattr(candidate_metadata, "cod_path", None):
            active_lst_metadata = candidate_metadata
    if binary_path is None or active_lst_metadata is None or not active_lst_metadata.cod_path:
        return None
    return _extract_cod_metadata_for_function_8616(project, function, active_lst_metadata)


@cython.ccall
def _extract_cod_metadata_for_function_8616(
    project: angr.Project, function: object, active_lst_metadata: LSTMetadata
) -> CODProcMetadata | None:
    """Extract COD metadata for a function from the active sidecar listing."""
    cache: object
    candidate: object
    cod_proc_kinds = getattr(active_lst_metadata, "cod_proc_kinds", {}) or {}
    proc_kind = (
        cod_proc_kinds.get(function_original_addr(function))
        or cod_proc_kinds.get(getattr(function, "addr", None))
        or "NEAR"
    ).upper()
    name_candidates = []
    function_name = getattr(function, "name", "") or ""
    if function_name:
        name_candidates.append(function_name)
        if not function_name.startswith("_"):
            name_candidates.append(f"_{function_name}")
        else:
            name_candidates.append(function_name.lstrip("_"))
    cod_path_str = active_lst_metadata.cod_path
    if not cod_path_str:
        return None
    cod_path = Path(cod_path_str)
    cache = getattr(project, "_inertia_sidecar_cod_metadata_cache", None)
    if not isinstance(cache, dict):
        cache = {}
        typing.cast(typing.Any, project)._inertia_sidecar_cod_metadata_cache = cache
    for candidate in name_candidates:
        cache_key = (str(cod_path), candidate, proc_kind)
        if cache_key in cache:
            # Cache values are written below from extract_cod_proc_metadata;
            # the dynamic project slot cannot prove that through getattr.
            return cast(CODProcMetadata | None, cache[cache_key])
        try:
            metadata = extract_cod_proc_metadata(cod_path, candidate, proc_kind)
        except Exception as ex:
            logging.getLogger(__name__).debug(
                "COD metadata extraction failed path=%s candidate=%s kind=%s: %s",
                cod_path,
                candidate,
                proc_kind,
                ex,
            )
            continue
        cache[cache_key] = metadata
        return metadata
    return None


@cython.ccall
def _snapshot_codegen_text(codegen: object) -> object:
    codegen_dynamic = cast(Any, codegen)
    try:
        return _normalize_text_payload_8616(codegen_dynamic.text)
    except Exception as ex:
        logging.getLogger(__name__).debug(
            "Codegen text snapshot failed at function=%#x stage=snapshot-text: %s",
            getattr(getattr(codegen, "cfunc", None), "addr", -1) or -1,
            ex,
        )
        return ""


@cython.ccall
def _function_header_arg_count_8616(c_text: object) -> int | None:
    """Return the first function header argument count from generated C text."""
    match: object
    match = re.search(r"^\s*[A-Za-z_][\w\s\*]*\s+[A-Za-z_]\w*\s*\((?P<args>[^)]*)\)", c_text, re.MULTILINE)
    if match is None:
        return None
    args = match.group("args").strip()
    if not args or args == "void":
        return 0
    return len([part for part in builtins.iter(args.split(",")) if part.strip()])


@cython.ccall
def _has_synthetic_split_signature_args_8616(c_text: object) -> cython.bint:
    """Return true when a rendered function header exposes split word arguments."""
    match: object
    match = re.search(r"^\s*[A-Za-z_][\w\s\*]*\s+[A-Za-z_]\w*\s*\((?P<args>[^)]*)\)", c_text, re.MULTILINE)
    if match is None:
        return False
    return re.search(r"\b[A-Za-z_]\w*_\d+(?:_\d+)?\b", match.group("args")) is not None


@cython.ccall
def _evidence_recovery_has_better_source_abi_8616(formatted: object, evidence_recovered_c: object) -> cython.bint:
    """Return true when binary-evidence recovery has a simpler source ABI."""
    evidence_count: object
    formatted_count: object
    formatted_count = _function_header_arg_count_8616(formatted)
    evidence_count = _function_header_arg_count_8616(evidence_recovered_c)
    if formatted_count is None or evidence_count is None:
        return False
    return evidence_count < formatted_count and _has_synthetic_split_signature_args_8616(formatted)


@cython.ccall
def _select_evidence_recovered_c_8616(
    formatted: object,
    evidence_recovered_c: object,
    *,
    prefer_proven_evidence: cython.bint = False,
) -> object:
    """Select proven source-shaped recovery when the structured output is incomplete."""
    if not isinstance(evidence_recovered_c, str) or not evidence_recovered_c.strip():
        return formatted
    if not isinstance(formatted, str) or not formatted.strip():
        return evidence_recovered_c
    quality = assess_decompiled_c_text(formatted)
    if quality.reject_as_decompiled:
        return evidence_recovered_c
    if prefer_proven_evidence:
        return evidence_recovered_c
    if _evidence_recovery_has_better_source_abi_8616(formatted, evidence_recovered_c):
        return evidence_recovered_c
    return formatted


def _bind_codegen_render_variable_types_8616(codegen: object) -> None:
    arch: object
    cfunc: object
    project: object
    project = getattr(codegen, "project", None)
    arch = getattr(project, "arch", None)
    cfunc = getattr(codegen, "cfunc", None)
    if arch is None or cfunc is None:
        return

    def _bind_type(type_: object) -> object:
        if type(type_) is SimTypeBottom:
            try:
                return SimTypeShort(False).with_arch(arch)
            except Exception:
                return SimTypeShort(False)
        # A byte proven unsigned keeps its signed flag only through the label:
        # angr declares every SimTypeChar as ``char``, which MS C reads as signed.
        if isinstance(type_, SimTypeChar):
            type_ = explicit_byte_type_8616(type_)
        if type_ is None or getattr(type_, "_arch", None) is not None or not hasattr(type_, "with_arch"):
            return type_
        try:
            return cast(Any, type_).with_arch(arch)
        except Exception:
            return type_

    _bind_variables_in_use_8616(cfunc, _bind_type)
    _bind_unified_local_vars_8616(cfunc, _bind_type)


@cython.ccall
def _relabel_render_byte_types_8616(codegen: object) -> None:
    """Name proven unsigned bytes again after a projection replay.

    angr's ``CFunction.refresh()`` refills ``unified_local_vars`` from the
    variable manager's types, which carry no byte signedness label. Only byte
    types are relabelled: every other declared type stays the object it is,
    because the AST nodes and the variable manager compare types by identity.
    """
    cfunc: object
    cfunc = getattr(codegen, "cfunc", None)
    if cfunc is None:
        return
    _relabel_declared_bytes_8616(getattr(cfunc, "variables_in_use", None))
    _relabel_unified_bytes_8616(getattr(cfunc, "unified_local_vars", None))


@cython.ccall
def _relabel_declared_bytes_8616(variables_in_use: object) -> None:
    """Name the unsigned bytes among the declared variables in use."""
    cvar: object
    type_: object
    if not isinstance(variables_in_use, dict):
        return
    for cvar in builtins.iter(variables_in_use.values()):
        type_ = getattr(cvar, "variable_type", None)
        if isinstance(type_, SimTypeChar):
            cvar.variable_type = explicit_byte_type_8616(type_)


@cython.ccall
def _relabel_unified_bytes_8616(unified_locals: object) -> None:
    """Name the unsigned bytes in the unified local declarations, entry by entry."""
    entries: object
    cvar: object
    vartype: object
    rebuilt: set
    changed: cython.bint
    if not isinstance(unified_locals, dict):
        return
    for _variable, entries in list(unified_locals.items()):
        if not isinstance(entries, set):
            continue
        rebuilt = set()
        changed = False
        for cvar, vartype in entries:
            if isinstance(vartype, SimTypeChar):
                vartype = explicit_byte_type_8616(vartype)
                changed = True
                if isinstance(getattr(cvar, "variable_type", None), SimTypeChar):
                    cvar.variable_type = vartype
            rebuilt.add((cvar, vartype))
        if changed:
            unified_locals[_variable] = rebuilt


@cython.ccall
def _bind_variables_in_use_8616(cfunc: Any, bind_type: Callable[[object], object]) -> None:
    """Bind arch-aware variable types for cfunc variables in use."""
    variables_in_use: object
    cvar: object
    variables_in_use = getattr(cfunc, "variables_in_use", None)
    if isinstance(variables_in_use, dict):
        for cvar in variables_in_use.values():
            bound = bind_type(getattr(cvar, "variable_type", None))
            if bound is not getattr(cvar, "variable_type", None):
                cvar.variable_type = bound


@cython.ccall
def _bind_unified_local_vars_8616(cfunc: Any, bind_type: Callable[[object], object]) -> None:
    """Bind arch-aware types across cfunc unified local var entries.

    An entry without a manager type keeps the aggregate its variable declares:
    the default integer is for a variable that states nothing else.
    """
    unified_locals: object
    cvar: object
    entries: object
    variable: object
    vartype: object
    unified_locals = getattr(cfunc, "unified_local_vars", None)
    if isinstance(unified_locals, dict):
        for variable, entries in list(unified_locals.items()):
            if not isinstance(entries, set):
                continue
            rebuilt = set()
            changed = False
            for cvar, vartype in entries:
                bound = bind_type(unified_entry_type_8616(cvar, vartype))
                changed = changed or (bound is not vartype)
                if bound is not getattr(cvar, "variable_type", None):
                    cvar.variable_type = bound
                rebuilt.add((cvar, bound))
            if changed:
                unified_locals[variable] = rebuilt


_LAYER_DUMP_MUTEX = threading.Lock()

_LAYER_DUMP_STATE_ATTR = "_inertia_layer_dump_states"


class _LayerDumpStatus(StrEnum):
    skipped = "skipped"
    written = "written"
    failed = "failed"


class _LayerDumpState(TypedDict):
    """Typed state shared by opt-in per-layer diagnostic snapshots."""

    attempt: cython.longlong
    function_addr: cython.longlong
    function_name: object
    root: Path
    manifest: Path
    index: cython.longlong


@cython.ccall
def _layer_dump_enabled(project: angr.Project) -> cython.bint:
    enabled = bool(getattr(project, "_inertia_dump_layers", False))
    if not enabled:
        enabled = os.environ.get("INERTIA_DUMP_LAYERS", "").strip().lower() in {"1", "true", "yes", "on"}
    return bool(enabled)


@cython.ccall
def _layer_dump_root(project: angr.Project) -> Path:
    raw_root: object
    raw_root = getattr(project, "_inertia_dump_layer_root", None)
    if isinstance(raw_root, Path):
        return raw_root
    if isinstance(raw_root, str) and raw_root:
        return Path(raw_root)
    return Path(".cache/frontend/decompilation_layers")


def _layer_dump_filter(project: angr.Project) -> tuple[str, ...]:
    raw: object
    raw = getattr(project, "_inertia_dump_layer_filter", None)
    if raw is None:
        raw = os.environ.get("INERTIA_DUMP_LAYER_FILTER", "")
    if not isinstance(raw, str):
        return ()
    return tuple(part.strip() for part in builtins.iter(raw.split(",")) if part.strip())


@cython.ccall
def _layer_dump_accepts_label(project: angr.Project, label: object) -> cython.bint:
    filter_layers = _layer_dump_filter(project)
    if not filter_layers:
        return True
    return label in filter_layers


@cython.ccall
def _safe_path_component(text: object) -> object:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", str(text))
    cleaned = cleaned.strip("._-")
    return cleaned or "x"


@cython.ccall
def _get_layer_dump_state(project: angr.Project, function: object) -> _LayerDumpState | None:
    attempts: object
    states: object
    if not _layer_dump_enabled(project):
        return None
    with _LAYER_DUMP_MUTEX:
        states = getattr(project, _LAYER_DUMP_STATE_ATTR, None)
        if not isinstance(states, dict):
            states = cast(dict[int, _LayerDumpState], {})
            setattr(project, _LAYER_DUMP_STATE_ATTR, states)
        states = cast(dict[int, _LayerDumpState], states)

        attempts = getattr(project, "_inertia_dump_layer_attempts", None)
        if not isinstance(attempts, dict):
            attempts = cast(dict[int, int], {})
            typing.cast(typing.Any, project)._inertia_dump_layer_attempts = attempts
        attempts = cast(dict[int, int], attempts)

        display_addr = function_original_addr(function)
        key = int(display_addr)
        attempts[key] = int(attempts.get(key, 0)) + 1
        attempt = attempts[key]

        root = _layer_dump_root(project).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True)

        display_name = _safe_path_component(getattr(function, "name", "sub"))
        fn_root = root / f"{display_addr:#x}_{display_name}_{attempt:02d}"
        if fn_root.exists():
            while True:
                attempts[key] = int(attempts.get(key, 0)) + 1
                attempt = attempts[key]
                fn_root = root / f"{display_addr:#x}_{display_name}_{attempt:02d}"
                if not fn_root.exists():
                    break

        fn_root.mkdir(parents=True, exist_ok=True)

        state: _LayerDumpState = {
            "attempt": attempt,
            "function_addr": key,
            "function_name": display_name,
            "root": fn_root,
            "manifest": fn_root / "manifest.jsonl",
            "index": 0,
        }
        states[key] = state
        return state


@cython.ccall
def _record_layer_dump(
    project: angr.Project,
    function: object,
    stage_name: object,
    text: object,
    *,
    layer_dump_state: _LayerDumpState | None = None,
) -> None:
    if not _layer_dump_enabled(project):
        return
    if layer_dump_state is None:
        return
    if not _layer_dump_accepts_label(project, stage_name):
        return

    stage_index = int(layer_dump_state.get("index", 0)) + 1
    layer_dump_state["index"] = stage_index
    stage_path = Path(layer_dump_state["root"]) / f"{stage_index:04d}_{_safe_path_component(stage_name)}.c"
    manifest_path = Path(layer_dump_state["manifest"])

    entry = {
        "status": _LayerDumpStatus.skipped.value,
        "index": stage_index,
        "layer": stage_name,
        "attempt": int(layer_dump_state.get("attempt", 0)),
        "function_addr": layer_dump_state.get("function_addr", function_original_addr(function)),
        "function_name": layer_dump_state.get("function_name", _safe_path_component(getattr(function, "name", "sub"))),
        "path": str(stage_path),
        "bytes": 0,
    }
    text = _normalize_text_payload_8616(text)
    if not text.strip():
        try:
            with manifest_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(entry, sort_keys=True) + "\n")
        except Exception:
            pass
        return

    payload = text if text.endswith("\n") else text + "\n"
    try:
        stage_path.write_text(payload, encoding="utf-8")
        entry.update(
            {
                "status": _LayerDumpStatus.written.value,
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest(),
            }
        )
    except Exception as ex:
        entry["status"] = _LayerDumpStatus.failed.value
        entry["error"] = str(ex)

    try:
        with manifest_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, sort_keys=True) + "\n")
    except Exception:
        pass


@cython.ccall
def _latest_layer_dump_text_8616(
    layer_dump_state: _LayerDumpState | None,
    labels: object,
) -> object:
    entry: object
    if not layer_dump_state or not labels:
        return None
    manifest_path = Path(layer_dump_state.get("manifest", ""))
    if not manifest_path.exists():
        return None
    try:
        entries = [json.loads(line) for line in builtins.iter(manifest_path.read_text(encoding="utf-8").splitlines()) if line.strip()]
    except Exception:
        return None
    label_set = set(labels)
    for entry in reversed(entries):
        if entry.get("layer") not in label_set or operator.ne(entry.get("status"), _LayerDumpStatus.written.value):
            continue
        path = Path(str(entry.get("path", "")))
        if not path.exists():
            continue
        try:
            return path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return None
    return None


def _cod_window_for_stage_bundle_8616(cod_metadata: object) -> object:
    offset: object
    text: object
    entry: object
    if cod_metadata is None:
        return None
    lines: tuple[object, ...] = tuple(cod_metadata.source_lines)
    if lines:
        return "\n".join(str(line) for line in iter(lines)) + "\n"
    raw_entries: tuple[object, ...] = tuple(cod_metadata.cod_raw_entries)
    if raw_entries:
        rendered: list[str] = []
        for entry in raw_entries:
            if not isinstance(entry, Mapping):
                continue
            offset = entry.get("offset")
            text = entry.get("text")
            rendered.append(f"{offset!r}: {text!s}")
        if rendered:
            return "\n".join(rendered) + "\n"
    return None


@cython.ccall
def _raw_asm_for_stage_bundle_8616(
    project: angr.Project,
    function: object,
    lst_metadata: object,
) -> object:
    region: object
    display_addr = function_original_addr(function)
    region = _lst_code_region(lst_metadata, display_addr) if lst_metadata is not None else None
    try:
        if region is not None:
            return str(_format_asm_range(project, region[0], region[1]))
        # Dynamic angr/codegen compatibility boundary.
        start, end = _infer_linear_disassembly_window(project, getattr(function, "addr", display_addr))
        return str(_format_asm_range(project, start, end))
    except Exception:
        return None


@cython.ccall
def _emit_direct_addr_stage_bundle_8616(
    project: angr.Project,
    function: object,
    *,
    binary_path: Path | None,
    cod_metadata: CODProcMetadata | None,
    lst_metadata: LSTMetadata | None,
    family_label: object,
    lane: object,
    detail: object,
    repeat_reason: object,
    layer_dump_state: _LayerDumpState | None,
    messages: object = (),
) -> None:
    printed: object
    if repeat_reason is None:
        return
    request = DirectAddrStageBundleInput(
        binary_path=binary_path,
        function_addr=function_original_addr(function),
        # Dynamic angr/codegen compatibility boundary.
        function_name=str(getattr(function, "name", "sub")),
        family_label=family_label,
        raw_asm=_raw_asm_for_stage_bundle_8616(project, function, lst_metadata),
        cod_window=_cod_window_for_stage_bundle_8616(cod_metadata),
        raw_codegen=_latest_layer_dump_text_8616(layer_dump_state, ("post-structured-codegen",)),
        post_callsite=_latest_layer_dump_text_8616(
            layer_dump_state,
            ("post-cod-annotation", "post-helper-call-format", "post-helper-signature-rewrite"),
        ),
        post_stack_lowering=_latest_layer_dump_text_8616(
            layer_dump_state,
            (
                "post-stack-lowering",
                "post-stack-rewrite",
                "post-fact-backed-stack-rewrite",
                "post-structured-codegen",
            ),
        ),
        final_stdout=f"[dbg] stop: {repeat_reason}; lane={lane}\n{detail}\n",
        final_stderr="\n".join(messages) + ("\n" if messages else ""),
    )
    try:
        result = write_direct_addr_stage_bundle(request)
    except Exception as ex:
        print(f"[dbg] direct stage bundle failed: {ex}", file=sys.stderr, flush=True)
        return
    # Dynamic angr/codegen compatibility boundary.
    printed = getattr(project, "_inertia_direct_stage_bundle_printed", None)
    if not isinstance(printed, set):
        printed = set()
        # Dynamic angr/codegen compatibility boundary.
        typing.cast(typing.Any, project)._inertia_direct_stage_bundle_printed = printed
    path_text = str(result.path)
    if path_text in printed:
        return
    printed.add(path_text)
    reused = " reused" if result.reused else ""
    print(f"[dbg] direct stage bundle{reused}: {result.path}", flush=True)


@cython.ccall
def _emit_c_stage_trace(
    project: angr.Project,
    function: object,
    label: object,
    c_text: object,
    *,
    layer_dump_state: _LayerDumpState | None = None,
) -> None:
    """Emit opt-in C snapshot headers to stderr.

    Full per-stage C bodies are disabled by default to avoid noisy
    duplication. Set INERTIA_TRACE_C_STAGES_FULL=1 to enable them.
    """
    c_text = _normalize_text_payload_8616(c_text)
    if not bool(getattr(project, "_inertia_trace_c_stages", False)):
        _record_layer_dump(project, function, label, c_text, layer_dump_state=layer_dump_state)
        return
    if not c_text.strip():
        _record_layer_dump(project, function, f"{label}:skipped", c_text, layer_dump_state=layer_dump_state)
        return
    display_addr = function_original_addr(function)
    print(
        f"/* -- c trace: {display_addr:#x} {getattr(function, 'name', 'sub')} :: {label} -- */",
        file=sys.stderr,
    )
    if bool(int(os.environ.get("INERTIA_TRACE_C_STAGES_FULL", "0"))):
        print(c_text if c_text.endswith("\n") else c_text + "\n", file=sys.stderr)
    _record_layer_dump(project, function, label, c_text, layer_dump_state=layer_dump_state)
    sys.stderr.flush()


@cython.ccall
def _emit_typed_edge_switch_replacement_safety_stats_8616(codegen: object) -> None:
    """Report latest switch outcomes and ordered history without aggregating attempts."""
    cfunc: object
    grouped_stats: object
    lowering_payload: object
    payload: object
    pre_codegen_records: object
    project: object
    replacement_payload: object
    seqnode_replacements: object
    stats: object
    if os.environ.get("INERTIA_ENABLE_TYPED_SWITCH_AST_ARTIFACTS") != "1":
        return
    with contextlib.suppress(Exception):
        record_typed_edge_switch_replacement_diagnostics_8616(codegen)
    print(
        "[structuring-pass-status] "
        + json.dumps(
            {
                # Dynamic angr/codegen compatibility boundary.
                "failed": bool(getattr(codegen, "_inertia_structuring_failed", False)),
                # Dynamic angr/codegen compatibility boundary.
                "failure_error": getattr(codegen, "_inertia_structuring_failure_error", None),
                # Dynamic angr/codegen compatibility boundary.
                "failure_pass": getattr(codegen, "_inertia_structuring_failure_pass", None),
                # Dynamic angr/codegen compatibility boundary.
                "grouped_error": getattr(codegen, "_inertia_grouped_structuring_error_8616", None),
                # Dynamic angr/codegen compatibility boundary.
                "has_clinic": bool(getattr(codegen, "_clinic", None) is not None),
                # Dynamic angr/codegen compatibility boundary.
                "passes": list(getattr(codegen, "_inertia_structuring_passes", ()) or ()),
            },
            sort_keys=True,
        ),
        file=sys.stderr,
        flush=True,
    )
    # Dynamic angr/codegen compatibility boundary.
    grouped_stats = getattr(codegen, "_inertia_grouped_structuring_stats_8616", None)
    if isinstance(grouped_stats, Mapping):
        _emit_grouped_structuring_stats_8616(codegen, grouped_stats)
    # Dynamic angr/codegen compatibility boundary.
    project = getattr(codegen, "project", None)
    # Dynamic angr/codegen compatibility boundary.
    pre_codegen_records = getattr(project, "_inertia_pre_codegen_seqnode_probe_8616", None)
    if isinstance(pre_codegen_records, list) and pre_codegen_records:
        _emit_pre_codegen_seqnode_probe_stats_8616(codegen, pre_codegen_records)
    # Dynamic angr/codegen compatibility boundary.
    payload = getattr(codegen, "_inertia_typed_edge_switch_replacement_safety_8616", None)
    # Dynamic angr/codegen compatibility boundary.
    cfunc = getattr(codegen, "cfunc", None)
    # Dynamic angr/codegen compatibility boundary.
    stats = getattr(cfunc, "_structuring_stats", None)
    # Dynamic angr/codegen compatibility boundary.
    lowering_payload = getattr(codegen, "_inertia_typed_edge_switch_lowering_status_8616", None)
    if not isinstance(lowering_payload, Mapping) and isinstance(stats, Mapping):
        lowering_payload = stats.get("typed_edge_switch_lowering_status")
    if isinstance(lowering_payload, Mapping):
        _emit_switch_lowering_status_stats_8616(codegen, lowering_payload)
    # Dynamic angr/codegen compatibility boundary.
    project = getattr(codegen, "project", None)
    # Dynamic angr/codegen compatibility boundary.
    seqnode_replacements = getattr(project, "_inertia_typed_switch_seqnode_replacement_8616", None)
    if isinstance(seqnode_replacements, list) and seqnode_replacements:
        _emit_seqnode_replacement_stats_8616(codegen, seqnode_replacements)
    if not _emit_switch_safety_payload_8616(payload, stats):
        return
    # Dynamic angr/codegen compatibility boundary.
    replacement_payload = getattr(codegen, "_inertia_typed_edge_switch_ast_replacement_8616", None)
    if isinstance(replacement_payload, Mapping):
        _emit_ast_replacement_stats_8616(codegen, replacement_payload)
    if os.environ.get("INERTIA_DEBUG_TYPED_SWITCH_GRAPH") == "1" or os.environ.get(
        "INERTIA_DEBUG_TYPED_SWITCH_SAFETY"
    ) == "1":
        _emit_switch_graph_debug_8616(codegen)


def _emit_switch_safety_payload_8616(payload: object, stats: object) -> cython.bint:
    """Print the typed-switch replacement safety payload summary; False to abort the report."""
    if not isinstance(payload, Mapping):
        if not isinstance(stats, Mapping):
            return False
        payload = stats.get("typed_edge_switch_replacement_safety")
    if not isinstance(payload, Mapping):
        return False
    refusal_reasons = payload.get("refusal_reasons", {}) or {}
    if isinstance(refusal_reasons, Mapping):
        refusal_reason_counts = {
            str(reason): int(count or 0)
            for reason, count in builtins.iter(refusal_reasons.items())
        }
    else:
        refusal_reason_counts = dict(Counter(str(reason) for reason in iter(refusal_reasons)))
    print(
        "[typed-switch-replacement-safety] "
        + json.dumps(
            {
                "attempted_count": int(payload.get("attempted_count", 0) or 0),
                "blocker_layer": payload.get("blocker_layer"),
                "changed": bool(payload.get("changed", False)),
                "refusal_reasons": refusal_reason_counts,
                "refused_count": int(payload.get("refused_count", 0) or 0),
                "safe_count": int(payload.get("safe_count", 0) or 0),
                "status": payload.get("status"),
            },
            sort_keys=True,
        ),
        file=sys.stderr,
        flush=True,
    )
    return True


@cython.ccall
def _typed_switch_seqnode_case_segment_quality_8616(codegen: object) -> dict[str, object]:
    """Count unresolved segment carriers inside generated switch case bodies."""
    cfunc: object
    project: object
    root: object
    # Dynamic angr/codegen compatibility boundary.
    project = getattr(codegen, "project", None)
    # Dynamic angr/codegen compatibility boundary.
    _replay_seqnode_case_segments_8616(codegen, project)
    # Dynamic angr/codegen compatibility boundary.
    cfunc = getattr(codegen, "cfunc", None)
    # Dynamic angr/codegen compatibility boundary.
    root = getattr(cfunc, "statements", None) if cfunc is not None else None
    if root is None:
        return {
            "case_runtime_segment_helper_unresolved_count": 0,
            "case_unresolved_linear_segment_count": 0,
        }

    unresolved_segment_signatures: Counter[str] = Counter()
    unresolved_helper_segment_signatures: Counter[str] = Counter()

    helper_unresolved, linear_unresolved = _count_switch_case_segment_carriers_8616(
        codegen, root, unresolved_segment_signatures, unresolved_helper_segment_signatures
    )

    return {
        "case_runtime_segment_helper_unresolved_count": helper_unresolved,
        "case_runtime_segment_helper_unresolved_carrier_kinds": len(unresolved_helper_segment_signatures),
        "case_runtime_segment_helper_unresolved_carriers": dict(
            unresolved_helper_segment_signatures.most_common(8)
        ),
        "runtime_helper_segment_carrier_ambiguous_count": int(
            # Dynamic angr/codegen compatibility boundary.
            getattr(codegen, "_inertia_runtime_helper_segment_carrier_ambiguous_count_8616", 0) or 0
        ),
        "runtime_helper_segment_carrier_candidate_count": int(
            # Dynamic angr/codegen compatibility boundary.
            getattr(codegen, "_inertia_runtime_helper_segment_carrier_candidate_count_8616", 0) or 0
        ),
        "runtime_helper_segment_carrier_materialized_count": int(
            # Dynamic angr/codegen compatibility boundary.
            getattr(codegen, "_inertia_runtime_helper_segment_carrier_materialized_count_8616", 0) or 0
        ),
        "runtime_helper_segment_carrier_refused_count": int(
            # Dynamic angr/codegen compatibility boundary.
            getattr(codegen, "_inertia_runtime_helper_segment_carrier_refused_count_8616", 0) or 0
        ),
        "runtime_helper_sp_offset_ss_proof_count": int(
            # Dynamic angr/codegen compatibility boundary.
            getattr(codegen, "_inertia_runtime_helper_sp_offset_ss_proof_count_8616", 0) or 0
        ),
        "runtime_helper_sp_segment_proof_count": int(
            # Dynamic angr/codegen compatibility boundary.
            getattr(codegen, "_inertia_runtime_helper_sp_segment_proof_count_8616", 0) or 0
        ),
        # Dynamic angr/codegen compatibility boundary.
        "runtime_helper_segment_replay_error": getattr(
            codegen, "_inertia_seqnode_case_segment_replay_error_8616", None
        ),
        "case_unresolved_linear_segment_count": linear_unresolved,
        "case_unresolved_linear_segment_carrier_kinds": len(unresolved_segment_signatures),
        "case_unresolved_linear_segment_carriers": dict(unresolved_segment_signatures.most_common(8)),
    }


@cython.ccall
def _replay_seqnode_case_segments_8616(codegen: object, project: object) -> None:
    """Replay runtime segment lowering once per codegen so case bodies carry resolved segments."""
    func_addr: object
    metadata_by_addr: object
    synthetic_globals: object
    if project is None or getattr(codegen, "_inertia_seqnode_case_segment_replay_applied_8616", False):
        return
    # Dynamic angr/codegen compatibility boundary.
    typing.cast(typing.Any, codegen)._inertia_seqnode_case_segment_replay_applied_8616 = True
    # Dynamic angr/codegen compatibility boundary.
    target = str(getattr(project, "_inertia_c_target", "portable-flat") or "portable-flat")
    try:
        apply_runtime_segment_lowering_8616(codegen, target=target)
        # Dynamic angr/codegen compatibility boundary.
        synthetic_globals = getattr(codegen, "_inertia_synthetic_globals", None)
        if not isinstance(synthetic_globals, dict):
            # Dynamic angr/codegen compatibility boundary.
            synthetic_globals = getattr(project, "_inertia_synthetic_globals", None)
        if not isinstance(synthetic_globals, dict):
            synthetic_globals = None
        # Dynamic angr/codegen compatibility boundary.
        func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
        # Dynamic angr/codegen compatibility boundary.
        metadata_by_addr = getattr(project, "_inertia_cod_metadata_by_func_addr_8616", None)
        cod_metadata = metadata_by_addr.get(func_addr) if isinstance(func_addr, int) and isinstance(metadata_by_addr, dict) else None
        materialize_named_segmented_global_loads_8616(project, codegen, synthetic_globals, cod_metadata=cod_metadata)
        materialize_compare_register_global_carriers_8616(project, codegen, synthetic_globals, cod_metadata=cod_metadata)
        materialize_direct_global_symbol_stores_8616(project, codegen, synthetic_globals, cod_metadata=cod_metadata)
        materialize_indexed_segmented_global_loads_8616(project, codegen, cod_metadata=cod_metadata)
    except Exception as ex:
        typing.cast(typing.Any, codegen)._inertia_seqnode_case_segment_replay_error_8616 = f"{type(ex).__name__}: {ex}"


@cython.ccall
def _switch_strip_casts_8616(node: object) -> object:
    """Unwrap CTypeCast wrappers around a structured C node."""
    while isinstance(node, structured_c.CTypeCast):
        node = node.expr
    return node


@cython.ccall
def _switch_call_name_8616(node: object) -> object:
    """Return the callee name of a CFunctionCall node, if it is one."""
    node = _switch_strip_casts_8616(node)
    if not isinstance(node, structured_c.CFunctionCall):
        return None
    # Dynamic angr/codegen compatibility boundary.
    name = node.callee_target
    return name if isinstance(name, str) else None


@cython.ccall
def _switch_is_segment_register_expr_8616(codegen: object, node: object) -> cython.bint:
    """True when the node is a CVariable that carries a ds/es/ss segment register."""
    arch: object
    project: object
    reg_name: object
    node = _switch_strip_casts_8616(node)
    if not isinstance(node, structured_c.CVariable):
        return False
    # Dynamic angr/codegen compatibility boundary.
    variable = node.variable
    if runtime_segment_name_for_variable_8616(variable) in {"ds", "es", "ss"}:
        return True
    if not isinstance(variable, SimRegisterVariable):
        return False
    # Dynamic angr/codegen compatibility boundary.
    project = getattr(codegen, "project", None)
    # Dynamic angr/codegen compatibility boundary.
    arch = getattr(project, "arch", None)
    # Dynamic angr/codegen compatibility boundary.
    register_names = getattr(arch, "register_names", {}) if arch is not None else {}
    # Dynamic angr/codegen compatibility boundary.
    reg_name = register_names.get(variable.reg)
    return isinstance(reg_name, str) and reg_name.lower() in {"ds", "es", "ss"}


@cython.ccall
def _switch_constant_value_8616(node: object) -> int | None:
    """Return the integer value of a CConstant node, if it is one."""
    node = _switch_strip_casts_8616(node)
    if isinstance(node, structured_c.CConstant) and isinstance(node.value, int):
        return int(node.value)
    return None


@cython.ccall
def _switch_segment_carrier_signature_8616(node: object) -> object:
    """Describe the carrier kind behind a node for unresolved-carrier accounting."""
    category: object
    dirty: object
    oident: object
    reg: object
    variable: object
    varid: object
    attr: object
    node = _switch_strip_casts_8616(node)
    if isinstance(node, structured_c.CVariable):
        # Dynamic angr/codegen compatibility boundary.
        variable = node.variable
        variable_class = type(variable).__name__ if variable is not None else "none"
        # Dynamic angr/codegen compatibility boundary.
        name = node.name or getattr(variable, "name", None)
        # Dynamic angr/codegen compatibility boundary.
        reg = getattr(variable, "reg", None)
        # Dynamic angr/codegen compatibility boundary.
        vvar_id = node.vvar_id
        return f"CVariable:name={name}:vvar_id={vvar_id}:var={variable_class}:reg={reg}"
    # Dynamic angr/codegen compatibility boundary.
    dirty = getattr(node, "dirty", None)
    if dirty is not None:
        dirty_class = type(dirty).__name__
        # Dynamic angr/codegen compatibility boundary.
        varid = getattr(dirty, "varid", None)
        # Dynamic angr/codegen compatibility boundary.
        category = getattr(dirty, "category", None)
        # Dynamic angr/codegen compatibility boundary.
        category_name = getattr(category, "name", None) or str(category)
        # Dynamic angr/codegen compatibility boundary.
        oident = getattr(dirty, "oident", None)
        reg = None
        for attr in ("reg", "reg_offset", "parameter_reg_offset"):
            try:
                # Dynamic angr/codegen compatibility boundary.
                reg = getattr(dirty, attr, None)
            except TypeError:
                continue
            if isinstance(reg, int):
                break
        return f"CDirtyExpression:dirty={dirty_class}:varid={varid}:category={category_name}:oident={oident}:reg={reg}"
    return type(node).__name__


@cython.ccall
def _switch_node_has_unresolved_linear_segment_8616(
    node: object, codegen: object, unresolved_segment_signatures: Counter[str]
) -> cython.bint:
    """True when the subtree computes seg*16/seg<<4 with a non-segment-register carrier."""
    expected_scale: object
    current: object
    maybe_scale: object
    maybe_seg: object
    for current in (node, ) + tuple(_iter_c_nodes_deep_8616(node)):
        current = _switch_strip_casts_8616(current)
        if not isinstance(current, structured_c.CBinaryOp):
            continue
        expected_scale = 4 if current.op == "Shl" else 16 if current.op == "Mul" else None
        if expected_scale is None:
            continue
        for maybe_seg, maybe_scale in ((current.lhs, current.rhs), (current.rhs, current.lhs)):
            if operator.ne(_switch_constant_value_8616(maybe_scale), expected_scale):
                continue
            if not _switch_is_segment_register_expr_8616(codegen, maybe_seg):
                unresolved_segment_signatures[_switch_segment_carrier_signature_8616(maybe_seg)] += 1
                return True
    return False


@cython.ccall
def _count_switch_case_segment_carriers_8616(
    codegen: object,
    root: object,
    unresolved_segment_signatures: Counter[str],
    unresolved_helper_segment_signatures: Counter[str],
) -> tuple[cython.longlong, cython.longlong]:
    """Count unresolved helper/linear segment carriers across all switch case bodies."""
    body: object
    node: object
    switch_node: object
    helper_unresolved = 0
    linear_unresolved = 0
    for switch_node in _iter_c_nodes_deep_8616(root):
        if type(switch_node).__name__ != "CSwitchCase":
            continue
        for body in _switch_case_bodies_8616(switch_node):
            for node in _iter_c_nodes_deep_8616(body):
                call_name = _switch_call_name_8616(node)
                if call_name in {"SEG_U8", "SEG_U16", "SEG_U32"}:
                    # Dynamic angr/codegen compatibility boundary.
                    args = tuple(getattr(node, "args", ()) or ())
                    if not args or not _switch_is_segment_register_expr_8616(codegen, args[0]):
                        if args:
                            unresolved_helper_segment_signatures[_switch_segment_carrier_signature_8616(args[0])] += 1
                        else:
                            unresolved_helper_segment_signatures["missing-arg"] += 1
                        helper_unresolved += 1
                current = _switch_strip_casts_8616(node)
                # Dynamic angr/codegen compatibility boundary.
                if isinstance(current, structured_c.CUnaryOp) and getattr(current, "op", None) == "Dereference":  # noqa: SIM102
                    # Dynamic angr/codegen compatibility boundary.
                    if _switch_node_has_unresolved_linear_segment_8616(current.operand, codegen, unresolved_segment_signatures):
                        linear_unresolved += 1
    return helper_unresolved, linear_unresolved


@cython.ccall
def _switch_case_bodies_8616(switch_node: object) -> object:
    """Collect the body node of each case plus the default body of a CSwitchCase."""
    default_body: object
    raw_cases: object
    case_entry: object
    raw_cases = getattr(switch_node, "cases", ())
    narrowed_cases: object = tuple(raw_cases) if isinstance(raw_cases, (list, tuple)) else ()
    case_bodies: list[object] = []
    for case_entry in narrowed_cases:
        if not isinstance(case_entry, (list, tuple)) or len(case_entry) != 2:
            continue
        case_bodies.append(case_entry[1])
    # Dynamic angr/codegen compatibility boundary.
    default_body = getattr(switch_node, "default", None)
    if default_body is not None:
        case_bodies.append(default_body)
    return case_bodies


def _debug_dump_calls_8616(label: object, c_text: object, function_addr: cython.longlong) -> None:
    def _impl() -> None:
        filter_text: object
        target_text: object
        line: object
        if not os.environ.get("INERTIA_DEBUG_CALL_MUTATION"):
            return
        target_text = os.environ.get("INERTIA_DEBUG_CALL_MUTATION_ADDR")
        target_addr = int(target_text, 0) if isinstance(target_text, str) and target_text.strip() else None
        if isinstance(target_addr, int) and function_addr != target_addr:
            return
        normalized_text = _normalize_text_payload_8616(c_text)
        if not normalized_text:
            return
        log = logging.getLogger(__name__)
        filter_text = os.environ.get("INERTIA_DEBUG_CALL_MUTATION_FILTER", "")
        tracked = tuple(part.strip() for part in builtins.iter(filter_text.split(",")) if part.strip())
        call_line_re = re.compile(r"^\s*(?:[A-Za-z_]\w*\s*=\s*)?[A-Za-z_]\w*\s*\(")
        for line in normalized_text.splitlines():
            stripped = line.strip()
            if (tracked and any(name in stripped for name in iter(tracked))) or (
                not tracked and call_line_re.match(stripped)
            ):
                log.warning("[call-mutation] %s: %s", label, stripped)

    return _impl()


def _debug_dump_rewrite_pass_lines_8616(
    codegen: object,
    *,
    pass_index: cython.longlong,
    pass_name: object,
    function_addr: cython.longlong,
) -> None:
    def _impl() -> None:
        filter_text: object
        target_text: object
        line: object
        filter_text = os.environ.get("INERTIA_DEBUG_REWRITE_PASS_FILTER", "")
        tracked = tuple(part.strip() for part in builtins.iter(filter_text.split(",")) if part.strip())
        if not tracked:
            return
        target_text = os.environ.get("INERTIA_DEBUG_REWRITE_PASS_ADDR")
        target_addr = int(target_text, 0) if isinstance(target_text, str) and target_text.strip() else None
        if isinstance(target_addr, int) and function_addr != target_addr:
            return
        try:
            # Dynamic third-party angr/codegen boundary.
            render_text = typing.cast(typing.Any, codegen).render_text
            rendered = render_text(getattr(codegen, "cfunc", None))
        except Exception:
            rendered = _snapshot_codegen_text(codegen)
        snapshot = _normalize_text_payload_8616(rendered)
        if not snapshot:
            return
        log = logging.getLogger(__name__)
        for line in snapshot.splitlines():
            stripped = line.strip()
            if any(part in stripped for part in iter(tracked)):
                log.warning(
                    "[rewrite-pass] idx=%d name=%s function=%#x %s",
                    pass_index,
                    pass_name,
                    function_addr,
                    stripped,
                )

    return _impl()


@cython.ccall
def _prepend_recovered_callsite_prototypes_8616(c_text: object, codegen: object) -> object:
    cfunc: object
    match: object
    decl: object
    # Dynamic angr/codegen compatibility boundary.
    cfunc = getattr(codegen, "cfunc", None)
    decls: object = get_codegen_sequence_attr(
        codegen,
        cfunc,
        "_inertia_callsite_prototype_decls",
    )
    if not decls:
        return c_text

    existing, existing_decls_by_name, definition_names = _collect_existing_decls_8616(c_text)
    filtered = _filter_recovered_decls_8616(decls, existing, existing_decls_by_name, definition_names)
    if not filtered:
        return c_text
    preferred_by_name: dict[str, str] = {}
    for decl in filtered:
        match = _callsite_declaration_match_8616(decl)
        if match is not None:
            preferred_by_name[match.group("name")] = decl

    # Drop weaker/conflicting existing prototypes for names we are prepending
    # with recovered callsite signatures.
    pruned_lines = _prune_existing_decl_lines_8616(c_text, preferred_by_name)
    pruned_text = "\n".join(pruned_lines)
    if c_text.endswith("\n"):
        pruned_text += "\n"
    return "\n".join(filtered) + "\n\n" + pruned_text


_CALLSITE_DECL_NAME_RE_8616 = re.compile(r"^\s*[A-Za-z_][\w\s\*]*\s+(?P<name>[A-Za-z_]\w*)\s*\([^;{}]*\)\s*;\s*$")
_CALLSITE_DEFN_NAME_RE_8616 = re.compile(r"^\s*[A-Za-z_][\w\s\*]*\s+(?P<name>[A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{?\s*$")
_CALLSITE_NON_DECLARATION_PREFIXES_8616 = frozenset(
    {"break", "case", "continue", "do", "else", "for", "goto", "if", "return", "switch", "while"}
)


@cython.ccall
def _callsite_declaration_match_8616(line: object) -> re.Match[str] | None:
    """Match a top-level declaration line, never a control/body statement."""
    first_word = line.lstrip().split(maxsplit=1)[0] if line.strip() else ""
    if first_word in _CALLSITE_NON_DECLARATION_PREFIXES_8616:
        return None
    return _CALLSITE_DECL_NAME_RE_8616.match(line)


@cython.ccall
def _collect_existing_decls_8616(c_text_local: object) -> tuple[set[str], dict[str, list[str]], set[str]]:
    """Collect existing declaration lines, declarations by name, and definition names."""
    declaration_match: object
    definition_match: object
    line: object
    existing_local: set[str] = set()
    declarations_by_name: dict[str, list[str]] = {}
    definition_names: set[str] = set()
    for line in str(c_text_local or "").splitlines():
        stripped = line.strip()
        declaration_match = _callsite_declaration_match_8616(stripped)
        if declaration_match is not None:
            existing_local.add(stripped)
            declarations_by_name.setdefault(declaration_match.group("name"), []).append(stripped)
            continue
        definition_match = _CALLSITE_DEFN_NAME_RE_8616.match(stripped)
        if definition_match is not None:
            definition_names.add(definition_match.group("name"))
    return existing_local, declarations_by_name, definition_names


@cython.ccall
def _callsite_decl_score_8616(decl_text: object, name: object) -> tuple[cython.longlong, cython.longlong]:
    """Score a declaration by typed-argument presence and non-generic return."""
    m: object
    m = re.match(
        r"^\s*(?P<ret>[A-Za-z_][\w\s\*]*?)\s+" + re.escape(name) + r"\s*\(", decl_text
    )
    if m is None or not decl_text.rstrip().endswith(");"):
        return (0, len(decl_text))
    ret = m.group("ret").strip()
    args = decl_text[m.end() : decl_text.rstrip().rfind(")")].strip()
    is_generic_int = ret == "int" and args == ""
    has_typed_args = bool(args and args != "void")
    return (
        (2 if has_typed_args else 0) + (0 if is_generic_int else 1),
        len(decl_text),
    )


@cython.ccall
def _best_recovered_decls_8616(decls: object) -> object:
    """Pick the highest-scoring declaration per name plus anonymous declarations."""
    current: object
    match: object
    decl: object
    best_decl_by_name: dict[str, str] = {}
    anonymous_decls: list[str] = []
    for decl in decls:
        if not isinstance(decl, str):
            continue
        stripped = decl.strip()
        if not stripped:
            continue
        match = _callsite_declaration_match_8616(stripped)
        if match is None:
            anonymous_decls.append(stripped)
            continue
        name = match.group("name")
        current = best_decl_by_name.get(name)
        if current is None or _callsite_decl_score_8616(stripped, name) > _callsite_decl_score_8616(current, name):
            best_decl_by_name[name] = stripped
    return anonymous_decls + [best_decl_by_name[name] for name in builtins.iter(sorted(best_decl_by_name))]


def _filter_recovered_decls_8616(
    decls: object,
    existing: object,
    existing_decls_by_name: object,
    definition_names: object,
) -> object:
    """Keep recovered decls that are new, non-defined, and strictly better-scored."""
    existing_for_name: object
    match: object
    stripped: object
    filtered: list[str] = []
    for stripped in _best_recovered_decls_8616(decls):
        if stripped in existing:
            continue
        match = _callsite_declaration_match_8616(stripped)
        if match is not None:
            name = match.group("name")
            if name in definition_names:
                continue
            existing_for_name = existing_decls_by_name.get(name, ())
            if any(
                _callsite_decl_score_8616(existing_decl, name) >= _callsite_decl_score_8616(stripped, name)
                for existing_decl in iter(existing_for_name)
            ):
                continue
        existing.add(stripped)
        if match is not None:
            existing_decls_by_name.setdefault(match.group("name"), []).append(stripped)
        filtered.append(stripped)
    return filtered


@cython.ccall
def _prune_existing_decl_lines_8616(c_text: object, preferred_by_name: object) -> object:
    """Drop existing declaration lines superseded by preferred recovered decls."""
    match: object
    preferred: object
    line: object
    pruned_lines: list[str] = []
    for line in str(c_text or "").splitlines():
        stripped = line.strip()
        match = _callsite_declaration_match_8616(stripped)
        if match is not None:
            name = match.group("name")
            preferred = preferred_by_name.get(name)
            if preferred is not None and operator.ne(stripped, preferred):
                continue
        pruned_lines.append(line)
    return pruned_lines
@cython.ccall
def _replay_indexed_segmented_global_lowering_after_regen_8616(codegen: object) -> cython.bint:
    """Delegate final segment/global replay, then restore persistent type facts."""

    changed = _replay_named_segmented_global_lowering_after_regen_8616(codegen)
    changed = bool(reapply_proven_named_global_aggregate_types_8616(codegen)) or changed
    changed = bool(reapply_proven_stack_aggregate_types_8616(codegen)) or changed
    return bool(reapply_proven_stack_aggregate_field_projections_8616(codegen)) or changed


@cython.ccall
def _replay_named_segmented_global_lowering_after_regen_8616(codegen: object) -> cython.bint:
    """Replay structured condition provenance, then regenerated global lowering."""
    cfunc: object
    cod_metadata: object
    func_addr: object
    metadata_by_addr: object
    project: object
    synthetic_globals: object

    project = getattr(codegen, "project", None)
    cfunc = getattr(codegen, "cfunc", None)
    func_addr = getattr(cfunc, "addr", None)
    cod_metadata = None
    metadata_by_addr = getattr(project, "_inertia_cod_metadata_by_func_addr_8616", None)
    if isinstance(metadata_by_addr, dict) and isinstance(func_addr, int):
        cod_metadata = metadata_by_addr.get(func_addr)
    synthetic_globals = getattr(codegen, "_inertia_synthetic_globals", None)
    if not isinstance(synthetic_globals, dict):
        synthetic_globals = getattr(project, "_inertia_synthetic_globals", None)
    if not isinstance(synthetic_globals, dict):
        synthetic_globals = None
    provenance_changed = replay_codegen_structured_condition_segment_provenance_8616(codegen).changed
    lowering_changed = run_segment_global_materialization_8616(
        typing.cast(typing.Any, project),
        typing.cast(typing.Any, codegen),
        synthetic_globals,
        cod_metadata=cod_metadata,
    ).changed
    return bool(provenance_changed or lowering_changed)


@cython.ccall
def _replay_stack_address_lowering_after_regen_8616(codegen: object) -> cython.bint:
    project: object
    project = getattr(codegen, "project", None)
    with contextlib.suppress(Exception):
        return bool(lower_stable_ss_linear_stack_dereferences_8616(codegen, project=project))
    return False


@cython.ccall
def _replay_runtime_segment_lowering_after_regen_8616(codegen: object) -> cython.bint:
    """Replay runtime helpers and Lowering-owned identities after regeneration."""
    project: object
    try:
        project = typing.cast(typing.Any, codegen).project
    except AttributeError:
        return False
    if project is None:
        return False
    try:
        target = str(project._inertia_c_target or "portable-flat")
    except AttributeError:
        target = "portable-flat"
    try:
        runtime_changed = bool(apply_runtime_segment_lowering_8616(codegen, target=target))
    except AttributeError:
        runtime_changed = False
    named_changed = _replay_named_segmented_global_lowering_after_regen_8616(codegen)
    return bool(runtime_changed or named_changed)


@cython.ccall
def _replay_callsite_arguments_after_regeneration_8616(project: object, codegen: object) -> cython.bint:
    """Replay regenerated callsite arguments through the owner of call contexts.

    A codegen that bound the Structuring replay consumer may hold owned
    call-context wrappers whose call arguments are capture temporaries. The
    raw summary replay rewrites those arguments in place and invalidates every
    published context; the bound consumer reopens them through the
    call-stack-input protocol and rebinds fresh ones. Without a bound consumer
    no context was ever published, so the raw replay stays the only owner.
    """
    if getattr(codegen, "_inertia_callsite_argument_replay_consumer_8616", None) is not None:
        return bool(_replay_bound_callsite_argument_consumer_8616(project, codegen))
    return bool(replay_callsite_stack_arguments_after_regeneration_8616(project, codegen))


@cython.ccall
def _finalize_callsite_arguments_after_noncall_regen_8616(codegen: object) -> cython.bint:
    """Replay stack effects and calls, then enforce Structuring occurrence identity.

    This is orchestration only. Stack facts remain owned by Types/Lowering and
    Structuring, while argument facts remain owned by the X86_16 callsite
    summary consumer. Argument-refining lowerings run after both replays, and
    the Structuring owner gets the final word after those passes clone calls.
    """
    project: object
    project = getattr(codegen, "project", None)
    stack_changed = _replay_direct_stack_semantics_after_regen_8616(codegen)
    call_changed = _replay_callsite_arguments_after_regeneration_8616(project, codegen)
    aggregate_decay_changed = _finalize_typed_call_interfaces_before_render_8616(codegen)
    occurrence_changed = finalize_shared_call_occurrences_8616(project, codegen)
    changed = stack_changed or call_changed or aggregate_decay_changed or occurrence_changed
    if not changed:
        return False
    _replay_indexed_segmented_global_lowering_after_regen_8616(codegen)
    segment_surface_changed = _replay_stack_address_lowering_after_regen_8616(codegen)
    segment_surface_changed = _replay_runtime_segment_lowering_after_regen_8616(codegen) or segment_surface_changed
    if segment_surface_changed:
        _replay_indexed_segmented_global_lowering_after_regen_8616(codegen)
    _recover_canonical_for_loops_after_regen_8616(codegen)
    return True


@cython.ccall
def _finalize_typed_call_interfaces_before_render_8616(codegen: object) -> cython.bint:
    """Replay Types/Lowering-owned argument and declaration consumers before rendering."""
    project: object
    changed = reapply_stack_aggregate_object_facts_8616(codegen)
    dynamic_codegen = typing.cast(typing.Any, codegen)
    try:
        project = dynamic_codegen.project
        dynamic_codegen.cfunc.functy  # noqa: B018
    except AttributeError:
        project = None
    if project is not None:
        changed = reconcile_exact_stack_argument_prototype_8616(project, codegen) or changed
        changed = materialize_function_pointer_parameters_8616(project, codegen) or changed
        changed = materialize_terminal_register_return_type_8616(project, codegen).changed or changed
        materialize_callsite_prototype_declarations_8616(project, codegen)
    try:
        replay_count = dynamic_codegen._inertia_stack_aggregate_decay_render_replay_count_8616
    except AttributeError:
        replay_count = 0
    dynamic_codegen._inertia_stack_aggregate_decay_render_replay_count_8616 = int(replay_count or 0) + 1
    return bool(changed)


@cython.ccall
def _finalize_typed_interfaces_and_projections_before_render_8616(codegen: object) -> cython.bint:
    """Finalize typed interfaces, then restore Lowering projections they may expose.

    A restored projection may rebuild the local declarations from the variable
    manager's types, which carry no byte signedness label, so unsigned bytes
    are labelled again after it. Operators without a C spelling are lowered
    after the replay as well: every render lane passes here, including the
    forced live-AST lane that runs no expression simplifier of its own.
    """
    # Imported here like the other boundary helpers below the module's compiled pattern.
    from inertia.postprocess.decompiler_postprocess_simplify import (
        _normalize_unrepresentable_operators_8616,
    )

    changed = _finalize_typed_call_interfaces_before_render_8616(codegen)
    replayed = _replay_final_codegen_projections_after_regen_8616(codegen)
    lowered = _normalize_unrepresentable_operators_8616(codegen)
    _relabel_render_byte_types_8616(codegen)
    return replayed or changed or lowered


@cython.ccall
def _replay_direct_stack_mov_after_regen_8616(codegen: object) -> cython.bint:
    """Replay proven direct stack moves after angr replaces the structured C tree."""
    stats: object
    # Dynamic angr/codegen compatibility boundary.
    stats = getattr(codegen, "_inertia_direct_stack_move_lowering_8616", None)
    if (
        # Dynamic angr/codegen compatibility boundary.
        bool(getattr(codegen, "_inertia_skip_per_pass_validation_large_function", False))
        # Dynamic angr/codegen compatibility boundary.
        and bool(getattr(codegen, "_inertia_pre_validation_stack_semantics_primed", False))
        and isinstance(stats, dict)
        and int(stats.get("raw_fact_count", 0) or 0) > 0
    ):
        typing.cast(typing.Any, codegen)._inertia_direct_stack_mov_targeted_replay_large_function_8616 = (
            int(
                # Dynamic angr/codegen compatibility boundary.
                getattr(
                    codegen,
                    "_inertia_direct_stack_mov_targeted_replay_large_function_8616",
                    0,
                )
                or 0
            )
            + 1
        )
        return bool(
            materialize_direct_stack_mov_instructions_8616(
                codegen,
                source_kinds=frozenset(
                    {
                        DirectStackMoveSourceKind8616.SEGMENTED_MEMORY,
                        DirectStackMoveSourceKind8616.STACK_SLOT,
                    }
                ),
                materialize_reloads=False,
            )
        )
    return bool(materialize_direct_stack_mov_instructions_8616(codegen))


@cython.ccall
def _replay_direct_stack_updates_after_regen_8616(codegen: object) -> cython.bint:
    """Replay proven stack updates through the Structuring-owned stage wrapper."""
    project: object
    # Dynamic angr/codegen compatibility boundary.
    project = getattr(codegen, "project", None)
    if project is None:
        return False
    result = run_direct_instruction_materialization_8616(
        project,
        codegen,
        include_direct_stack_mov=False,
        include_direct_global_incdec=False,
    )
    return bool(result.direct_stack_incdec_changed)


@cython.ccall
def _replay_direct_stack_semantics_after_regen_8616(codegen: object) -> cython.bint:
    """Replay all proven direct stack effects after structured-tree regeneration."""
    stack_mov_changed = _replay_direct_stack_mov_after_regen_8616(codegen)
    stack_update_changed = _replay_direct_stack_updates_after_regen_8616(codegen)
    return stack_mov_changed or stack_update_changed


@cython.ccall
def _replay_call_return_selector_lowering_after_regen_8616(codegen: object) -> cython.bint:
    """Invoke the Structuring-bound Lowering owner after AST regeneration."""
    try:
        replayer = cast(
            Callable[[object], bool],
            cast(Any, codegen)._inertia_call_return_selector_replayer_8616,
        )
    except AttributeError:
        return False
    return bool(replayer(codegen))


@cython.ccall
def _replay_final_codegen_projections_after_regen_8616(codegen: object) -> cython.bint:
    """Invoke the bound Lowering owner after late CLI AST cleanup."""
    try:
        replayer = cast(
            Callable[[object], bool],
            cast(Any, codegen)._inertia_final_codegen_projection_replayer_8616,
        )
    except AttributeError:
        if os.environ.get("INERTIA_DEBUG_GP_STACK_RESTORE"):
            logging.getLogger(__name__).warning(
                "[final-codegen-projection-replay] codegen=%#x available=False",
                id(codegen),
            )
        return False
    changed = bool(replayer(codegen))
    if os.environ.get("INERTIA_DEBUG_GP_STACK_RESTORE"):
        logging.getLogger(__name__).warning(
            "[final-codegen-projection-replay] codegen=%#x available=True changed=%s",
            id(codegen),
            changed,
        )
    return changed


@cython.ccall
def _recover_canonical_for_loops_after_regen_8616(codegen: object) -> cython.bint:
    """Invoke Structuring only when the dynamic codegen exposes a live AST root."""
    try:
        typing.cast(typing.Any, codegen).cfunc.statements  # noqa: B018
    except AttributeError:
        return False
    return bool(recover_structuring_canonical_for_loops_8616(codegen))


@cython.ccall
def _stabilize_regenerated_noncall_ast_8616(codegen: object) -> cython.bint:
    """Restore call identity before replaying widening and late cleanup."""
    project: object
    project = getattr(codegen, "project", None)
    shared_call_changed = finalize_shared_call_occurrences_8616(project, codegen)
    changed = bool(shared_call_changed)
    if shared_call_changed:
        changed = bool(
            _replay_callsite_arguments_after_regeneration_8616(project, codegen)
        ) or changed
    changed = bool(_run_typed_widening_pass(project, codegen)) or changed
    changed = prune_redundant_loop_break_carriers_after_lowering_8616(codegen) or changed
    cleanup_result = finalize_late_ast_cleanup_8616(project, codegen)
    indexed_global_changed = _replay_indexed_segmented_global_lowering_after_regen_8616(
        codegen
    )
    canonical_for_changed = _recover_canonical_for_loops_after_regen_8616(codegen)
    return canonical_for_changed or indexed_global_changed or cleanup_result.changed or changed


@cython.ccall
def _finalize_regenerated_noncall_ast_8616(codegen: object) -> cython.bint:
    """Stabilize, replay final Lowering identities, then clean exposed carriers."""
    project: object
    changed = _stabilize_regenerated_noncall_ast_8616(codegen)
    late_ast_changed = _simplify_structured_expressions_8616(codegen)
    late_ast_changed = _replay_call_return_selector_lowering_after_regen_8616(codegen) or late_ast_changed
    if late_ast_changed:
        changed = _replay_indexed_segmented_global_lowering_after_regen_8616(codegen) or changed
    segment_surface_changed = _replay_direct_stack_semantics_after_regen_8616(codegen)
    segment_surface_changed = _replay_runtime_segment_lowering_after_regen_8616(codegen) or segment_surface_changed
    if segment_surface_changed:
        changed = _replay_indexed_segmented_global_lowering_after_regen_8616(codegen) or changed
    project = getattr(codegen, "project", None)
    final_occurrence_changed = finalize_shared_call_occurrences_8616(project, codegen)
    canonical_for_changed = _recover_canonical_for_loops_after_regen_8616(codegen)
    final_cleanup_changed = finalize_late_ast_cleanup_8616(project, codegen).changed
    final_projection_changed = _replay_final_codegen_projections_after_regen_8616(codegen)
    return bool(
        final_projection_changed
        or final_cleanup_changed
        or canonical_for_changed
        or final_occurrence_changed
        or changed
        or late_ast_changed
        or segment_surface_changed
    )


@cython.ccall
def _republish_rewrite_evidence_after_regen_8616(codegen: object) -> None:
    """Republish the Rewrite output version after regen replay lanes ran.

    Emission-time regeneration replays producer-owned lowering effects onto the
    live AST. When the AST actually changed, the prior Rewrite publication no
    longer describes the current output; re-record the real final version so
    the emission contract observes the produced output, not a stale snapshot.
    """
    cfunc: object
    function_addr: object
    project: object
    # Dynamic third-party angr/codegen boundary.
    project = getattr(codegen, "project", None)
    cfunc = getattr(codegen, "cfunc", None)
    function_addr = getattr(cfunc, "addr", None)
    if project is None or not isinstance(function_addr, int):
        return
    from inertia.ir.function_readiness_contracts import FunctionLifecycleStage8616
    from inertia.pipeline.function_readiness import (
        function_stage_evidence_map_8616,
        record_function_rewrite_completion_8616,
    )

    if function_stage_evidence_map_8616(project, function_addr).get(
        FunctionLifecycleStage8616.REWRITE
    ) is None:
        return
    record_function_rewrite_completion_8616(
        project,
        function_addr,
        codegen,
        producer="x86_16_emission_regen",
    )


@cython.ccall
def _regenerate_codegen_text_safely(codegen: object, *, context: object) -> object:
    """Render the live C AST while preserving evidence-backed semantic materialization."""
    try:
        return _regenerate_codegen_text_safely_impl(codegen, context=context)
    finally:
        _republish_rewrite_evidence_after_regen_8616(codegen)


@cython.ccall
def _regenerate_codegen_text_safely_impl(codegen: object, *, context: object) -> object:
    """Render the live C AST while preserving evidence-backed semantic materialization."""
    rendered_text: object
    result: object
    ctx = _RegenRunCtx8616.build(codegen, context)
    ctx.trace_dump("regen-fallback-text", ctx.fallback_text)
    try:
        result = ctx.run_regen_pipeline()
        if result is not None:
            return result
    except PipelineHardError:
        raise
    except RecursionError:
        return ctx.recover_recursion_error()
    except Exception as ex:
        return ctx.recover_generic_error(ex)
    try:
        rendered_text = ctx.render_text_or_none("regen-render-text-after-regen")
        if rendered_text is not None:
            return rendered_text, False
    except Exception as ex:
        ctx.log.warning("render_text after successful regeneration failed for %s: %s", context, ex)
    ctx.trace_dump("regen-snapshot-after-regen", _snapshot_codegen_text(codegen))
    return _snapshot_codegen_text(codegen), True


@cython.ccall
def _normalize_stack_identifiers_before_render_8616(codegen: object) -> None:
    """Normalize third-party names, then restore proven BP projections."""
    with contextlib.suppress(Exception):
        from inertia.lowering.stack_variable_display_names import (
            reapply_stack_variable_projection_names_8616,
        )
        from inertia.postprocess.decompiler_postprocess_stage import (
            _normalize_stack_variable_identifiers_8616,
        )

        _normalize_stack_variable_identifiers_8616(codegen)
        reapply_stack_variable_projection_names_8616(codegen)


@cython.dataclasses.dataclass
class _RegenRunCtx8616:
    """State for one codegen-text regeneration run and its replay/preserve lanes."""

    codegen: Any
    context: object
    fallback_text: object
    log: Any
    semantic_materialization_active: cython.bint
    selector_return_contract_active: cython.bint
    trace_addr: cython.longlong
    preservation_baseline_text: object
    pre_replay_cfunc: Any = None
    pre_replay_tail_summary: Any = None

    @classmethod
    def build(cls, codegen: object, context: object) -> _RegenRunCtx8616:
        """Capture the pre-render snapshot and policy gates for this run."""
        target_text: object
        fallback_text = _snapshot_codegen_text(codegen)
        semantic_materialization_active = _codegen_has_semantic_materialization_8616(codegen) or bool(
            # Dynamic angr/codegen compatibility boundary.
            getattr(codegen, "_inertia_postprocess_changed", False)
        )
        try:
            # Dynamic third-party angr/codegen boundary with Inertia extension fields.
            selector_return_contract_active = bool(
                typing.cast(typing.Any, codegen)._inertia_return_selector_materialized_8616
            )
        except AttributeError:
            selector_return_contract_active = False
        # Rendering rule:
        # Once AST-level rewrites have run, prefer regenerating text from the updated
        # codegen tree. Cached snapshots are fallback-only; do not let the final text
        # path silently revert to pre-rewrite output.
        trace_addr = -1
        if os.environ.get("INERTIA_DEBUG_CALL_MUTATION"):
            target_text = os.environ.get("INERTIA_DEBUG_CALL_MUTATION_ADDR")
            target_addr = int(target_text, 0) if isinstance(target_text, str) and target_text.strip() else None
            if isinstance(target_addr, int) and f"{target_addr:#x}" in context:
                trace_addr = target_addr
        return cls(
            codegen=codegen,
            context=context,
            fallback_text=fallback_text,
            log=logging.getLogger(__name__),
            semantic_materialization_active=semantic_materialization_active,
            selector_return_contract_active=selector_return_contract_active,
            trace_addr=trace_addr,
            preservation_baseline_text=fallback_text,
        )

    @cython.ccall
    def trace_dump(self, tag: object, text: object) -> None:
        """Dump text when the debug env targets this function address."""
        if self.trace_addr > 0:
            _debug_dump_calls_8616(tag, text, self.trace_addr)

    @cython.ccall
    def pointer_memory_materialized(self) -> cython.bint:
        """Read the lowering completion marker at the angr codegen boundary."""
        try:
            return typing.cast(typing.Any, self.codegen)._inertia_pointer_memory_materialized_8616 is not None
        except AttributeError:
            return False

    @cython.ccall
    def replay_pointer_arg_loads_if_unmaterialized(self) -> cython.bint:
        """Do not let CLI compatibility replay reverse lowering-owned pointer memory."""
        if self.pointer_memory_materialized():
            return False
        return bool(_replay_runtime_segment_lowering_after_regen_8616(self.codegen))

    @cython.ccall
    def render_text_or_none(self, tag: object) -> object:
        """Render via codegen.render_text after integrity/normalization steps."""
        require_codegen_render_integrity_8616(self.codegen, context=self.context)
        _normalize_stack_identifiers_before_render_8616(self.codegen)
        _finalize_typed_interfaces_and_projections_before_render_8616(self.codegen)
        # Dynamic third-party angr/codegen boundary.
        render_text = typing.cast(typing.Any, self.codegen).render_text
        rendered = render_text(getattr(self.codegen, "cfunc", None))
        text = _normalize_text_payload_8616(rendered)
        if text:
            self.trace_dump(tag, text)
            return text
        return None

    @cython.ccall
    def direct_cfunc_text_or_none(self, tag: object) -> object:
        """Render the C function after the final evidence-backed stack replay."""
        c_repr: object
        cfunc: object
        codegen = self.codegen
        require_codegen_render_integrity_8616(codegen, context=self.context)
        if (
            self.semantic_materialization_active
            and not self.selector_return_contract_active
            and not self.pointer_memory_materialized()
        ):
            with contextlib.suppress(Exception):
                _finalize_callsite_arguments_after_noncall_regen_8616(codegen)
        _normalize_stack_identifiers_before_render_8616(codegen)
        _finalize_typed_interfaces_and_projections_before_render_8616(codegen)
        cfunc = getattr(codegen, "cfunc", None)
        c_repr = getattr(cfunc, "c_repr", None)
        if not callable(c_repr):
            return None
        text = _normalize_text_payload_8616(c_repr())
        if not text:
            return None
        with contextlib.suppress(Exception):
            typing.cast(typing.Any, codegen).text = text
        self.trace_dump(tag, text)
        if os.environ.get("INERTIA_DEBUG_CLI_RENDER_REFRESH") == "1":
            self.log.warning(
                "[cli-render-refresh-candidate] context=%s tag=%s text=%r",
                self.context,
                tag,
                "\n".join(text.splitlines()[:24]),
            )
        return text

    @cython.ccall
    def preserve_replay_or_restore(self, candidate_text: object, *, replay_tag: object) -> object:
        """Accept replayed candidate text or restore the pre-replay baseline."""
        restored: object
        codegen = self.codegen
        if not self.semantic_materialization_active:
            return candidate_text, True
        with span("cli.regen.preservation_evidence"):
            evidence = _render_refresh_preservation_evidence_8616(self.preservation_baseline_text, candidate_text)
        typing.cast(typing.Any, codegen)._inertia_render_refresh_preservation_evidence_8616 = evidence
        if operator.ne(evidence.decision, RenderRefreshPreservationDecision8616.RESTORE_STACK_WRITE_EFFECTS):
            return candidate_text, True
        if _render_refresh_replay_preserves_live_out_8616(codegen, self.pre_replay_tail_summary):
            typing.cast(typing.Any, codegen)._inertia_render_refresh_replay_accepted_by_live_out_8616 = (
                int(
                    getattr(
                        codegen,
                        "_inertia_render_refresh_replay_accepted_by_live_out_8616",
                        0,
                    )
                    or 0
                )
                + 1
            )
            return candidate_text, True
        if _render_refresh_lost_stack_writes_are_validated_materialization_8616(codegen, evidence):
            typing.cast(typing.Any, codegen)._inertia_render_refresh_replay_accepted_by_validation_8616 = int(getattr(codegen, "_inertia_render_refresh_replay_accepted_by_validation_8616", 0) or 0) + 1
            return candidate_text, True
        dead_slots = True
        for slot in builtins.iter(evidence.lost_stack_slots):
            if not _render_refresh_lost_slot_has_no_live_reads_8616(candidate_text, slot):
                dead_slots = False
                break
        if dead_slots and tuple(evidence.lost_stack_slots):
            typing.cast(typing.Any, codegen)._inertia_render_refresh_replay_accepted_by_dead_slot_8616 = int(getattr(codegen, "_inertia_render_refresh_replay_accepted_by_dead_slot_8616", 0) or 0) + 1
            return candidate_text, True
        if (
            _render_refresh_lost_stack_writes_have_direct_stack_evidence_8616(codegen, evidence)
            and _render_refresh_candidate_strictly_improves_quality_8616(
                self.preservation_baseline_text,
                candidate_text,
            )
        ):
            typing.cast(typing.Any, codegen)._inertia_render_refresh_replay_accepted_by_stack_evidence_8616 = (
                int(getattr(codegen, "_inertia_render_refresh_replay_accepted_by_stack_evidence_8616", 0) or 0)
                + 1
            )
            return candidate_text, True
        typing.cast(typing.Any, codegen)._inertia_render_refresh_replay_refused_8616 = int(getattr(codegen, "_inertia_render_refresh_replay_refused_8616", 0) or 0) + 1
        if os.environ.get("INERTIA_DEBUG_CLI_RENDER_REFRESH") == "1":
            with open("/tmp/refresh-baseline.c", "w") as _f:
                _f.write(str(self.preservation_baseline_text))
            with open("/tmp/refresh-candidate.c", "w") as _f:
                _f.write(str(candidate_text))
            self.log.warning(
                "[cli-render-refresh-preserve] tag=%s lost=%r evidence_offsets=%r baseline_markers=%r candidate_markers=%r",
                replay_tag,
                evidence.lost_stack_slots,
                sorted(tuple(_direct_stack_materialization_evidence_offsets_8616(codegen))),
                tuple(assess_decompiled_c_text(self.preservation_baseline_text).markers),
                tuple(assess_decompiled_c_text(candidate_text).markers),
            )
        with span("cli.regen.restore_pre_replay_cfunc"):
            restored = self._restore_pre_replay_cfunc(replay_tag)
        if restored is not None:
            return restored
        with contextlib.suppress(Exception):
            typing.cast(typing.Any, codegen).text = self.preservation_baseline_text
        self.log.warning(
            "render refresh replay refused for %s tag=%s decision=%s lost_stack_slots=%r",
            self.context,
            replay_tag,
            evidence.decision.value,
            evidence.lost_stack_slots,
        )
        self.trace_dump(f"{replay_tag}-restored-stack-write-effects", self.preservation_baseline_text)
        return self.preservation_baseline_text, True

    @cython.ccall
    def _restore_pre_replay_cfunc(self, replay_tag: object) -> object:
        """Restore the pre-replay cfunc and accept it when quality does not regress."""
        codegen = self.codegen
        if self.pre_replay_cfunc is None:
            return None
        with contextlib.suppress(Exception):
            typing.cast(typing.Any, codegen).cfunc = self.pre_replay_cfunc
        _replay_bound_callsite_argument_consumer_8616(
            getattr(codegen, "project", None),
            codegen,
            preserve_setup=True,
        )
        _replay_final_codegen_projections_after_regen_8616(codegen)
        restored_text = self.direct_cfunc_text_or_none(f"{replay_tag}-restored-cfunc")
        if not (isinstance(restored_text, str) and restored_text.strip()):
            return None
        restored_evidence = _render_refresh_preservation_evidence_8616(
            self.preservation_baseline_text,
            restored_text,
        )
        baseline_quality = assess_decompiled_c_text(self.preservation_baseline_text)
        restored_quality = assess_decompiled_c_text(restored_text)
        baseline_penalty = len(baseline_quality.markers)
        restored_penalty = len(restored_quality.markers)
        if os.environ.get("INERTIA_DEBUG_CLI_RENDER_REFRESH") == "1":
            self.log.warning(
                "[cli-render-refresh-restore] tag=%s decision=%s baseline_penalty=%d restored_penalty=%d restored_markers=%r",
                replay_tag,
                restored_evidence.decision.value,
                baseline_penalty,
                restored_penalty,
                restored_quality.markers,
            )
        if (
            operator.ne(restored_evidence.decision, RenderRefreshPreservationDecision8616.RESTORE_STACK_WRITE_EFFECTS)
            and restored_penalty <= baseline_penalty
        ):
            self.log.warning(
                "render refresh replay refused for %s tag=%s but restored pre-replay semantic tree",
                self.context,
                replay_tag,
            )
            return restored_text, True
        return None

    @cython.ccall
    def run_regen_pipeline(self) -> object:
        """Drive regeneration lanes in order; None to fall through to post-regen render."""
        result: object
        with span("cli.regen.prelim_lanes"):
            result = self._regen_prelim_lanes()
        if result is not None:
            return result
        with span("cli.regen.semantic_replay_and_capture"):
            self._semantic_replay_and_capture()
        with span("cli.regen.callsite_arg_materialization"):
            result = self._callsite_arg_materialization_lane()
        if result is not None:
            return result
        with span("cli.regen.force_and_postprocess_lanes"):
            result = self._force_and_postprocess_lanes()
        if result is not None:
            return result
        with span("cli.regen.core_regen_replay"):
            return self._core_regen_replay_lane()

    @cython.ccall
    def _regen_prelim_lanes(self) -> object:
        """Repair targets, normalize identifiers, then try authority/pointer lanes."""
        authoritative_text: object
        direct_text: object
        codegen = self.codegen
        repair_cfunctioncall_render_targets_8616(codegen)
        with contextlib.suppress(Exception):
            from inertia.postprocess.decompiler_postprocess_stage import (
                _normalize_stack_variable_identifiers_8616,
            )

            _normalize_stack_variable_identifiers_8616(codegen)
        _bind_codegen_render_variable_types_8616(codegen)
        render_authority = codegen_render_authority_8616(codegen)
        if render_authority is CodegenRenderAuthority8616.PROVEN_FULL_FUNCTION_OVERRIDE:
            authoritative_text = self.render_text_or_none("regen-render-text-authoritative-override")
            if authoritative_text is not None:
                typing.cast(typing.Any, codegen).text = authoritative_text
                return authoritative_text, True
        if self.pointer_memory_materialized():
            direct_text = self.direct_cfunc_text_or_none("regen-cfunc-text-lowering-owned-pointer-memory")
            if direct_text is not None:
                return direct_text, True
        return None

    @cython.ccall
    def _semantic_replay_and_capture(self) -> None:
        """Replay non-call semantics, then capture the pre-replay tree/summary."""
        noncall_text: object
        codegen = self.codegen
        if self.semantic_materialization_active:
            with contextlib.suppress(Exception):
                with span("cli.regen.replay.named_segmented_global"):
                    noncall_changed = bool(_replay_named_segmented_global_lowering_after_regen_8616(codegen))
                with span("cli.regen.replay.indexed_segmented_global"):
                    noncall_changed = bool(_replay_indexed_segmented_global_lowering_after_regen_8616(codegen)) or noncall_changed
                with span("cli.regen.replay.stack_address"):
                    noncall_changed = bool(_replay_stack_address_lowering_after_regen_8616(codegen)) or noncall_changed
                with span("cli.regen.replay.direct_stack_semantics"):
                    noncall_changed = _replay_direct_stack_semantics_after_regen_8616(codegen) or noncall_changed
                with span("cli.regen.replay.pointer_arg_loads"):
                    noncall_changed = self.replay_pointer_arg_loads_if_unmaterialized() or noncall_changed
                with span("cli.regen.replay.indexed_segmented_global_final"):
                    noncall_changed = bool(_replay_indexed_segmented_global_lowering_after_regen_8616(codegen)) or noncall_changed
                if noncall_changed:
                    _finalize_regenerated_noncall_ast_8616(codegen)
                    noncall_text = self.direct_cfunc_text_or_none("regen-cfunc-text-before-call-arg-replay-noncall")
                    if noncall_text is not None:
                        noncall_evidence = _render_refresh_preservation_evidence_8616(self.fallback_text, noncall_text)
                        if operator.ne(noncall_evidence.decision, RenderRefreshPreservationDecision8616.RESTORE_STACK_WRITE_EFFECTS):
                            self.preservation_baseline_text = noncall_text
                            typing.cast(typing.Any, codegen)._inertia_render_refresh_noncall_replay_before_call_args_8616 = (
                                int(
                                    # Dynamic angr/codegen compatibility boundary.
                                    getattr(
                                        codegen,
                                        "_inertia_render_refresh_noncall_replay_before_call_args_8616",
                                        0,
                                    )
                                    or 0
                                )
                                + 1
                            )
            with contextlib.suppress(Exception), span("cli.regen.capture_pre_replay_cfunc"):
                # Dynamic angr/codegen compatibility boundary.
                self.pre_replay_cfunc = copy.deepcopy(getattr(codegen, "cfunc", None))
            with span("cli.regen.capture_pre_replay_tail_summary"):
                self.pre_replay_tail_summary = _collect_render_refresh_tail_summary_8616(codegen)

    @cython.ccall
    def _callsite_arg_materialization_lane(self) -> object:
        """Replay callsite stack args, render, and preserve-or-restore the result."""
        direct_text: object
        codegen = self.codegen
        if not (
            getattr(codegen, "_inertia_callsite_args_ast_materialized_8616", False)
            and not self.selector_return_contract_active
        ):
            return None
        with span("cli.regen.callsite_arg_replay"), contextlib.suppress(Exception):
            with span("cli.regen.callsite_lane.callsite_arguments"):
                _replay_callsite_arguments_after_regeneration_8616(
                    getattr(codegen, "project", None),
                    codegen,
                )
            with span("cli.regen.callsite_lane.lowering_replays"):
                _replay_named_segmented_global_lowering_after_regen_8616(codegen)
                _replay_indexed_segmented_global_lowering_after_regen_8616(codegen)
                _replay_stack_address_lowering_after_regen_8616(codegen)
                _replay_direct_stack_semantics_after_regen_8616(codegen)
                self.replay_pointer_arg_loads_if_unmaterialized()
                _replay_indexed_segmented_global_lowering_after_regen_8616(codegen)
                _finalize_regenerated_noncall_ast_8616(codegen)
                _finalize_callsite_arguments_after_noncall_regen_8616(codegen)
        with span("cli.regen.callsite_lane.direct_text"):
            direct_text = self.direct_cfunc_text_or_none("regen-cfunc-text-after-call-arg-materialization")
        if direct_text is not None:
            with span("cli.regen.callsite_arg_preserve_or_restore"):
                preserved_text, accepted_replay = self.preserve_replay_or_restore(
                    direct_text,
                    replay_tag="regen-cfunc-text-after-call-arg-materialization",
                )
            return preserved_text, accepted_replay
        return None

    @cython.ccall
    def _force_and_postprocess_lanes(self) -> object:
        """Try the forced-live-AST and postprocess-changed direct/render lanes."""
        direct_text: object
        rendered_text: object
        codegen = self.codegen
        # Dynamic angr/codegen compatibility boundary.
        force_regeneration = bool(getattr(codegen, "_inertia_force_codegen_regeneration_8616", False))
        if force_regeneration:
            direct_text = self.direct_cfunc_text_or_none("regen-cfunc-text-forced-live-ast")
            if direct_text is not None:
                return direct_text, True
        if getattr(codegen, "_inertia_postprocess_changed", False):
            direct_text = self.direct_cfunc_text_or_none("regen-cfunc-text-before-regenerate")
            if direct_text is not None:
                return direct_text, True
            rendered_text = self.render_text_or_none("regen-render-text-before-regenerate")
            if rendered_text is not None:
                return rendered_text, True
        return None

    @cython.ccall
    def _core_regen_replay_lane(self) -> object:
        """Run regenerate_text, replay changed semantics, and retry per-family lanes."""
        codegen = self.codegen
        # Dynamic third-party angr/codegen boundary.
        regenerate_text = typing.cast(typing.Any, codegen).regenerate_text
        regenerate_text()
        replay_changed = bool(
            self.semantic_materialization_active and _replay_direct_stack_semantics_after_regen_8616(codegen)
        )
        if not self.selector_return_contract_active:
            with contextlib.suppress(Exception):
                replay_changed = (
                    bool(
                    _replay_callsite_arguments_after_regeneration_8616(
                        getattr(codegen, "project", None), codegen
                    )
                    )
                    or replay_changed
                )
        if replay_changed:
            return self._post_replay_direct_lane(regenerate_text)
        return self._named_indexed_stack_replay_lanes(regenerate_text)

    @cython.ccall
    def _post_replay_direct_lane(self, regenerate_text: Any) -> object:
        """Finalize post-regen replay and return the direct/render result or re-render."""
        direct_text: object
        codegen = self.codegen
        with contextlib.suppress(Exception):
            _replay_named_segmented_global_lowering_after_regen_8616(codegen)
            _replay_indexed_segmented_global_lowering_after_regen_8616(codegen)
            _replay_stack_address_lowering_after_regen_8616(codegen)
            _replay_direct_stack_semantics_after_regen_8616(codegen)
            self.replay_pointer_arg_loads_if_unmaterialized()
            _finalize_regenerated_noncall_ast_8616(codegen)
            _finalize_callsite_arguments_after_noncall_regen_8616(codegen)
        direct_text = self.direct_cfunc_text_or_none("regen-cfunc-text-after-post-replay")
        if direct_text is not None:
            preserved_text, accepted_replay = self.preserve_replay_or_restore(
                direct_text,
                replay_tag="regen-cfunc-text-after-post-replay",
            )
            return preserved_text, accepted_replay
        regenerate_text()
        return None

    @cython.ccall
    def _named_indexed_stack_replay_lanes(self, regenerate_text: Any) -> object:
        """Try named/indexed/stack replay families in order, regenerating on success."""
        direct_text: object
        codegen = self.codegen
        with contextlib.suppress(Exception):
            named_replay_changed = _replay_named_segmented_global_lowering_after_regen_8616(codegen)
            if named_replay_changed:
                _finalize_regenerated_noncall_ast_8616(codegen)
                direct_text = self.direct_cfunc_text_or_none("regen-cfunc-text-after-named-seg-global-replay")
                if direct_text is not None:
                    return direct_text, True
                regenerate_text()
            indexed_replay_changed = _replay_indexed_segmented_global_lowering_after_regen_8616(codegen)
            if indexed_replay_changed:
                _replay_direct_stack_semantics_after_regen_8616(codegen)
                _replay_indexed_segmented_global_lowering_after_regen_8616(codegen)
                self.replay_pointer_arg_loads_if_unmaterialized()
                _finalize_regenerated_noncall_ast_8616(codegen)
                direct_text = self.direct_cfunc_text_or_none("regen-cfunc-text-after-indexed-replay")
                if direct_text is not None:
                    return direct_text, True
                regenerate_text()
            stack_replay_changed = _replay_stack_address_lowering_after_regen_8616(codegen)
            if stack_replay_changed:
                _replay_direct_stack_semantics_after_regen_8616(codegen)
                _replay_indexed_segmented_global_lowering_after_regen_8616(codegen)
                self.replay_pointer_arg_loads_if_unmaterialized()
                _finalize_regenerated_noncall_ast_8616(codegen)
                direct_text = self.direct_cfunc_text_or_none("regen-cfunc-text-after-stack-replay")
                if direct_text is not None:
                    return direct_text, True
                regenerate_text()
        return None

    @cython.ccall
    def recover_recursion_error(self) -> tuple[str, cython.bint]:
        """Recover from a RecursionError during regenerate by re-rendering."""
        rendered_text: object
        codegen = self.codegen
        self.log.debug("regenerate_text hit RecursionError for %s; retrying render", self.context)
        cycle_path = _c_ast_cycle_path_8616(getattr(getattr(codegen, "cfunc", None), "statements", None))
        if cycle_path:
            self.log.warning("structured C AST cycle for %s: %s", self.context, " -> ".join(cycle_path))
        try:
            rendered_text = self.render_text_or_none("regen-render-text-after-recursionerror")
            if rendered_text is not None:
                return rendered_text, False
        except Exception as ex2:
            self.log.warning("render_text after RecursionError also failed for %s: %s", self.context, ex2)
        return self.fallback_text, False

    @cython.ccall
    def recover_generic_error(self, ex: Exception) -> tuple[str, cython.bint]:
        """Recover from a generic regenerate failure by re-rendering."""
        rendered_text: object
        self.log.warning("regenerate_text failed for %s: %s", self.context, ex)
        try:
            rendered_text = self.render_text_or_none("regen-render-text-after-failed-regen")
            if rendered_text is not None:
                return rendered_text, False
        except Exception as ex2:
            self.log.debug("render_text after failed regeneration also failed for %s: %s", self.context, ex2)
        return self.fallback_text, False
@cython.ccall
def _codegen_requires_render_refresh_8616(codegen: object) -> cython.bint:
    return bool(
        getattr(codegen, "_inertia_codegen_decl_refresh_required_8616", False)
        or getattr(codegen, "_inertia_codegen_call_args_render_refresh_required_8616", False)
        or getattr(codegen, "_inertia_force_codegen_regeneration_8616", False)
    )


def _codegen_has_semantic_materialization_8616(codegen: object) -> cython.bint:
    segmented_stats: object
    stats: object
    stats_attr: object
    try:
        if typing.cast(typing.Any, codegen)._inertia_pointer_memory_materialized_8616 is not None:
            return True
    except AttributeError:
        pass
    for stats_attr in (
        "_inertia_direct_stack_move_lowering_8616",
        "_inertia_direct_stack_update_lowering_8616",
        "_inertia_direct_global_update_lowering_8616",
    ):
        stats = getattr(codegen, stats_attr, None)
        if isinstance(stats, dict) and int(stats.get("materialized_count", 0) or 0) > 0:
            return True
    # Dynamic angr/codegen compatibility boundary.
    segmented_stats = getattr(codegen, "_inertia_segmented_global_load_stats_8616", None)
    if isinstance(segmented_stats, SegmentedGlobalLoadStats8616):
        materialized_counts = (
            segmented_stats.materialized_count,
            segmented_stats.direct_symbol_materialized_count,
            segmented_stats.compare_register_materialized_count,
            segmented_stats.indexed_materialized_count,
            segmented_stats.indexed_store_materialized_count,
            segmented_stats.direct_symbol_store_materialized_count,
            segmented_stats.direct_symbol_update_materialized_count,
        )
        if any(count > 0 for count in iter(materialized_counts)):
            return True
    return False


@cython.ccall
def _postprocess_regenerated_text_available_8616(codegen: object) -> cython.bint:
    context: object
    text: object
    text = getattr(codegen, "text", None)
    if not isinstance(text, str) or not text.strip():
        return False
    if _codegen_has_semantic_materialization_8616(codegen):
        return False
    if getattr(codegen, "_inertia_regeneration_failed", None) is not False:
        return False
    context = getattr(codegen, "_inertia_regeneration_context", None)
    return isinstance(context, str) and bool(context.strip())


@cython.ccall
def _first_function_header_parts_8616(c_text: object) -> object:
    """Return the first rendered function name and argument identifiers."""
    arg_match: object
    match: object
    arg: object
    match = re.search(
        r"(?m)^\s*(?:unsigned\s+short|short|int|unsigned\s+int|void)\s+"
        r"(?P<name>[A-Za-z_]\w*)\s*\((?P<args>[^()]*)\)\s*$",
        c_text,
    )
    if match is None:
        return None
    raw_args = match.group("args").strip()
    if not raw_args or raw_args == "void":
        return match.group("name"), ()
    names: list[str] = []
    for arg in raw_args.split(","):
        arg = arg.strip()
        arg_match = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^]]*\])?$", arg)
        if arg_match is not None:
            names.append(arg_match.group(1))
    return match.group("name"), tuple(names)


@cython.ccall
def _regeneration_introduced_arg_local_split_8616(cached_text: object, rendered_text: object) -> cython.bint:
    """Detect a rendered argument that became a live uninitialized local.

    This is a render-consistency guard, not semantic recovery.  A stale local
    declaration or stack-offset comment alone is harmless and must not cause
    the current AST rendering to be replaced by older cached C.
    """
    cached_header: object
    declaration: object
    rendered_header: object
    arg_name: object
    cached_header = _first_function_header_parts_8616(cached_text)
    rendered_header = _first_function_header_parts_8616(rendered_text)
    if cached_header is None or rendered_header is None:
        return False
    cached_name, cached_args = cached_header
    rendered_name, rendered_args = rendered_header
    if cached_name != rendered_name:
        return False
    rendered_arg_set = set(rendered_args)
    for arg_name in cached_args:
        if arg_name in rendered_arg_set:
            continue
        if not re.fullmatch(r"[A-Za-z_]\w*", arg_name):
            continue
        declaration = re.search(
            rf"(?m)^\s*(?:unsigned\s+short|short|int|unsigned\s+int)\s+{re.escape(arg_name)}\s*;",
            rendered_text,
        )
        if declaration is None:
            continue
        executable_text = (
            rendered_text[: declaration.start()]
            + rendered_text[declaration.end() :]
        )
        executable_text = re.sub(r"//[^\n]*", "", executable_text)
        executable_text = re.sub(r"/\*.*?\*/", "", executable_text, flags=re.DOTALL)
        if re.search(rf"\b{re.escape(arg_name)}\b", executable_text) is not None:
            return True
    return False


@cython.ccall
def _legacy_rewrite_refused_for_frame_object_8616(codegen: object) -> cython.bint:
    """Return whether a call-addressed frame object forbids the legacy rewrite loop.

    The loop's stack-slot bookkeeping is scalar-only: over such a function it
    declares the object's member slots as scalars again and merges their names.
    """
    from inertia.lowering.call_addressed_frame_objects import (
        call_addressed_frame_objects_materialized_8616,
    )

    return call_addressed_frame_objects_materialized_8616(codegen)


@cython.ccall
def _should_refuse_legacy_cli_rewrite_8616(
    project: angr.Project,
    *,
    small_function: cython.bint,
    sidecar_free: cython.bint,
) -> cython.bint:
    """Refuse semantic CLI repair for nontrivial pure-binary x86-16 C."""

    return bool(
        getattr(getattr(project, "arch", None), "name", None) == "86_16"
        and not small_function
        and sidecar_free
    )


@cython.ccall
def _tail_validation_snapshot_complete_for_cli_rewrite_8616(snapshot: object) -> cython.bint:
    """Return whether both core stages recorded a structured terminal result."""
    entry: object
    stage: object

    if not isinstance(snapshot, Mapping):
        return False
    for stage in ("structuring", "postprocess"):
        entry = snapshot.get(stage)
        if not isinstance(entry, Mapping):
            return False
        if "status" not in entry and "changed" not in entry:
            return False
    return True


@cython.ccall
def _tail_validation_snapshot_preserved_for_cli_rewrite_8616(snapshot: object) -> cython.bint:
    """Return whether every core stage preserved behavior, premise or not.

    A stage may close conditional with ``changed=False`` and no retained
    failures while carrying no entry premise ("no observable whole-tail
    changes"). The premise receipt is the conditional-C writer's requirement;
    the rewrite gate only refuses a core snapshot that lost behavior.
    """
    entry: object
    status: object
    stage: object
    if not isinstance(snapshot, Mapping):
        return False
    for stage in ("structuring", "postprocess"):
        entry = snapshot.get(stage)
        if not isinstance(entry, Mapping):
            return False
        if entry.get("semantic_failures") or entry.get("premise_failure"):
            return False
        if entry.get("changed") is True:
            return False
        status = entry.get("status")
        if status not in ("conditional", "stable"):
            return False
    return True


@cython.ccall
def _tail_validation_snapshot_failed_for_cli_rewrite_8616(snapshot: object) -> cython.bint:
    """Return whether a complete core validation snapshot did not pass."""

    return (
        _tail_validation_snapshot_complete_for_cli_rewrite_8616(snapshot)
        and not conditional_tail_snapshot_8616(typing.cast(Mapping[str, object], snapshot))
        and not x86_16_tail_validation_snapshot_passed(typing.cast(Mapping[str, object], snapshot))
        and not _tail_validation_snapshot_preserved_for_cli_rewrite_8616(snapshot)
    )


@cython.ccall
def _clear_codegen_render_refresh_8616(codegen: object) -> None:
    with contextlib.suppress(Exception):
        typing.cast(typing.Any, codegen)._inertia_codegen_decl_refresh_required_8616 = False
    with contextlib.suppress(Exception):
        typing.cast(typing.Any, codegen)._inertia_codegen_call_args_render_refresh_required_8616 = False
    with contextlib.suppress(Exception):
        typing.cast(typing.Any, codegen)._inertia_force_codegen_regeneration_8616 = False


@cython.ccall
def _validated_rewrite_refusal_needs_render_refresh_8616(live_snapshot: object) -> cython.bint:
    return not (isinstance(live_snapshot, str) and bool(live_snapshot.strip()))


@cython.ccall
def _emit_optional_source_sidecar_c_block(
    binary_path: Path | None,
    function_name: object,
    c_text: object,
    *,
    alternate_source_c: cython.bint,
    c_header: object,
) -> None:
    c_text = _normalize_text_payload_8616(c_text)
    print(c_header)
    print(c_text, end="" if c_text.endswith("\n") else "\n", flush=True)


@cython.ccall
def _format_minimal_codegen_output(
    project: angr.Project,
    function: object,
    rendered_text: object,
    api_style: object,
    binary_path: Path | None,
    cod_metadata: CODProcMetadata | None,
) -> object:
    forced: object
    formatted = _format_known_helper_calls(
        project,
        function,
        rendered_text,
        api_style,
        binary_path,
        cod_metadata=cod_metadata,
    )
    formatted = _dedupe_adjacent_prototype_lines(formatted)
    formatted = _sanitize_mangled_autonames_text(formatted)
    formatted = _strip_register_fragment_suffixes_text(formatted)
    formatted = _prune_parameter_shadow_declarations_text(formatted)
    formatted = _prune_undefined_fragment_carrier_assignments_text(formatted)
    formatted = _normalize_scalar_gb_array_declarations_text(formatted)
    formatted = _normalize_seg_offset_void_pointer_args_text(formatted)
    # Keep partial/timeout payloads syntactically and semantically diagnosable
    # by applying the same unresolved-token normalization used in full output.
    formatted = normalize_unresolved_c_text(formatted)
    formatted = _materialize_missing_generic_local_declarations_text(formatted)
    formatted = _hoist_c89_local_declarations_text(formatted)
    formatted = _prune_weaker_conflicting_prototypes_text(formatted)
    formatted = _prune_invalid_simple_function_prototypes_text(formatted)
    forced = _forced_function_template(getattr(function, "name", None), binary_path, api_style)
    if forced is not None:
        return forced
    return str(formatted)


@cython.ccall
def _apply_known_cod_object_annotations(
    project: angr.Project,
    func_addr: cython.longlong,
    cod_metadata: CODProcMetadata | None,
    synthetic_globals: object,
) -> cython.bint:
    spec: object
    _width: object
    addr: object
    raw_name: object
    if not synthetic_globals:
        return False

    changed = False
    seen: set[cython.longlong] = set()
    for addr, (raw_name, _width) in synthetic_globals.items():
        spec = known_cod_object_spec(raw_name)
        if spec is None or addr in seen:
            continue
        seen.add(addr)
        annotate_function(
            project,
            func_addr,
            global_vars={addr: {"name": spec.name, "type": spec.type}},
        )
        changed = True
    return changed


class ValidatedPayloadReplacementDecision8616(Enum):
    """Decision for accepting or rejecting a validation-backed rendered C payload."""

    USE_VALIDATED = "use_validated"
    REJECT_WORSE_CALL_EVIDENCE = "reject_worse_call_evidence"
    REJECT_WORSE_LOOP_EVIDENCE = "reject_worse_loop_evidence"
    REJECT_FAILED_TAIL_SNAPSHOT = "reject_failed_tail_snapshot"
    REJECT_FAILED_RECOMPILE = "reject_failed_recompile"


class RenderRefreshPreservationDecision8616(Enum):
    """Decision for preserving or restoring render-refresh output."""

    PRESERVE_REPLAY = "preserve_replay"
    RESTORE_STACK_WRITE_EFFECTS = "restore_stack_write_effects"
    NO_STACK_WRITE_EVIDENCE = "no_stack_write_evidence"


@dataclasses.dataclass(frozen=True)
class ValidatedPayloadReplacementEvidence8616:
    """Evidence used when deciding whether a rendered replacement C payload is weaker."""

    decision: ValidatedPayloadReplacementDecision8616
    current_call_score: object
    validated_call_score: object
    current_loop_score: cython.longlong
    validated_loop_score: cython.longlong
    current_missing_calls: object
    validated_missing_calls: object


@dataclasses.dataclass(frozen=True)
class RenderRefreshPreservationEvidence8616:
    """Text-level evidence used to guard render refresh after AST replay."""

    decision: RenderRefreshPreservationDecision8616
    before_stack_writes: Mapping[str, cython.longlong]
    after_stack_writes: Mapping[str, cython.longlong]
    lost_stack_slots: object


@dataclasses.dataclass(frozen=True)
class RenderRefreshSemanticReplayEvidence8616:
    """Closed evidence loop for semantic identity across one CLI AST replay."""

    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    validation: Mapping[str, object]


@dataclasses.dataclass(frozen=True)
class CallLossGuardedDceResult8616:
    """Structured result for a DCE pass guarded by call-expression counts."""

    changed: cython.bint
    before_calls: cython.longlong
    after_calls: cython.longlong


@dataclasses.dataclass(frozen=True)
class CliCallInventory8616:
    """One traversal's observation of the current structured-C call surface.

    ``total`` counts every node satisfying ``_is_semantic_codegen_call``;
    ``name_counts`` maps each normalized callee name to its occurrence count
    and is populated only when the observation is taken with
    ``with_names=True``. The observation is valid only for the exact tree
    state walked; callers must not retain it across a rewrite or restore.
    """

    total: cython.longlong
    name_counts: object


_STACK_SLOT_DECL_RE_8616 = re.compile(
    r"\b(?P<name>[A-Za-z_]\w*)\s*;\s*//\s*\[bp(?P<sign>[+-])0x(?P<offset>[0-9a-fA-F]+)\]"
)


@cython.ccall
def _reserved_8616_frame_slot_key(slot: object) -> cython.bint:
    parsed: object
    try:
        parsed = _stack_slot_key_offset_8616(slot)
    except ValueError:
        return False
    if parsed is None:
        return False
    sign, offset = parsed
    # BP+0..BP+1 is saved BP and BP+2..BP+3 is the near return address.
    # User-visible stack arguments start after this frame metadata.
    return sign == "+" and 0 <= offset <= 3


@cython.ccall
def _stack_slot_key_offset_8616(slot: object) -> object:
    if not isinstance(slot, str) or not slot.startswith(("bp+0x", "bp-0x")):
        return None
    sign = slot[2]
    try:
        return sign, int(slot[len("bp+") :], 16)
    except ValueError:
        return None


@cython.ccall
def _direct_stack_materialization_evidence_offsets_8616(codegen: object) -> frozenset[cython.longlong]:
    """Return BP-relative byte slots covered by direct stack materialization evidence."""
    attr_name: object
    base_offset: object
    evidence: object
    item: object
    offsets: set[cython.longlong] = set()
    # Callsite materialization records each consumed outgoing stack-slot
    # write as a slot token; those prunes are the materialization's own
    # evidence and authenticate the render refresh the same way direct
    # stack-update facts do.
    token: object
    for token in tuple(getattr(codegen, "_inertia_callsite_pruned_stack_write_tokens_8616", ()) or ()):
        if not isinstance(token, str):
            continue
        token_match = _PRUNED_SLOT_TOKEN_RE_8616.fullmatch(token)
        if token_match is None:
            continue
        token_offset = int(token_match.group(2), 16) * (1 if token_match.group(1) == "+" else -1)
        token_width = int(token_match.group(3))
        offsets.update(range(token_offset, token_offset + max(1, min(token_width, 16))))
    for attr_name in (
        "_inertia_direct_stack_move_evidence_8616",
        "_inertia_direct_stack_update_evidence_8616",
    ):
        # Dynamic angr/codegen compatibility boundary.
        for evidence in tuple(getattr(codegen, attr_name, ()) or ()):
            if not isinstance(evidence, (tuple, list)):
                continue
            base_offsets: list[cython.longlong] = []
            width = 1
            for item in tuple(evidence):
                if not isinstance(item, (tuple, list)) or len(item) != 2:
                    continue
                key, value = item
                if key in {"dst_offset", "offset", "source_offset", "source_index_offset"} and isinstance(value, int):
                    base_offsets.append(value)
                elif key == "width" and isinstance(value, int) and value > 0:
                    width = min(value, 16)
            for base_offset in base_offsets:
                offsets.update(range(base_offset, base_offset + width))
    return frozenset(offsets)


@cython.ccall
def _collect_render_refresh_tail_summary_8616(
    codegen: object,
) -> X86_16TailValidationSummary | None:
    """Collect live-out effects at the dynamic CLI-to-codegen boundary."""
    project: object
    # Dynamic angr/codegen compatibility boundary.
    project = getattr(codegen, "project", None)
    if project is None:
        return None
    try:
        return collect_x86_16_tail_validation_summary(
            project,
            codegen,
            mode="live_out",
        )
    except Exception:
        logging.getLogger(__name__).debug(
            "render-refresh tail summary collection failed",
            exc_info=True,
        )
        return None


@cython.ccall
def _render_refresh_replay_preserves_live_out_8616(
    codegen: object,
    before_summary: object,
) -> cython.bint:
    """Accept replay only when tail validation proves live-out identity."""
    after_summary: object
    if before_summary is None:
        return False
    after_summary = _collect_render_refresh_tail_summary_8616(codegen)
    if after_summary is None:
        return False
    validation = compare_x86_16_tail_validation_summaries(before_summary, after_summary)
    passed = x86_16_tail_validation_result_passed(validation)
    evidence = RenderRefreshSemanticReplayEvidence8616(
        raw_fact_count=1,
        normalized_fact_count=1,
        classified_fact_count=1,
        materialized_count=int(passed),
        failure_count=int(not passed),
        validation=validation,
    )
    # Dynamic angr/codegen compatibility boundary.
    typing.cast(typing.Any, codegen)._inertia_render_refresh_semantic_replay_evidence_8616 = evidence
    return bool(passed)


def _render_refresh_lost_slot_has_no_live_reads_8616(
    candidate_text: object, slot: object,
) -> cython.bint:
    """Return whether the candidate never reads the lost slot.

    This stays inside the preservation gate's own class (text-level
    conservation check, never recovery): when a slot's variable has no
    read occurrence in the candidate, the dropped write fed no live
    value there — the typical case of an outgoing push-argument store
    absorbed by its materialized call argument. Any remaining read of
    the slot keeps the refusal.
    """
    if not isinstance(candidate_text, str) or not candidate_text.strip():
        return False
    names: list[str] = []
    lines = candidate_text.splitlines()
    for line in builtins.iter(lines):
        match = _STACK_SLOT_DECL_RE_8616.search(line)
        if match is None:
            continue
        if f"bp{match.group('sign')}0x{match.group('offset')}" == slot:
            names.append(match.group("name"))
    if not names:
        return False
    for name in builtins.iter(names):
        use_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])")
        write_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}\s*(?:[+\-*/%&|^]?=|\+\+|--)")
        decl_re = re.compile(rf"\b{re.escape(name)}\s*;")
        for line in builtins.iter(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "*")):
                continue
            position = 0
            while True:
                use_match = use_re.search(stripped, position)
                if use_match is None:
                    break
                position = use_match.end()
                if write_re.match(stripped, use_match.start()) or decl_re.match(stripped, use_match.start()):
                    continue
                return False
    return True


@cython.ccall
def _render_refresh_lost_stack_writes_are_validated_materialization_8616(
    codegen: object,
    evidence: RenderRefreshPreservationEvidence8616,
) -> cython.bint:
    parsed: object
    project: object
    slot: object
    if evidence.decision is not RenderRefreshPreservationDecision8616.RESTORE_STACK_WRITE_EFFECTS:
        return False
    # Dynamic angr/codegen compatibility boundary.
    project = getattr(codegen, "project", None)
    validation_passed = (
        # Dynamic angr/codegen compatibility boundary.
        x86_16_tail_validation_snapshot_passed(getattr(codegen, "_inertia_tail_validation_snapshot", None))
        # Dynamic angr/codegen compatibility boundary.
        or x86_16_tail_validation_snapshot_passed(getattr(project, "_inertia_last_tail_validation_snapshot", None))
    )
    if not validation_passed:
        return False
    # Tail validation is the semantic gate. This text-level guard is only a
    # fallback against unvalidated render refreshes and must not restore stale
    # C over an already validated candidate.
    # Dynamic angr/codegen compatibility boundary.
    if bool(getattr(codegen, "_inertia_postprocess_changed", False)):
        return True
    evidence_offsets = _direct_stack_materialization_evidence_offsets_8616(codegen)
    for slot in evidence.lost_stack_slots:
        parsed = _stack_slot_key_offset_8616(slot)
        if parsed is None:
            return False
        sign, offset = parsed
        if sign == "+":
            continue
        if -offset not in evidence_offsets:
            return False
    return True


@cython.ccall
def _render_refresh_lost_stack_writes_have_direct_stack_evidence_8616(
    codegen: object,
    evidence: RenderRefreshPreservationEvidence8616,
) -> cython.bint:
    parsed: object
    slot: object
    if evidence.decision is not RenderRefreshPreservationDecision8616.RESTORE_STACK_WRITE_EFFECTS:
        return False
    evidence_offsets = _direct_stack_materialization_evidence_offsets_8616(codegen)
    if not evidence_offsets:
        return False
    for slot in evidence.lost_stack_slots:
        parsed = _stack_slot_key_offset_8616(slot)
        if parsed is None:
            return False
        sign, offset = parsed
        if sign == "+":
            continue
        if -offset not in evidence_offsets:
            return False
    return True


@cython.ccall
def _render_refresh_candidate_strictly_improves_quality_8616(before_text: object, after_text: object) -> cython.bint:
    before_quality = assess_decompiled_c_text(before_text)
    after_quality = assess_decompiled_c_text(after_text)
    before_penalty = len(before_quality.markers)
    after_penalty = len(after_quality.markers)
    return after_penalty < before_penalty


def _stack_slot_write_effects_from_c_text_8616(c_text: object) -> Counter[str]:
    """Count rendered writes to stack-slot locals as a preservation gate.

    This is not semantic recovery. It only checks that a replayed render did not
    delete stack writes that were already present in the validated C tree.
    """
    match: object
    line: object
    name: object
    write_re: object
    effects: Counter[str] = Counter()
    if not isinstance(c_text, str) or not c_text.strip():
        return effects
    names_by_slot: dict[str, set[str]] = {}
    for line in c_text.splitlines():
        match = _STACK_SLOT_DECL_RE_8616.search(line)
        if match is None:
            continue
        sign = match.group("sign")
        offset = int(match.group("offset"), 16)
        slot = f"bp{sign}{offset:#x}"
        names_by_slot.setdefault(slot, set()).add(match.group("name"))
    if not names_by_slot:
        return effects
    slot_by_name = {name: slot for slot, names in builtins.iter(names_by_slot.items()) for name in iter(names)}
    if not slot_by_name:
        return effects

    write_res = tuple(
        re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}\s*(?:[+\-*/%&|^]?=|\+\+|--)")
        for name in builtins.iter(sorted(slot_by_name, key=len, reverse=True))
    )
    names = tuple(sorted(slot_by_name, key=len, reverse=True))
    for line in c_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "*")):
            continue
        for name, write_re in zip(names, write_res, strict=True):
            if write_re.search(stripped):
                effects[slot_by_name[name]] += 1
                break
    return effects


def _render_refresh_preservation_evidence_8616(
    before_text: object,
    after_text: object,
) -> RenderRefreshPreservationEvidence8616:
    before = _stack_slot_write_effects_from_c_text_8616(before_text)
    after = _stack_slot_write_effects_from_c_text_8616(after_text)
    if not before:
        return RenderRefreshPreservationEvidence8616(
            RenderRefreshPreservationDecision8616.NO_STACK_WRITE_EVIDENCE,
            before,
            after,
            (),
        )
    lost = tuple(
        sorted(
            slot
            for slot, count in builtins.iter(before.items())
            if after.get(slot, 0) < count and not _reserved_8616_frame_slot_key(slot)
        )
    )
    if lost:
        return RenderRefreshPreservationEvidence8616(
            RenderRefreshPreservationDecision8616.RESTORE_STACK_WRITE_EFFECTS,
            before,
            after,
            lost,
        )
    return RenderRefreshPreservationEvidence8616(
        RenderRefreshPreservationDecision8616.PRESERVE_REPLAY,
        before,
        after,
        (),
    )


@cython.ccall
def _under_recovered_call_heavy_codegen_8616(
    rendered_text: object,
    cod_metadata: CODProcMetadata | None,
) -> cython.bint:
    return False


@cython.ccall
def _expected_call_presence_score_8616(rendered_text: object, cod_metadata: CODProcMetadata | None) -> cython.longlong:
    return 0


@cython.ccall
def _expected_loop_count_from_cod_metadata_8616(cod_metadata: CODProcMetadata | None) -> cython.longlong:
    return 0


def _emitted_loop_count_8616(rendered_text: object) -> cython.longlong:
    if not isinstance(rendered_text, str) or not rendered_text:
        return 0
    text_wo_comments = re.sub(r"/\*.*?\*/", "", rendered_text, flags=re.S)
    text_wo_comments = re.sub(r"//[^\n]*", "", text_wo_comments)
    text_wo_comments = "\n".join(line for line in builtins.iter(text_wo_comments.splitlines()) if not line.lstrip().startswith("///"))
    body = text_wo_comments.split("{", 1)[-1] if "{" in text_wo_comments else text_wo_comments
    return sum(1 for _ in builtins.iter(re.finditer(r"\b(?:for|while)\s*\(", body))) + sum(
        1 for _ in builtins.iter(re.finditer(r"^\s*do\b", body, flags=re.M))
    )


@cython.ccall
def _expected_loop_presence_score_8616(rendered_text: object, cod_metadata: CODProcMetadata | None) -> cython.longlong:
    expected = _expected_loop_count_from_cod_metadata_8616(cod_metadata)
    if expected <= 0:
        return 0
    return min(_emitted_loop_count_8616(rendered_text), expected)


def _validated_payload_replacement_evidence_8616(
    current_payload: object,
    validated_payload: object,
    cod_metadata: CODProcMetadata | None,
) -> ValidatedPayloadReplacementEvidence8616:
    current_call_score = (
        _expected_call_presence_score_8616(current_payload, cod_metadata),
        _expected_call_arity_score_8616(current_payload, cod_metadata),
        _non_probe_executable_call_count_8616(current_payload),
    )
    validated_call_score = (
        _expected_call_presence_score_8616(validated_payload, cod_metadata),
        _expected_call_arity_score_8616(validated_payload, cod_metadata),
        _non_probe_executable_call_count_8616(validated_payload),
    )
    current_loop_score = _expected_loop_presence_score_8616(current_payload, cod_metadata)
    validated_loop_score = _expected_loop_presence_score_8616(validated_payload, cod_metadata)
    current_missing_calls = tuple(_missing_expected_calls_from_cod_metadata_8616(current_payload, cod_metadata))
    validated_missing_calls = tuple(_missing_expected_calls_from_cod_metadata_8616(validated_payload, cod_metadata))
    newly_missing_calls = tuple(name for name in iter(validated_missing_calls) if name not in set(current_missing_calls))
    decision = ValidatedPayloadReplacementDecision8616.USE_VALIDATED
    if current_call_score > validated_call_score or newly_missing_calls:
        decision = ValidatedPayloadReplacementDecision8616.REJECT_WORSE_CALL_EVIDENCE
    elif current_loop_score > validated_loop_score:
        decision = ValidatedPayloadReplacementDecision8616.REJECT_WORSE_LOOP_EVIDENCE
    return ValidatedPayloadReplacementEvidence8616(
        decision=decision,
        current_call_score=current_call_score,
        validated_call_score=validated_call_score,
        current_loop_score=current_loop_score,
        validated_loop_score=validated_loop_score,
        current_missing_calls=current_missing_calls,
        validated_missing_calls=validated_missing_calls,
    )


@cython.ccall
def _validated_payload_cache_tail_validation_passed_8616(project: object) -> cython.bint:
    snapshot: object
    if not _tail_validation_runtime_enabled(project):
        return True
    snapshot = getattr(project, "_inertia_last_tail_validation_snapshot", None)
    return bool(x86_16_tail_validation_snapshot_passed(snapshot))


_REPLACEMENT_RECOMPILE_CACHE_8616: dict[tuple[str, str], cython.bint] = {}
_REPLACEMENT_RECOMPILE_CACHE_LOCK_8616 = threading.Lock()


@cython.ccall
def _partial_timeout_payload_is_validated_8616(project: object, payload: object) -> cython.bint:
    """Return whether a partial-timeout payload is backed by a passing tail-validation snapshot."""
    snapshot: object
    if not isinstance(payload, str) or not payload.strip():
        return False
    if not _tail_validation_runtime_enabled(project):
        return True
    snapshot = getattr(project, "_inertia_last_tail_validation_snapshot", None)
    return bool(x86_16_tail_validation_snapshot_passed(snapshot))


@cython.ccall
def _validated_payload_replacement_recompiles_8616(validated_payload: object) -> cython.bint:
    cached: object
    target: object
    if not isinstance(validated_payload, str) or not validated_payload.strip():
        return False
    payload_hash = hashlib.sha256(validated_payload.encode("utf-8", errors="ignore")).hexdigest()
    for target in ("portable-flat", "msc-dos"):
        cache_key = (target, payload_hash)
        with _REPLACEMENT_RECOMPILE_CACHE_LOCK_8616:
            cached = _REPLACEMENT_RECOMPILE_CACHE_8616.get(cache_key)
        if cached is None:
            with contextlib.suppress(Exception):
                cached = bool(check_c_recompiles_8616(validated_payload, target=target).passed)
            if cached is None:
                cached = False
            with _REPLACEMENT_RECOMPILE_CACHE_LOCK_8616:
                _REPLACEMENT_RECOMPILE_CACHE_8616[cache_key] = cached
        if not cached:
            return False
    return True


@cython.ccall
def _expected_call_arity_score_8616(rendered_text: object, cod_metadata: CODProcMetadata | None) -> cython.longlong:
    return 0


@cython.ccall
def _expected_call_arity_deficit_8616(rendered_text: object, cod_metadata: CODProcMetadata | None) -> cython.longlong:
    return 0


def _commentless_c_text_8616(rendered_text: object) -> str:
    text_wo_comments = re.sub(r"/\*.*?\*/", "", rendered_text, flags=re.S)
    text_wo_comments = re.sub(r"//[^\n]*", "", text_wo_comments)
    return "\n".join(line for line in builtins.iter(text_wo_comments.splitlines()) if not line.lstrip().startswith("///"))


@cython.ccall
def _cod_signature_and_stack_alias_score_8616(
    rendered_text: object,
    function: object,
    cod_metadata: CODProcMetadata | None,
) -> cython.longlong:
    return 0


@cython.ccall
def _final_c_unreachable_after_return_penalty_8616(rendered_text: object) -> cython.longlong:
    if final_c_has_unreachable_call_after_return_8616(rendered_text):
        return -1
    return 0


_IMPLICIT_STACK_PLACEHOLDER_RE_8616 = re.compile(r"\b(?:arg|s|ir|vvar)_[0-9a-fA-F]+\b")
_CALL_EXPRESSION_NAME_RE_8616 = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_]\w*)\s*\(")
_NON_EXECUTABLE_CALL_NAMES_8616 = frozenset({"if", "for", "while", "switch", "sizeof"})
# Codegen helper spellings that render as calls but are not machine call
# edges. Owned near-pointer representation wrappers are excluded separately
# by identity (is_near_pointer_argument_helper_call_8616), never by name.
_SEMANTIC_CODEGEN_HELPER_NAMES_8616: frozenset[str] = frozenset({
    "Add",
    "And",
    "Concat",
    "Div",
    "MK_FP",
    "MEM_U16",
    "MEM_U32",
    "MEM_U8",
    "Mul",
    "Or",
    "Reference",
    "SEG_LINEAR",
    "SEG_PTR",
    "SEG_U16",
    "SEG_U32",
    "SEG_U8",
    "Sub",
    "Xor",
    "aNchkstk",
    "__aNchkstk",
})


def _implicit_placeholder_artifact_count_8616(rendered_text: object) -> cython.longlong:
    def _impl() -> cython.longlong:
        if not isinstance(rendered_text, str) or not rendered_text:
            return 0
        text_wo_comments = re.sub(r"/\*.*?\*/", "", rendered_text, flags=re.S)
        text_wo_comments = re.sub(r"//[^\n]*", "", text_wo_comments)
        return len(tuple(dict.fromkeys(_IMPLICIT_STACK_PLACEHOLDER_RE_8616.findall(text_wo_comments))))

    return _impl()


def _non_probe_executable_call_count_8616(rendered_text: object) -> cython.longlong:
    """Count emitted non-probe call expressions without treating this as recovery.

    This is a final-candidate tie-breaker only. It prevents CLI cleanup/fallback
    selection from choosing an already-produced C candidate that drops
    side-effecting calls. It does not infer missing callsites or repair arguments.
    """

    def _impl() -> cython.longlong:
        match: object
        raw_line: object
        if not isinstance(rendered_text, str) or not rendered_text:
            return 0
        text_wo_comments = re.sub(r"/\*.*?\*/", "", rendered_text, flags=re.S)
        count = 0
        for raw_line in text_wo_comments.splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if not line or ";" not in line:
                continue
            if line.endswith("{") or (
                not line.startswith("return ")
                and re.match(r"^[A-Za-z_][\w\s\*\[\]]*?\s+[A-Za-z_]\w*\s*\([^;{}]*\)\s*;", line)
            ):
                continue
            for match in _CALL_EXPRESSION_NAME_RE_8616.finditer(line):
                name = match.group(1)
                if name in _NON_EXECUTABLE_CALL_NAMES_8616 or is_x86_16_stack_probe_name_8616(name):
                    continue
                count += 1
        return count

    return _impl()


@cython.ccall
def _render_candidate_score_8616(
    rendered_text: object, cod_metadata: CODProcMetadata | None
) -> tuple[cython.longlong, cython.longlong, cython.longlong, cython.longlong, cython.longlong, cython.longlong]:
    """Rank already-produced C candidates without creating new semantics."""
    if not isinstance(rendered_text, str) or not rendered_text.strip():
        return (-(10**9), -(10**9), -(10**9), -(10**9), -(10**9), -(10**9))
    quality = assess_decompiled_c_text(rendered_text)
    quality_penalty = len(quality.markers) if quality.reject_as_decompiled else 0
    return (
        _expected_call_presence_score_8616(rendered_text, cod_metadata),
        _expected_call_arity_score_8616(rendered_text, cod_metadata),
        _non_probe_executable_call_count_8616(rendered_text),
        -quality_penalty,
        _final_c_unreachable_after_return_penalty_8616(rendered_text),
        -_implicit_placeholder_artifact_count_8616(rendered_text),
    )


def _candidate_expected_global_names_8616(
    cod_metadata: CODProcMetadata | None,
    synthetic_globals: object,
) -> tuple[str, ...]:
    expected: list[str] = []
    if synthetic_globals:
        expected.extend(
            str(global_name)
            for global_name, _width in builtins.iter(synthetic_globals.values())
            if isinstance(global_name, str) and global_name.strip()
        )
    return tuple(dict.fromkeys(expected))


@cython.ccall
def _has_global_declaration_8616(rendered_text: object, global_name: object) -> cython.bint:
    if not isinstance(rendered_text, str) or not rendered_text:
        return False
    if not isinstance(global_name, str) or not global_name:
        return False
    escaped = re.escape(global_name)
    decl_re = re.compile(
        rf"(?m)^\s*extern\s+[^\S\r\n;]+(?:[^\n;]{{0,120}}\s+)?{escaped}(?:\s*\[[^\]]*\])?\s*;",
    )
    def_re = re.compile(
        rf"(?m)^\s*(?:unsigned\s+)?(?:char|short|int|long|[ui]?int\d+_t|size_t|[A-Za-z_]\w*(?:\s*\*)?)\s+{escaped}(?:\s*\[[^\]]*\])?\s*(?:;|=|,)",
    )
    return decl_re.search(rendered_text) is not None or def_re.search(rendered_text) is not None


@cython.ccall
def _global_declaration_coverage_score_8616(
    rendered_text: object,
    cod_metadata: CODProcMetadata | None,
    synthetic_globals: object,
) -> cython.longlong:
    name: object
    if not isinstance(rendered_text, str) or not rendered_text:
        return 0
    score = 0
    for name in _candidate_expected_global_names_8616(cod_metadata, synthetic_globals):
        if _has_global_declaration_8616(rendered_text, name):
            score += 1
    return score


@cython.ccall
def _missing_expected_calls_from_cod_metadata_8616(
    rendered_text: object, cod_metadata: CODProcMetadata | None
) -> list[str]:
    return []


@cython.ccall
def _call_semantics_retry_evidence_8616(
    rendered_text: object,
    cod_metadata: CODProcMetadata | None,
) -> tuple[cython.bint, tuple[str, ...], cython.longlong]:
    return False, (), 0


@cython.ccall
def _rehydrate_missing_evidenced_calls_on_live_codegen_8616(
    project: angr.Project,
    codegen: object,
    cod_metadata: CODProcMetadata | None,
    rendered_text: object,
) -> object:
    return rendered_text


@cython.ccall
def _global_declaration_name_has_standalone_use_8616(c_text: object, name: object) -> cython.bint:
    """Return whether a recorded global name is used as an object, not a field."""
    match: object
    raw_line: object
    if not isinstance(c_text, str) or re.fullmatch(r"[A-Za-z_]\w*", str(name)) is None:
        return False
    escaped = re.escape(str(name))
    function_prototype_re = re.compile(r"^[A-Za-z_][\w\s*]*\s+[A-Za-z_]\w*\s*\([^;{}]*\)\s*;$")
    for raw_line in c_text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line or line.startswith(("#", "extern ", "struct ", "typedef ")):
            continue
        if function_prototype_re.fullmatch(line) is not None:
            continue
        for match in re.finditer(rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])", line):
            prefix = line[: match.start()].rstrip()
            if prefix.endswith("."):
                continue
            if re.match(r"^[A-Za-z_][\w\s\*]*$", prefix):
                suffix = line[match.end() :].lstrip()
                if suffix.startswith(("[", ";", "=", ",")):
                    continue
            return True
    return False


def _materialize_codegen_global_externs_text_8616(c_text: object, codegen: object) -> object:
    """Emit recorded global declarations in C-valid dependency order."""
    raw_specs: object

    reconcile_registered_named_global_aggregate_declarations_8616(codegen)
    raw_specs = getattr(codegen, "_inertia_global_declaration_specs_8616", ())
    specs: object = tuple(raw_specs) if isinstance(raw_specs, (list, tuple)) else ()
    specs, gp_definitions = project_gp_runtime_declarations_8616(codegen, specs)
    type_definitions = (*gp_definitions, *get_codegen_sequence_attr(
        codegen,
        getattr(codegen, "cfunc", None),
        "_inertia_named_type_definitions_8616",
    ))
    if (not specs and not type_definitions) or not isinstance(c_text, str) or not c_text.strip():
        return c_text
    pending_type_definitions = tuple(
        definition
        for definition in iter(type_definitions)
        if definition.strip() and definition not in c_text
    )

    names: set[str] = set(gp_runtime_replaced_declaration_names_8616(codegen))
    declarations, has_inline_struct_definition = _global_extern_declarations_8616(c_text, specs, names)
    if not declarations and not pending_type_definitions and not names:
        return c_text
    existing_declarations = tuple(
        line.strip()
        for line in builtins.iter(c_text.splitlines())
        if line.strip().startswith("extern ")
        and any(
            re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])",
                line,
            )
            for name in iter(names)
        )
    )
    if (
        not pending_type_definitions
        and operator.eq(len(existing_declarations), len(declarations))
        and operator.eq(sorted(existing_declarations), sorted(declarations))
    ):
        return c_text

    lines = c_text.splitlines()
    kept_lines, removed_existing = _strip_global_decl_lines_8616(lines, names)
    insert_idx = _global_decl_insert_index_8616(
        kept_lines, gp_definitions, pending_type_definitions, has_inline_struct_definition
    )
    decl_block = list(dict.fromkeys(tuple(pending_type_definitions) + tuple(declarations)))
    if insert_idx > 0 and kept_lines[insert_idx - 1].strip():
        decl_block = ["", *decl_block]
    if kept_lines[insert_idx].strip():
        decl_block = [*decl_block, ""]
    updated = kept_lines[:insert_idx] + decl_block + kept_lines[insert_idx:]
    if not removed_existing and updated == lines:
        return c_text
    return "\n".join(updated) + ("\n" if c_text.endswith("\n") else "")


@cython.ccall
def _global_extern_declarations_8616(
    c_text: object, specs: object, names: object
) -> tuple[list[str], cython.bint]:
    """Build extern declarations from specs with standalone use; extend names."""
    spec: object
    declarations: list[str] = []
    has_inline_struct_definition = False
    for spec in specs:
        if not isinstance(spec, (list, tuple)) or len(spec) != 3:
            continue
        ctype, name, array_len = spec
        if not isinstance(ctype, str) or not isinstance(name, str):
            continue
        if re.fullmatch(r"[A-Za-z_]\w*", name) is None:
            continue
        if not _global_declaration_name_has_standalone_use_8616(c_text, name):
            continue
        names.add(name)
        ctype = " ".join(ctype.split())
        has_inline_struct_definition |= ctype.startswith("struct ") and "{" in ctype
        if array_len is GlobalDeclarationArrayExtent8616.UNKNOWN:
            declarations.append(f"extern {ctype} {name}[];")
        elif isinstance(array_len, int) and array_len > 0:
            declarations.append(f"extern {ctype} {name}[{array_len}];")
        else:
            declarations.append(f"extern {ctype} {name};")
    return declarations, has_inline_struct_definition


def _strip_global_decl_lines_8616(lines: object, names: object) -> tuple[list[str], cython.bint]:
    """Drop existing extern/simple declarations for the recorded names."""
    line: object
    kept_lines: list[str] = []
    removed_existing = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("extern "):  # noqa: SIM102
            if any(re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", stripped) for name in iter(names)):
                removed_existing = True
                continue
        if any(
            re.fullmatch(
                rf"(?:unsigned\s+char|signed\s+char|char|unsigned\s+short|short|uint8_t|uint16_t)\s+{re.escape(name)}\s*;\s*(?://.*)?",
                stripped,
            )
            for name in iter(names)
        ):
            removed_existing = True
            continue
        kept_lines.append(line)
    return kept_lines, removed_existing


def _global_decl_insert_index_8616(
    kept_lines: object,
    gp_definitions: object,
    pending_type_definitions: object,
    has_inline_struct_definition: cython.bint,
) -> cython.longlong:
    """Choose where the declaration block lands: before the first prototype/function."""
    function_idx: object
    insert_idx: object
    prototype_idx: object
    function_re = re.compile(r"^\s*[A-Za-z_][\w\s\*]*\s+[A-Za-z_]\w*\s*\([^;{}]*\)\s*$")
    function_idx = next(
        (
            idx
            for idx, line in builtins.iter(enumerate(kept_lines[:-1]))
            if function_re.match(line) and kept_lines[idx + 1].strip() == "{"
        ),
        None,
    )
    has_pending_named_types = any(definition not in gp_definitions for definition in iter(pending_type_definitions))
    if has_pending_named_types or has_inline_struct_definition:
        prototype_re = re.compile(r"^\s*[A-Za-z_][\w\s*]*\s+[A-Za-z_]\w*\s*\([^;{}]*\)\s*;\s*$")
        prototype_idx = next((idx for idx, line in builtins.iter(enumerate(kept_lines)) if prototype_re.match(line)), None)
        insert_idx = prototype_idx if prototype_idx is not None else function_idx
    else:
        insert_idx = function_idx
    if insert_idx is None:
        insert_idx = 0
    return insert_idx


@cython.ccall
def _preserve_source_label_for_same_addr_function_8616(
    source_function: object, recovered_function: object
) -> cython.bint:
    recovered_info: object
    recovered_name: object
    source_info: object
    source_name: object
    key: object
    value: object
    recovered_dynamic = cast(Any, recovered_function)
    source_addr = function_original_addr(source_function)
    recovered_addr = function_original_addr(recovered_function)
    if not isinstance(source_addr, int) or not isinstance(recovered_addr, int) or source_addr != recovered_addr:
        return False
    source_name = getattr(source_function, "name", None)
    recovered_name = getattr(recovered_function, "name", None)
    if not isinstance(source_name, str) or not source_name or source_name.startswith("sub_"):
        return False
    if isinstance(recovered_name, str) and recovered_name and not recovered_name.startswith("sub_"):
        return False
    try:
        recovered_dynamic.name = source_name
        mark_function_original_addr(recovered_function, source_addr)
        source_info = getattr(source_function, "info", None)
        recovered_info = getattr(recovered_function, "info", None)
        if isinstance(source_info, MutableMapping):
            if not isinstance(recovered_info, MutableMapping):
                recovered_info = {}
                recovered_dynamic.info = recovered_info
            for key, value in source_info.items():
                recovered_info.setdefault(key, value)
    except Exception:
        return False
    return True


@cython.ccall
def _call_node_stack_probe_candidates_8616(node: object, target_addr: object, raw_name: object) -> object:
    """Collect candidate target addresses for compiler-helper identification."""
    callee_addr: object
    match: object
    candidates: set[cython.longlong] = set()
    if isinstance(target_addr, int):
        candidates.add(target_addr)
        candidates.add(target_addr & 0xFFFF)
    callee_addr = getattr(getattr(node, "callee_func", None), "addr", None)
    if isinstance(callee_addr, int):
        candidates.add(callee_addr)
        candidates.add(callee_addr & 0xFFFF)
    normalized_name = normalize_callee_name_8616(raw_name if isinstance(raw_name, str) else None)
    if isinstance(normalized_name, str):
        match = re.fullmatch(r"sub_([0-9a-fA-F]+)", normalized_name)
        if match is not None:
            with contextlib.suppress(ValueError):
                parsed = int(match.group(1), 16)
                candidates.add(parsed)
                candidates.add(parsed & 0xFFFF)
    return candidates


@cython.ccall
def _call_node_is_proven_stack_probe_8616(node: object, codegen: object, project: object) -> cython.bint:
    """Return True when a call node is a proven compiler stack-probe helper."""
    candidate_project: object
    evidence: object
    original_project: object
    raw_name: object
    summary_map: object
    candidate: object
    candidate_addr: object
    if not isinstance(node, structured_c.CFunctionCall):
        return False
    raw_name = node.callee_target
    if not isinstance(raw_name, str):
        raw_name = getattr(node.callee_func, "name", None)
    if _is_stack_probe_name_8616(raw_name):
        return True

    summary_map = getattr(codegen, "_inertia_callsite_summaries", None)
    summary = summary_map.get(id(node)) if isinstance(summary_map, dict) else None
    summary_is_stack_probe, target_addr = callsite_stack_probe_evidence_8616(summary)
    if summary_is_stack_probe:
        return True

    candidates = _call_node_stack_probe_candidates_8616(node, target_addr, raw_name)
    original_project = getattr(project, "_inertia_original_project", None)
    for candidate in sorted(candidates):
        for candidate_project, candidate_addr in (
            (project, candidate),
            (original_project, candidate),
            (original_project, _candidate_original_target_8616(project, candidate)),
        ):
            if candidate_project is None or not isinstance(candidate_addr, int):
                continue
            evidence = identify_x86_16_compiler_helper_at_8616(candidate_project, candidate_addr)
            if evidence is not None and is_x86_16_stack_probe_evidence_kind_8616(evidence.kind):
                return True
    return False


@cython.ccall
def _render_text_usable_8616(text: object) -> cython.bint:
    """Return True for non-empty rendered C text."""
    return isinstance(text, str) and bool(text.strip())


@cython.ccall
def _prefer_cached_render_when_regen_empty_8616(
    regenerated: cython.bint, cached_rendered_text: object, recurrence_rebound: cython.bint, rendered_text: object
) -> cython.bint:
    """Prefer cached text when regeneration produced nothing and no rebound occurred."""
    return (
        not regenerated
        and _render_text_usable_8616(cached_rendered_text)
        and not recurrence_rebound
        and not _render_text_usable_8616(rendered_text)
    )


@cython.ccall
def _prefer_richer_cached_render_8616(
    regenerated: cython.bint,
    semantic_materialization_active: cython.bint,
    cached_rendered_text: object,
    rendered_text: object,
    effective_cod_metadata: CODProcMetadata | None,
) -> cython.bint:
    """Prefer richer cached text when regen collapsed a call-heavy body."""
    if not (
        regenerated
        and not semantic_materialization_active
        and _render_text_usable_8616(cached_rendered_text)
    ):
        return False
    if _final_c_unreachable_after_return_penalty_8616(cached_rendered_text) != 0:
        return False
    return _under_recovered_call_heavy_codegen_8616(
        rendered_text, effective_cod_metadata
    ) and not _under_recovered_call_heavy_codegen_8616(cached_rendered_text, effective_cod_metadata)


@cast(Callable[..., Any], trace_function(name="function.decompile"))
def _decompile_function(
    project: angr.Project,
    cfg: Any,
    function: Any,
    timeout: cython.longlong,
    api_style: object,
    binary_path: Path | None = None,
    cod_metadata: CODProcMetadata | None = None,
    synthetic_globals: object = None,
    lst_metadata: LSTMetadata | None = None,
    enable_structured_simplify: cython.bint = True,
    enable_postprocess: cython.bint = True,
    allow_isolated_retry: cython.bint = True,
    deadline: float | None = None,
    failure_family_state: FailureFamilyState | None = None,
) -> object:
    """Run one worker-local function with bounded, source-checked raw imports.

    Nested consumers share only native lifting records during this call;
    proof checks remain independent. The existing request releases records
    on return, exception or timeout and retains its native freshness gates.
    The request also owns the worker's cyclic-GC thresholds: every isolated
    worker lane decompiles through here exactly once per function attempt.
    """
    from inertia.ir.guarded_boot_view import guarded_boot_worker_8616

    with native_import_request_8616(), function_worker_gc_policy_8616(), guarded_boot_worker_8616(project):
        return _DecompileRun8616(
            project, cfg, function, timeout, api_style, binary_path, cod_metadata, synthetic_globals, lst_metadata, enable_structured_simplify, enable_postprocess, allow_isolated_retry, deadline, failure_family_state,
        ).run_8616()


@cython.cclass
class _DecompileRun8616:
    """State for one ``_decompile_function`` run; phases preserve the original order."""
    _ = cython.declare(object, visibility = "public")
    _dump_root = cython.declare(object, visibility = "public")
    _live_snapshot = cython.declare(object, visibility = "public")
    _pre_helper_format_text = cython.declare(object, visibility = "public")
    _regenerated = cython.declare(object, visibility = "public")
    _rehydrated = cython.declare(object, visibility = "public")
    _stack_lowering_already_attempted = cython.declare(object, visibility = "public")
    active_func_addr = cython.declare(object, visibility = "public")
    after_calls = cython.declare(object, visibility = "public")
    after_late_dce_calls = cython.declare(object, visibility = "public")
    after_materialized = cython.declare(object, visibility = "public")
    after_missing = cython.declare(object, visibility = "public")
    after_safe_dce_calls = cython.declare(object, visibility = "public")
    alias_facts = cython.declare(object, visibility = "public")
    allow_isolated_retry = cython.declare(object, visibility = "public")
    annotation_project = cython.declare(object, visibility = "public")
    api_style = cython.declare(object, visibility = "public")
    arg_state = cython.declare(object, visibility = "public")
    arity_deficit_for_retry = cython.declare(object, visibility = "public")
    before_calls = cython.declare(object, visibility = "public")
    before_late_dce_calls = cython.declare(object, visibility = "public")
    before_materialized = cython.declare(object, visibility = "public")
    before_missing = cython.declare(object, visibility = "public")
    before_safe_dce_calls = cython.declare(object, visibility = "public")
    best_payload = cython.declare(object, visibility = "public")
    best_rendered_text = cython.declare(object, visibility = "public")
    best_score = cython.declare(object, visibility = "public")
    best_status = cython.declare(object, visibility = "public")
    best_text = cython.declare(object, visibility = "public")
    binary_path = cython.declare(object, visibility = "public")
    block_count = cython.declare(object, visibility = "public")
    bounded_stack_result = cython.declare(object, visibility = "public")
    byte_count = cython.declare(object, visibility = "public")
    cached_rendered_text = cython.declare(object, visibility = "public")
    call_args_render_refresh_required = cython.declare(object, visibility = "public")
    call_loss_guard_active = cython.declare(object, visibility = "public")
    candidate_score = cython.declare(object, visibility = "public")
    candidate_text = cython.declare(object, visibility = "public")
    cfg = cython.declare(object, visibility = "public")
    cfunc = cython.declare(object, visibility = "public")
    cfunc_dynamic = cython.declare(object, visibility = "public")
    cfunc_repr = cython.declare(object, visibility = "public")
    changed = cython.declare(object, visibility = "public")
    clinic_failure = cython.declare(object, visibility = "public")
    cod_metadata = cython.declare(object, visibility = "public")
    codegen_dynamic = cython.declare(object, visibility = "public")
    compare_register_global_changed = cython.declare(object, visibility = "public")
    current_func_addr = cython.declare(object, visibility = "public")
    deadline = cython.declare(object, visibility = "public")
    debug_call_addr = cython.declare(object, visibility = "public")
    dec = cython.declare(object, visibility = "public")
    decompiler_options = cython.declare(object, visibility = "public")
    detail = cython.declare(object, visibility = "public")
    direct_global_instruction_result = cython.declare(object, visibility = "public")
    direct_global_store_changed = cython.declare(object, visibility = "public")
    direct_stack_instruction_result = cython.declare(object, visibility = "public")
    dynamic_codegen = cython.declare(object, visibility = "public")
    effective_cod_metadata = cython.declare(object, visibility = "public")
    enable_postprocess = cython.declare(object, visibility = "public")
    enable_structured_simplify = cython.declare(object, visibility = "public")
    evidence_recovered_c = cython.declare(object, visibility = "public")
    evidence_recovery_is_proven = cython.declare(object, visibility = "public")
    expected_call_guard_active = cython.declare(object, visibility = "public")
    expected_non_prologue_calls = cython.declare(tuple, visibility = "public")
    expr_collapse_depth = cython.declare(object, visibility = "public")
    failure_family_state = cython.declare(object, visibility = "public")
    failure_snapshot = cython.declare(object, visibility = "public")
    fallback_candidates = cython.declare(object, visibility = "public")
    fallback_snapshot = cython.declare(object, visibility = "public")
    fast_forced = cython.declare(object, visibility = "public")
    final_callsite_changed = cython.declare(object, visibility = "public")
    final_direct_instruction_result = cython.declare(object, visibility = "public")
    final_stack_stats = cython.declare(object, visibility = "public")
    fold_values_cod_outlier = cython.declare(object, visibility = "public")
    force_codegen_regeneration = cython.declare(object, visibility = "public")
    forced_template = cython.declare(object, visibility = "public")
    formatted = cython.declare(object, visibility = "public")
    function = cython.declare(object, visibility = "public")
    function_has_call_evidence = cython.declare(object, visibility = "public")
    function_info = cython.declare(object, visibility = "public")
    had_dirty_value_reads_attr = cython.declare(object, visibility = "public")
    had_storage_free_dirty_attr = cython.declare(object, visibility = "public")
    helper_guard_active = cython.declare(object, visibility = "public")
    indexed_segmented_global_changed = cython.declare(object, visibility = "public")
    isolated_retry_budget_exhausted = cython.declare(cython.bint, visibility = "public")
    iter_changed = cython.declare(object, visibility = "public")
    large_x86_16_function = cython.declare(object, visibility = "public")
    late_ast_cleanup_result = cython.declare(object, visibility = "public")
    late_compare_register_global_changed = cython.declare(object, visibility = "public")
    late_dce_changed = cython.declare(object, visibility = "public")
    late_declaration_prune_changed = cython.declare(object, visibility = "public")
    late_direct_global_store_changed = cython.declare(object, visibility = "public")
    late_direct_instruction_result = cython.declare(object, visibility = "public")
    late_indexed_segmented_global_changed = cython.declare(object, visibility = "public")
    late_loop_body_repair_changed = cython.declare(object, visibility = "public")
    late_lowering_changed = cython.declare(object, visibility = "public")
    late_segmented_global_load_changed = cython.declare(object, visibility = "public")
    layer_dump_state = cython.declare(object, visibility = "public")
    loop_body_repair_changed = cython.declare(object, visibility = "public")
    lst_metadata = cython.declare(object, visibility = "public")
    marker_summary = cython.declare(object, visibility = "public")
    messages = cython.declare(object, visibility = "public")
    metadata_repairs = cython.declare(object, visibility = "public")
    missing_calls_for_retry = cython.declare(object, visibility = "public")
    no_call_helper_guard = cython.declare(object, visibility = "public")
    partial_payload = cython.declare(object, visibility = "public")
    partial_text = cython.declare(object, visibility = "public")
    pass_name = cython.declare(object, visibility = "public")
    pointer_memory_contract_active = cython.declare(object, visibility = "public")
    post_arity_score = cython.declare(object, visibility = "public")
    post_score = cython.declare(object, visibility = "public")
    post_switch_cleanup_result = cython.declare(object, visibility = "public")
    post_switch_dce_result = cython.declare(object, visibility = "public")
    postprocess_already_lowered_stack_moves = cython.declare(object, visibility = "public")
    postprocess_semantic_changed = cython.declare(object, visibility = "public")
    postprocess_semantic_contract_active = cython.declare(object, visibility = "public")
    pre_arity_score = cython.declare(object, visibility = "public")
    pre_block_count = cython.declare(object, visibility = "public")
    pre_byte_count = cython.declare(object, visibility = "public")
    pre_final_text_cleanup = cython.declare(object, visibility = "public")
    pre_rewrite_text = cython.declare(object, visibility = "public")
    pre_score = cython.declare(object, visibility = "public")
    prev_disable_ail_narrowing = cython.declare(object, visibility = "public")
    prev_disable_complex_expr_scan = cython.declare(object, visibility = "public")
    prev_fast_block_peephole = cython.declare(object, visibility = "public")
    previous_dirty_value_reads = cython.declare(object, visibility = "public")
    previous_storage_free_dirty = cython.declare(object, visibility = "public")
    previous_validated_payload = cython.declare(object, visibility = "public")
    profile = cython.declare(object, visibility = "public")
    profile_info = cython.declare(object, visibility = "public")
    project = cython.declare(object, visibility = "public")
    quality = cython.declare(object, visibility = "public")
    recovery_coverage = cython.declare(object, visibility = "public")
    recurrence_rebound = cython.declare(object, visibility = "public")
    regenerated = cython.declare(object, visibility = "public")
    rehydrate_metadata = cython.declare(object, visibility = "public")
    rejected_passes = cython.declare(object, visibility = "public")
    remaining = cython.declare(object, visibility = "public")
    render_refresh_required = cython.declare(object, visibility = "public")
    rendered_text = cython.declare(object, visibility = "public")
    repeat_reason = cython.declare(object, visibility = "public")
    replay_changed = cython.declare(object, visibility = "public")
    retried = cython.declare(object, visibility = "public")
    retry_for_call_semantics = cython.declare(object, visibility = "public")
    retry_payload = cython.declare(object, visibility = "public")
    retry_score = cython.declare(object, visibility = "public")
    retry_status = cython.declare(object, visibility = "public")
    rewrite_codegen = cython.declare(object, visibility = "public")
    rewrite_pass_names = cython.declare(object, visibility = "public")
    rewrite_passes = cython.declare(object, visibility = "public")
    safe_dce_changed = cython.declare(object, visibility = "public")
    segmented_global_load_changed = cython.declare(object, visibility = "public")
    semantic_call_helper_names = cython.declare(object, visibility = "public")
    semantic_materialization_active = cython.declare(object, visibility = "public")
    seqnode_replay_finalize_result = cython.declare(object, visibility = "public")
    sidecar_free_for_rewrite_gate = cython.declare(object, visibility = "public")
    simplified_formatted = cython.declare(object, visibility = "public")
    small_function = cython.declare(object, visibility = "public")
    snapshot = cython.declare(object, visibility = "public")
    stack_local_candidates = cython.declare(object, visibility = "public")
    stack_lowering_dirty = cython.declare(object, visibility = "public")
    stack_node_state = cython.declare(object, visibility = "public")
    stack_probe_fact_stats = cython.declare(object, visibility = "public")
    stack_semantics_changed = cython.declare(object, visibility = "public")
    stale_record = cython.declare(object, visibility = "public")
    stats_obj = cython.declare(object, visibility = "public")
    synthetic_globals = cython.declare(object, visibility = "public")
    tail_validation_cache_passed = cython.declare(object, visibility = "public")
    tail_validation_complete_for_rewrite_gate = cython.declare(object, visibility = "public")
    tail_validation_failed_for_rewrite_gate = cython.declare(object, visibility = "public")
    tail_validation_snapshot_for_rewrite_gate = cython.declare(object, visibility = "public")
    timeout = cython.declare(object, visibility = "public")
    timeout_payload = cython.declare(object, visibility = "public")
    timeout_stage = cython.declare(object, visibility = "public")
    tiny_core_guard = cython.declare(object, visibility = "public")
    trusted_core_cfunc = cython.declare(object, visibility = "public")
    trusted_core_snapshot = cython.declare(object, visibility = "public")
    trusted_core_tail_snapshot = cython.declare(object, visibility = "public")
    typed_switch_finalize_result = cython.declare(object, visibility = "public")
    validated_snapshot = cython.declare(object, visibility = "public")
    width_stats = cython.declare(object, visibility = "public")

    def __init__(self, project: angr.Project, cfg: Any, function: Any, timeout: cython.longlong,
                 api_style: object, binary_path: Path | None = None,
                 cod_metadata: CODProcMetadata | None = None,
                 synthetic_globals: object = None,
                 lst_metadata: LSTMetadata | None = None,
                 enable_structured_simplify: cython.bint = True, enable_postprocess: cython.bint = True,
                 allow_isolated_retry: cython.bint = True, deadline: float | None = None,
                 failure_family_state: FailureFamilyState | None = None) -> None:
        """Store the run parameters as fields used across phases."""
        self.project = project
        self.cfg = cfg
        self.function = function
        self.timeout = timeout
        self.api_style = api_style
        self.binary_path = binary_path
        self.cod_metadata = cod_metadata
        self.synthetic_globals = synthetic_globals
        self.lst_metadata = lst_metadata
        self.enable_structured_simplify = enable_structured_simplify
        self.enable_postprocess = enable_postprocess
        self.allow_isolated_retry = allow_isolated_retry
        self.deadline = deadline
        self.failure_family_state = failure_family_state
        self._: Any = None
        self._dump_root: Any = None
        self._live_snapshot: Any = None
        self._pre_helper_format_text: Any = None
        self._regenerated: Any = None
        self._rehydrated: Any = None
        self._stack_lowering_already_attempted: Any = None
        self.active_func_addr: Any = None
        self.after_calls: Any = None
        self.after_late_dce_calls: Any = None
        self.after_materialized: Any = None
        self.after_missing: Any = None
        self.after_safe_dce_calls: Any = None
        self.alias_facts: Any = None
        self.annotation_project: Any = None
        self.arg_state: Any = None
        self.arity_deficit_for_retry: Any = None
        self.before_calls: Any = None
        self.before_late_dce_calls: Any = None
        self.before_materialized: Any = None
        self.before_missing: Any = None
        self.before_safe_dce_calls: Any = None
        self.best_payload: Any = None
        self.best_rendered_text: Any = None
        self.best_score: Any = None
        self.best_status: Any = None
        self.best_text: Any = None
        self.block_count: Any = None
        self.bounded_stack_result: Any = None
        self.byte_count: Any = None
        self.cached_rendered_text: Any = None
        self.call_args_render_refresh_required: Any = None
        self.call_loss_guard_active: Any = None
        self.candidate_score: Any = None
        self.candidate_text: Any = None
        self.cfunc: Any = None
        self.cfunc_dynamic: Any = None
        self.cfunc_repr: Any = None
        self.changed: Any = None
        self.clinic_failure: Any = None
        self.codegen_dynamic: Any = None
        self.compare_register_global_changed: Any = None
        self.current_func_addr: Any = None
        self.debug_call_addr: Any = None
        self.dec: Any = None
        self.decompiler_options: Any = None
        self.detail: Any = None
        self.direct_global_instruction_result: Any = None
        self.direct_global_store_changed: Any = None
        self.direct_stack_instruction_result: Any = None
        self.dynamic_codegen: Any = None
        self.effective_cod_metadata: Any = None
        self.evidence_recovered_c: Any = None
        self.evidence_recovery_is_proven: Any = None
        self.expected_call_guard_active: Any = None

        self.expr_collapse_depth: Any = None
        self.failure_snapshot: Any = None
        self.fallback_candidates: Any = None
        self.fallback_snapshot: Any = None
        self.fast_forced: Any = None
        self.final_callsite_changed: Any = None
        self.final_direct_instruction_result: Any = None
        self.final_stack_stats: Any = None
        self.fold_values_cod_outlier: Any = None
        self.force_codegen_regeneration: Any = None
        self.forced_template: Any = None
        self.formatted: Any = None
        self.function_has_call_evidence: Any = None
        self.function_info: Any = None
        self.had_dirty_value_reads_attr: Any = None
        self.had_storage_free_dirty_attr: Any = None
        self.helper_guard_active: Any = None
        self.indexed_segmented_global_changed: Any = None
        self.isolated_retry_budget_exhausted: cython.bint = False
        self.iter_changed: Any = None
        self.large_x86_16_function: Any = None
        self.late_ast_cleanup_result: Any = None
        self.late_compare_register_global_changed: Any = None
        self.late_dce_changed: Any = None
        self.late_declaration_prune_changed: Any = None
        self.late_direct_global_store_changed: Any = None
        self.late_direct_instruction_result: Any = None
        self.late_indexed_segmented_global_changed: Any = None
        self.late_loop_body_repair_changed: Any = None
        self.late_lowering_changed: Any = None
        self.late_segmented_global_load_changed: Any = None
        self.layer_dump_state: Any = None
        self.loop_body_repair_changed: Any = None
        self.marker_summary: Any = None
        self.messages: Any = None
        self.metadata_repairs: Any = None
        self.missing_calls_for_retry: Any = None
        self.no_call_helper_guard: Any = None
        self.partial_payload: Any = None
        self.partial_text: Any = None
        self.pass_name: Any = None
        self.pointer_memory_contract_active: Any = None
        self.post_arity_score: Any = None
        self.post_score: Any = None
        self.post_switch_cleanup_result: Any = None
        self.post_switch_dce_result: Any = None
        self.postprocess_already_lowered_stack_moves: Any = None
        self.postprocess_semantic_changed: Any = None
        self.postprocess_semantic_contract_active: Any = None
        self.pre_arity_score: Any = None
        self.pre_block_count: Any = None
        self.pre_byte_count: Any = None
        self.pre_final_text_cleanup: Any = None
        self.pre_rewrite_text: Any = None
        self.pre_score: Any = None
        self.prev_disable_ail_narrowing: Any = None
        self.prev_disable_complex_expr_scan: Any = None
        self.prev_fast_block_peephole: Any = None
        self.previous_dirty_value_reads: Any = None
        self.previous_storage_free_dirty: Any = None
        self.previous_validated_payload: Any = None
        self.profile: Any = None
        self.profile_info: Any = None
        self.quality: Any = None
        self.recovery_coverage: Any = None
        self.recurrence_rebound: Any = None
        self.regenerated: Any = None
        self.rehydrate_metadata: Any = None
        self.rejected_passes: Any = None
        self.remaining: Any = None
        self.render_refresh_required: Any = None
        self.rendered_text: Any = None
        self.repeat_reason: Any = None
        self.replay_changed: Any = None
        self.retried: Any = None
        self.retry_for_call_semantics: Any = None
        self.retry_payload: Any = None
        self.retry_score: Any = None
        self.retry_status: Any = None

        self.rewrite_pass_names: Any = None

        self.safe_dce_changed: Any = None
        self.segmented_global_load_changed: Any = None
        self.semantic_call_helper_names: Any = None
        self.semantic_materialization_active: Any = None
        self.seqnode_replay_finalize_result: Any = None
        self.sidecar_free_for_rewrite_gate: Any = None
        self.simplified_formatted: Any = None
        self.small_function: Any = None
        self.snapshot: Any = None
        self.stack_local_candidates: Any = None
        self.stack_lowering_dirty: Any = None
        self.stack_node_state: Any = None
        self.stack_probe_fact_stats: Any = None
        self.stack_semantics_changed: Any = None
        self.stale_record: Any = None
        self.stats_obj: Any = None
        self.tail_validation_cache_passed: Any = None
        self.tail_validation_complete_for_rewrite_gate: Any = None
        self.tail_validation_failed_for_rewrite_gate: Any = None
        self.tail_validation_snapshot_for_rewrite_gate: Any = None
        self.timeout_payload: Any = None
        self.timeout_stage: Any = None
        self.tiny_core_guard: Any = None
        self.trusted_core_cfunc: Any = None
        self.trusted_core_snapshot: Any = None
        self.trusted_core_tail_snapshot: Any = None
        self.typed_switch_finalize_result: Any = None
        self.validated_snapshot: Any = None
        self.width_stats: Any = None

    @cython.ccall
    def run_8616(self) -> object:
        """Run decompilation phases in the original order, propagating early exits."""
        result: object
        result = self._run_phases_8616((
            self.phase_setup_8616,
            self.phase_prep_span_8616,
            self.phase_guards_8616,
        ))
        if result is not None:
            return result
        # The native census compares exact IR through the final snapshot.
        # Keep the same function's CFG-proven flag omissions across relifts.
        with contextlib.ExitStack() as scopes:
            with _analysis_timeout(self._remaining_timeout()):
                scopes.enter_context(active_status_flag_lift_context_8616(self.project, self.function))
            return self._run_lifted_phases_8616()

    @cython.ccall
    def _run_lifted_phases_8616(self) -> object:
        """Run the initial lift and all consumers under one function policy."""
        result: object
        result = self._run_phases_8616((
            self.phase_decompiler_run_8616,
            self.phase_no_postprocess_lane_8616,
            self.phase_postprocess_setup_8616,
            self.phase_rewrite_registry_8616,
            self.phase_rewrite_dispatch_8616,
        ))
        if result is not None:
            return result
        result = self._run_phases_8616((
            self.phase_rewrite_loop_8616,
            self.phase_callsite_guard_8616,
            self.phase_late_lowering_8616,
            self.phase_cleanup_finalize_8616,
            self.phase_render_refresh_8616,
            self.phase_emit_retry_8616,
            self.phase_text_normalize_8616,
            self.phase_final_cleanup_8616,
        ))
        if result is not None:
            return result
        result = self.phase_finish_8616()
        assert result is not None
        return result

    @cython.ccall
    def _run_phases_8616(
        self, phases: object
    ) -> object:
        """Run phase methods until one returns a result."""
        result: object
        phase: object
        for phase in phases:
            # Bound phase methods are dynamic Cython method objects; the method
            # name labels the span.
            with span("cli.phase", phase=getattr(phase, "__name__", "phase")):
                result = phase()
            if result is not None:
                return result
        return None

    @cython.ccall
    def phase_setup_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 3558-3604."""
        attach_lst_metadata_to_project(self.project, self.lst_metadata)
        typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
        self.current_func_addr = function_original_addr(self.function)
        self.active_func_addr = getattr(self.project, "_inertia_tv_active_function_addr", None)
        if operator.ne(self.active_func_addr, self.current_func_addr):
            typing.cast(typing.Any, self.project)._inertia_last_tail_validation_snapshot = None
        typing.cast(typing.Any, self.project)._inertia_tv_active_function_addr = self.current_func_addr
        self.layer_dump_state = _get_layer_dump_state(self.project, self.function)
        if self.layer_dump_state and _layer_dump_enabled(self.project):
            self._dump_root = Path(self.layer_dump_state["root"]).parent
            if operator.ne(getattr(self.project, "_inertia_dump_root_printed", None), str(self._dump_root)):
                print(f"[dbg] layer dump: {self.layer_dump_state['root']}", file=sys.stderr)
                typing.cast(typing.Any, self.project)._inertia_dump_root_printed = str(self._dump_root)
        self.effective_cod_metadata = self.cod_metadata or _sidecar_cod_metadata_for_function(
            self.project,
            self.function,
            self.binary_path,
            self.lst_metadata,
        )
        self.recovery_coverage = collect_exact_instruction_coverage_8616(
            self.project,
            self.function,
            self.effective_cod_metadata,
        )
        assert_exact_instruction_coverage_8616(self.recovery_coverage)
        self.evidence_recovered_c = recover_counted_stack_loop_c_8616(self.project, self.function)
        self.evidence_recovery_is_proven = False
        if self.evidence_recovered_c is None:
            self.evidence_recovered_c = recover_32bit_compare_c_8616(self.project, self.function)
            self.evidence_recovery_is_proven = self.evidence_recovered_c is not None
        self.fast_forced = _forced_function_template(getattr(self.function, "name", None), self.binary_path, self.api_style)
        if (
            getattr(self.function, "name", None)
            in {
                "_ConfigCrts",
                "_rotate_pt",
                "fold_values",
                "_MousePOS",
                "_dos_loadOverlay",
                "dos_loadOverlay",
                "_dos_runProgram",
                "dos_runProgram",
            }
            and self.fast_forced is not None
        ):
            typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
            return "ok", self.fast_forced
        return None

    @cython.ccall
    def phase_prep_span_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 3605-3663."""
        with span("decompile.prep", addr=hex(self.current_func_addr), name=getattr(self.function, "name", None)):  # noqa: SIM117
            with DECOMPILATION_PREP_LOCK:
                self.pre_block_count, self.pre_byte_count = _function_complexity(self.function)
                typing.cast(typing.Any, self.project)._inertia_skip_normalize_for_tiny_core = bool(self.pre_block_count <= 1 and self.pre_byte_count <= 0x80)
                self.annotation_project = getattr(self.function, "project", self.project)
                _apply_function_annotations_for_active_and_original_8616(
                    self.annotation_project,
                    self.binary_path,
                    self.lst_metadata,
                    self.function,
                    cod_metadata=self.effective_cod_metadata,
                    synthetic_globals=self.synthetic_globals,
                )
                if self.annotation_project is not self.project:
                    _apply_function_annotations_for_active_and_original_8616(
                        self.project,
                        self.binary_path,
                        self.lst_metadata,
                        self.function,
                        cod_metadata=self.effective_cod_metadata,
                        synthetic_globals=self.synthetic_globals,
                    )
                _sync_recovered_function_metadata_from_kb_8616(self.project, self.function)
                _prepare_function_for_decompilation(self.project, self.function, self.effective_cod_metadata)
                seed_calling_conventions(self.cfg)
                _sync_recovered_function_metadata_from_kb_8616(self.project, self.function)
                self.block_count, self.byte_count = _function_complexity(self.function)
                self.profile = _function_decompilation_profile(self.function, self.block_count, self.byte_count)
                self.function_info = getattr(self.function, "info", None)
                if isinstance(self.function_info, MutableMapping):
                    self.profile_info = self.function_info.setdefault("x86_16_decompilation_profile", {})
                    self.profile_info.update(self.profile)
                self.decompiler_options = _preferred_decompiler_options(
                    self.block_count,
                    self.byte_count,
                    wrapper_like=bool(self.profile.get("wrapper_like")),
                    tiny_single_call_helper=bool(self.profile.get("tiny_single_call_helper")),
                    no_call_helper=bool(
                        self.block_count <= 24
                        and self.byte_count <= 0x180
                        and _profile_int_8616(self.profile, "call_site_count") == 0
                        and _profile_int_8616(self.profile, "internal_call_count") == 0
                        and _profile_int_8616(self.profile, "stack_probe_call_count") == 0
                    ),
                    disable_dead_memdefs=bool(self.project.arch.name == "86_16"),
                    large_16bit_function=bool(
                        self.project.arch.name == "86_16" and self.block_count >= 64 and self.byte_count >= 0x180
                    ),
                )
                if self.project.arch.name == "86_16":
                    self.decompiler_options = enforce_x86_16_clinic_options_8616(
                        self.decompiler_options, function=self.function
                    )
                self.expr_collapse_depth = _preferred_expr_collapse_depth(
                    self.block_count,
                    self.byte_count,
                    wrapper_like=bool(self.profile.get("wrapper_like")),
                    tiny_single_call_helper=bool(self.profile.get("tiny_single_call_helper")),
                )
        return None

    @cython.ccall
    def phase_guards_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 3664-3690."""
        self.tiny_core_guard = bool(
            self.profile.get("wrapper_like")
            or self.profile.get("tiny_single_call_helper")
            or (self.block_count <= 1 and self.byte_count <= 0x20)
        )
        self.no_call_helper_guard = bool(
            self.block_count <= 16
            and self.byte_count <= 0x180
            and _profile_int_8616(self.profile, "call_site_count") == 0
            and _profile_int_8616(self.profile, "internal_call_count") == 0
            and _profile_int_8616(self.profile, "stack_probe_call_count") == 0
        )
        self.helper_guard_active = bool(self.tiny_core_guard or self.no_call_helper_guard)
        self.prev_disable_ail_narrowing = getattr(self.project, "_inertia_disable_ail_narrowing", False)
        self.prev_disable_complex_expr_scan = getattr(self.project, "_inertia_disable_complex_expr_scan", False)
        self.prev_fast_block_peephole = getattr(self.project, "_inertia_fast_block_peephole", False)
        if self.tiny_core_guard:
            typing.cast(typing.Any, self.project)._inertia_disable_ail_narrowing = True
            typing.cast(typing.Any, self.project)._inertia_disable_complex_expr_scan = True
            typing.cast(typing.Any, self.project)._inertia_fast_block_peephole = True
        elif self.no_call_helper_guard:
            # Arithmetic/memory helpers with no calls often blow up peephole
            # expression scanning cost. Keep semantic simplification enabled
            # while using the bounded x86-16 peephole path.
            typing.cast(typing.Any, self.project)._inertia_disable_complex_expr_scan = True
            typing.cast(typing.Any, self.project)._inertia_fast_block_peephole = True
        return None

    @cython.ccall
    def phase_decompiler_run_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 3904-4201."""
        result: object
        self.dec = None
        result = self._decompiler_attempt_8616()
        if result is not None:
            return result
        result = self._decompiler_post_run_lane_8616()
        if result is not None:
            return result
        return self._decompiler_codegen_none_lane_8616()

    @cython.ccall
    def _decompiler_attempt_8616(self) -> object:
        """Run the guarded decompiler attempt and its exception lanes."""
        _stop: object
        try:
            with (  # noqa: SIM117
                active_structuring_function_8616(self.project, self.function),
                _guard_angr_basepointeroffset_codegen_support(),
                _guard_angr_analysis_hard_failure_passthrough(),
            ):
                with _guard_angr_peephole_expr_bitwidth_assertion(self.project):
                    with _guard_angr_variable_recovery_binop_sub_size_mismatch(self.project):
                        with _guard_angr_ail_narrowing(self.project):
                            with _guard_angr_clinic_stage_markers(self.project):
                                with _guard_angr_fast_post_ssa_8616(self.project):
                                    with _guard_angr_structurer_codegen_timing(self.project):
                                        with _guard_angr_tail_validation_collection_timing():
                                            with _guard_angr_structuring_codegen_internal_timing():
                                                with _guard_angr_structuring_seqnode_stage_probe(self.project):
                                                    with _guard_angr_pre_codegen_seqnode_probe(self.project):  # noqa: SIM117
                                                        with (
                                                            _analysis_timeout(self._remaining_timeout()),
                                                            active_status_flag_lift_context_8616(self.project, self.function),
                                                        ):
                                                            with span(
                                                                "decompile.angr_core",
                                                                addr=hex(self.current_func_addr),
                                                                # Dynamic angr/codegen compatibility boundary.
                                                                name=getattr(self.function, "name", None),
                                                                blocks=self.block_count,
                                                                bytes=self.byte_count,
                                                            ):
                                                                if self.decompiler_options is None:
                                                                    self.dec = self.project.analyses.Decompiler(
                                                                        self.function,
                                                                        cfg=self.cfg,
                                                                        kb=self.cfg.kb,
                                                                        expr_collapse_depth=self.expr_collapse_depth,
                                                                    )
                                                                else:
                                                                    self.dec = self.project.analyses.Decompiler(
                                                                        self.function,
                                                                        cfg=self.cfg,
                                                                        kb=self.cfg.kb,
                                                                        options=self.decompiler_options,
                                                                        expr_collapse_depth=self.expr_collapse_depth,
                                                                    )
                                                    _stop = self._decompiler_codegen_empty_stop_8616()
                                                    if _stop is not None:
                                                        return _stop
        except _AnalysisTimeout:
            return self._decompiler_timeout_lane_8616()
        except PipelineHardError:
            # Terminal pipeline contract failure: skip identical-invariant
            # retries and let the top-level boundary emit an honest failure.
            raise
        except Exception as ex:
            typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
            if os.environ.get("INERTIA_DEBUG_DECOMPILER_ERRORS_TRACEBACK"):
                traceback.print_exc(file=sys.stderr)
            return "error", str(ex)
        finally:
            if self.helper_guard_active:
                typing.cast(typing.Any, self.project)._inertia_disable_ail_narrowing = self.prev_disable_ail_narrowing
                typing.cast(typing.Any, self.project)._inertia_disable_complex_expr_scan = self.prev_disable_complex_expr_scan
                typing.cast(typing.Any, self.project)._inertia_fast_block_peephole = self.prev_fast_block_peephole
        return None

    @cython.ccall
    def _decompiler_codegen_empty_stop_8616(self) -> object:
        """Stop the attempt early when the selected structurer produced no codegen."""
        if self.dec.codegen is None:
            self.failure_snapshot = build_failure_family_snapshot(
                status="empty",
                failure_stage=getattr(
                    self.project, "_inertia_decompiler_stage", None
                ),
                fallback_kind="structurer_retry",
                tail_validation_verdict="uncollected",
                artifact_path=f"{function_original_addr(self.function):#x}:{self.function.name}",
            )
            self.repeat_reason = remember_failure_family_candidate(
                self.failure_family_state,
                self.failure_snapshot,
            )
            if self.repeat_reason is not None:
                record_failure_family_retry_stop(
                    self.failure_family_state, self.failure_snapshot
                )
            self.detail = "Decompiler did not produce code."
            self.messages = self._analysis_log_messages(self.dec)
            if self.messages:
                self.detail += " angr details: " + "; ".join(self.messages[:3])
            if getattr(self.dec, "clinic", None) is None:
                self.detail += " clinic=None."
                self.clinic_failure = self._clinic_failure_detail()
                if self.clinic_failure is not None:
                    self.detail += f" {self.clinic_failure}."
            _emit_direct_addr_stage_bundle_8616(
                self.project,
                self.function,
                binary_path=self.binary_path,
                cod_metadata=self.effective_cod_metadata,
                lst_metadata=self.lst_metadata,
                family_label=self.failure_snapshot.label(),
                lane="structurer_retry",
                detail=self.detail,
                repeat_reason=self.repeat_reason,
                layer_dump_state=self.layer_dump_state,
                messages=tuple(self.messages),
            )
            print(
                f"[dbg] stop: {self.repeat_reason}; lane=structurer_retry",
                flush=True,
            )
            typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
            return "empty", self.detail
        logging.getLogger(__name__).debug(
            "Selected decompiler structurer produced no code for %s; stopping same-family retry.",
            self.function,
        )
        print(
            f"[dbg] Decompiler returned for {hex(self.function.addr)}",
            file=sys.stderr,
            flush=True,
        )
        return None

    @cython.ccall
    def _decompiler_timeout_lane_8616(self) -> object:
        """Handle ``_AnalysisTimeout``: recover validated/partial payload or build the timeout result."""
        self.previous_validated_payload = self._validated_payload_from_project_record_8616()
        if self.previous_validated_payload is not None:
            return "ok", self.previous_validated_payload
        self.partial_payload = None
        self._decompiler_timeout_partial_payload_8616()
        typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = self.partial_payload
        if isinstance(self.partial_payload, str) and _partial_timeout_payload_is_validated_8616(self.project, self.partial_payload):
            return "ok", self.partial_payload
        self.timeout_stage = getattr(self.project, "_inertia_decompiler_stage", None)
        print(
            f"[dbg] {self.function.addr:#x} {self.function.name} TIMEOUT stage={self.timeout_stage}", file=sys.stderr, flush=True
        )
        self._decompiler_timeout_stage_detail_8616()
        if self.detail is None:
            return "timeout", f"Timed out after {self.timeout}s."
        self.timeout_payload = f"Timed out after {self.timeout}s {self.detail}."
        if self.timeout_stage == "structuring" or (
            isinstance(self.timeout_stage, str) and self.timeout_stage.startswith("structuring:")
        ):
            # A structurer timeout means no validated C contract exists;
            # make that state explicit instead of exposing a bare timing
            # sentence that callers could mistake for a usable fallback.
            self.timeout_payload += " Decompiler produced unresolved IR-shaped C."
        return "timeout", self.timeout_payload

    @cython.ccall
    def _decompiler_timeout_stage_detail_8616(self) -> None:
        """Map the recorded decompiler stage to a human detail phrase."""
        if self.timeout_stage == "core":
            self.detail = "during core decompilation"
        elif isinstance(self.timeout_stage, str) and self.timeout_stage.startswith("core:clinic:"):
            self.detail = f"during {self.timeout_stage.split(':', 1)[1].replace(':', ' ')}"
        elif isinstance(self.timeout_stage, str) and self.timeout_stage.startswith("structuring:"):
            self.detail = f"during x86-16 structuring pass {self.timeout_stage.split(':', 1)[1]}"
        elif self.timeout_stage == "structuring":
            self.detail = "during x86-16 structuring"
        elif isinstance(self.timeout_stage, str) and self.timeout_stage.startswith("postprocess:"):
            self.detail = f"during x86-16 postprocess pass {self.timeout_stage.split(':', 1)[1]}"
        elif self.timeout_stage == "postprocess":
            self.detail = "during x86-16 postprocess"
        else:
            self.detail = None

    @cython.ccall
    def _decompiler_timeout_partial_payload_8616(self) -> None:
        """Recover the best partial codegen payload recorded before the timeout."""
        if self.dec is not None and getattr(self.dec, "codegen", None) is not None:
            if getattr(getattr(self.project, "arch", None), "name", None) == "86_16":
                try:
                    if not getattr(self.dec.codegen, "_inertia_semantic_facts_transferred", False):
                        transfer_semantic_alias_facts_to_codegen_8616(self.project, self.dec.codegen)
                    self.alias_facts = getattr(self.dec.codegen, "_inertia_semantic_alias_facts", None)
                    self.stack_semantics_changed = False
                    if self.alias_facts:
                        self.before_materialized = int(
                            getattr(self.dec.codegen, "_inertia_semantic_stack_materialized_count", 0) or 0
                        )
                        lower_stack_accesses_from_alias_facts_8616(self.dec.codegen, self.alias_facts)
                        self.after_materialized = int(
                            getattr(self.dec.codegen, "_inertia_semantic_stack_materialized_count", 0) or 0
                        )
                        self.stack_semantics_changed = (
                            self.stack_semantics_changed or self.after_materialized > self.before_materialized
                        )
                    self.stack_semantics_changed = (
                        bool(lower_stable_ss_linear_stack_dereferences_8616(self.dec.codegen, project=self.project))
                        or self.stack_semantics_changed
                    )
                    if self.stack_semantics_changed:
                        typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                except PipelineHardError:
                    raise
                except Exception as ex:
                    logging.getLogger(__name__).debug(
                        "Partial-timeout stack semantic priming failed at function=%#x: %s",
                        function_original_addr(self.function),
                        ex,
                    )
            self._remember_tail_validation_snapshot(self.dec.codegen)
            self.rendered_text, self._ = _regenerate_codegen_text_safely(
                self.dec.codegen,
                context=f"{hex(self.function.addr)} {self.function.name} (partial timeout)",
            )
            self.partial_payload = _format_minimal_codegen_output(
                self.project,
                self.function,
                self.rendered_text,
                self.api_style,
                self.binary_path,
                self.effective_cod_metadata,
            )


    @cython.ccall
    def _decompiler_post_run_lane_8616(self) -> object:
        """Handle the no-dec / message-lane transitions after the attempt."""
        if self.dec is None:
            return "error", "Decompiler analysis completed without a result."

        try:
            self.messages = self._analysis_log_messages(self.dec)
        except Exception:
            self.messages = []
        if self.messages:
            print(
                f"[dbg] decompiler.errors for {function_original_addr(self.function):#x} {self.function.name}: "
                + " | ".join(self.messages[:6]),
                file=sys.stderr,
                flush=True,
            )

        return None

    @cython.ccall
    def _decompiler_codegen_none_lane_8616(self) -> object:
        """Handle the codegen-None lane: retry, diagnostics, and fallbacks."""
        _r: object
        if self.dec.codegen is None:
            self.messages = self._analysis_log_messages(self.dec)
            _r = self._decompiler_codegen_none_isolated_retry_8616()
            if _r is not None:
                return _r
            _r = self._decompiler_codegen_none_options_lane_8616()
            if _r is not None:
                return _r
            self.detail = "Decompiler did not produce code."
            if self.messages:
                self.detail += " angr details: " + "; ".join(self.messages[:3])
            if getattr(self.dec, "clinic", None) is None:
                self.detail += " clinic=None."
                self.clinic_failure = self._clinic_failure_detail()
                if self.clinic_failure is not None:
                    self.detail += f" {self.clinic_failure}."
            if self.isolated_retry_budget_exhausted:
                self.detail += " Isolated retry not attempted: analysis deadline exhausted."
            typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
            return "empty", self.detail
        return None
    @cython.ccall
    def _decompiler_codegen_none_isolated_retry_8616(self) -> object:
        """Retry the empty-codegen lane in an isolated project when policy allows."""
        if self._should_retry_in_isolation(self.dec):
            self.failure_snapshot = build_failure_family_snapshot(
                status="empty",
                failure_stage=getattr(self.project, "_inertia_decompiler_stage", None),
                fallback_kind="isolated_retry",
                tail_validation_verdict="uncollected",
                artifact_path=f"{function_original_addr(self.function):#x}:{self.function.name}",
            )
            self.repeat_reason = remember_failure_family_candidate(
                self.failure_family_state,
                self.failure_snapshot,
            )
            if self.repeat_reason is not None:
                record_failure_family_retry_stop(self.failure_family_state, self.failure_snapshot)
                self.detail = "Decompiler did not produce code."
                if self.messages:
                    self.detail += " angr details: " + "; ".join(self.messages[:3])
                if getattr(self.dec, "clinic", None) is None:
                    self.detail += " clinic=None."
                    self.clinic_failure = self._clinic_failure_detail()
                    if self.clinic_failure is not None:
                        self.detail += f" {self.clinic_failure}."
                _emit_direct_addr_stage_bundle_8616(
                    self.project,
                    self.function,
                    binary_path=self.binary_path,
                    cod_metadata=self.effective_cod_metadata,
                    lst_metadata=self.lst_metadata,
                    family_label=self.failure_snapshot.label(),
                    lane="isolated_retry",
                    detail=self.detail,
                    repeat_reason=self.repeat_reason,
                    layer_dump_state=self.layer_dump_state,
                    messages=tuple(self.messages),
                )
                print(f"[dbg] stop: {self.repeat_reason}; lane=isolated_retry", flush=True)
                typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
                return "empty", self.detail
            advance_failure_family_state(self.failure_family_state)
            self.retried = self._retry_in_isolated_project()
            if self.retried is not None and self.retried[0] == "ok":
                return typing.cast(tuple[str, str] | None, self.retried)
            if self.retried is not None and self.retried[0] != "empty":
                return typing.cast(tuple[str, str] | None, self.retried)
        return None

    @cython.ccall
    def _decompiler_codegen_none_options_lane_8616(self) -> object:
        """Handle the no-options codegen-None lane diagnostics and result."""
        if self.decompiler_options is None:
            self.fallback_snapshot = build_failure_family_snapshot(
                status="empty",
                failure_stage=getattr(self.project, "_inertia_decompiler_stage", None),
                fallback_kind="structurer_retry",
                tail_validation_verdict="uncollected",
                artifact_path=f"{function_original_addr(self.function):#x}:{self.function.name}",
            )
            self.repeat_reason = remember_failure_family_candidate(
                self.failure_family_state,
                self.fallback_snapshot,
            )
            if self.repeat_reason is not None:
                record_failure_family_retry_stop(self.failure_family_state, self.fallback_snapshot)
                self.detail = "Decompiler did not produce code."
                if self.messages:
                    self.detail += " angr details: " + "; ".join(self.messages[:3])
                if getattr(self.dec, "clinic", None) is None:
                    self.detail += " clinic=None."
                    self.clinic_failure = self._clinic_failure_detail()
                    if self.clinic_failure is not None:
                        self.detail += f" {self.clinic_failure}."
                if self.isolated_retry_budget_exhausted:
                    self.detail += " Isolated retry not attempted: analysis deadline exhausted."
                _emit_direct_addr_stage_bundle_8616(
                    self.project,
                    self.function,
                    binary_path=self.binary_path,
                    cod_metadata=self.effective_cod_metadata,
                    lst_metadata=self.lst_metadata,
                    family_label=self.fallback_snapshot.label(),
                    lane="structurer_retry",
                    detail=self.detail,
                    repeat_reason=self.repeat_reason,
                    layer_dump_state=self.layer_dump_state,
                    messages=tuple(self.messages),
                )
                print(f"[dbg] stop: {self.repeat_reason}; lane=structurer_retry", flush=True)
                typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
                return "empty", self.detail
        return None


    @cython.ccall
    def phase_no_postprocess_lane_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 4202-4360."""
        if not self.enable_postprocess:
            self._nonpost_arch_facts_8616()
            self._remember_tail_validation_snapshot(self.dec.codegen)
            self.rendered_text, self._ = _regenerate_codegen_text_safely(
                self.dec.codegen,
                context=f"{hex(self.function.addr)} {self.function.name} (non-optimized)",
            )
            self.formatted = _format_minimal_codegen_output(
                self.project,
                self.function,
                self.rendered_text,
                self.api_style,
                self.binary_path,
                self.effective_cod_metadata,
            )
            self._nonpost_call_arity_replay_8616()
            self.formatted = _normalize_unary_not_shift_precedence_text(self.formatted)
            _emit_c_stage_trace(
                self.project,
                self.function,
                "post-structured-codegen",
                self.formatted,
                layer_dump_state=self.layer_dump_state,
            )
            # ── PIPELINE CONTRACT GATE: enforce closed loop before C emission ──
            try:
                assert_pipeline_contracts_8616(self.dec.codegen)
            except PipelineHardError:
                raise  # let the caller handle it as a real failure

            # ── FINAL EMISSION GATE: forbid ss << 4, stack[, etc. in final C ──
            assert_final_c_quality_8616(
                self.formatted,
                function_addr=function_original_addr(self.function),
            )
            typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
            return "ok", self.formatted
        return None
    @cython.ccall
    def _nonpost_arch_facts_8616(self) -> None:
        """Transfer semantic alias facts and record stack/stats state for the non-postprocess lane."""
        if getattr(getattr(self.project, "arch", None), "name", None) == "86_16":
            try:
                if not getattr(self.dec.codegen, "_inertia_semantic_facts_transferred", False):
                    transfer_semantic_alias_facts_to_codegen_8616(self.project, self.dec.codegen)
                self.alias_facts = getattr(self.dec.codegen, "_inertia_semantic_alias_facts", None)
                self.stack_semantics_changed = False
                if self.alias_facts:
                    self.before_materialized = int(
                        getattr(self.dec.codegen, "_inertia_semantic_stack_materialized_count", 0) or 0
                    )
                    lower_stack_accesses_from_alias_facts_8616(self.dec.codegen, self.alias_facts)
                    self.after_materialized = int(
                        getattr(self.dec.codegen, "_inertia_semantic_stack_materialized_count", 0) or 0
                    )
                    self.stack_semantics_changed = self.stack_semantics_changed or self.after_materialized > self.before_materialized
                self.stack_semantics_changed = (
                    bool(lower_stable_ss_linear_stack_dereferences_8616(self.dec.codegen, project=self.project))
                    or self.stack_semantics_changed
                )
                self.had_storage_free_dirty_attr = hasattr(
                    self.dec.codegen,
                    "_inertia_dce_allow_storage_free_dirty_8616",
                )
                # Dynamic angr/codegen compatibility boundary.
                self.previous_storage_free_dirty = getattr(
                    self.dec.codegen,
                    "_inertia_dce_allow_storage_free_dirty_8616",
                    None,
                )
                self.had_dirty_value_reads_attr = hasattr(
                    self.dec.codegen,
                    "_inertia_dce_allow_dirty_value_reads_8616",
                )
                # Dynamic angr/codegen compatibility boundary.
                self.previous_dirty_value_reads = getattr(
                    self.dec.codegen,
                    "_inertia_dce_allow_dirty_value_reads_8616",
                    None,
                )
                typing.cast(typing.Any, self.dec.codegen)._inertia_dce_allow_storage_free_dirty_8616 = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_dce_allow_dirty_value_reads_8616 = True
                try:
                    self.stack_semantics_changed = (
                        bool(_dead_code_elimination_8616(self.dec.codegen)) or self.stack_semantics_changed
                    )
                finally:
                    if self.had_storage_free_dirty_attr:
                        typing.cast(typing.Any, self.dec.codegen)._inertia_dce_allow_storage_free_dirty_8616 = self.previous_storage_free_dirty
                    else:
                        with contextlib.suppress(AttributeError):
                            delattr(self.dec.codegen, "_inertia_dce_allow_storage_free_dirty_8616")
                    if self.had_dirty_value_reads_attr:
                        typing.cast(typing.Any, self.dec.codegen)._inertia_dce_allow_dirty_value_reads_8616 = self.previous_dirty_value_reads
                    else:
                        with contextlib.suppress(AttributeError):
                            delattr(self.dec.codegen, "_inertia_dce_allow_dirty_value_reads_8616")
                if self.stack_semantics_changed:
                    typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                    typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
                self.loop_body_repair_changed = repair_empty_counted_loop_body_from_evidence_8616(self.project, self.dec.codegen)
                if self.loop_body_repair_changed:
                    typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                    typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            except PipelineHardError:
                raise
            except Exception as ex:
                logging.getLogger(__name__).debug(
                    "Non-postprocess stack semantic priming failed at function=%#x: %s",
                    function_original_addr(self.function),
                    ex,
                )

    @cython.ccall
    def _nonpost_call_arity_replay_8616(self) -> None:
        """Replay callsite stack arguments to close the expected-call arity deficit."""
        if self.effective_cod_metadata is not None:
            self.best_rendered_text = self.rendered_text
            self.best_score = (
                _expected_call_presence_score_8616(self.rendered_text, self.effective_cod_metadata),
                _expected_call_arity_score_8616(self.rendered_text, self.effective_cod_metadata),
            )
            if os.environ.get("INERTIA_DEBUG_CALL_MATERIALIZATION"):
                logging.getLogger(__name__).warning(
                    "[call-semantics-stage] nonpost function=%#x presence=%d arity=%d deficit=%d",
                    function_original_addr(self.function),
                    self.best_score[0],
                    self.best_score[1],
                    _expected_call_arity_deficit_8616(self.rendered_text, self.effective_cod_metadata),
                )
            if _expected_call_arity_deficit_8616(self.rendered_text, self.effective_cod_metadata) > 0:
                for self._ in range(2):
                    self.replay_changed = False
                    with contextlib.suppress(Exception):
                        self.replay_changed = bool(
                            _replay_callsite_arguments_after_regeneration_8616(self.project, self.dec.codegen)
                        )
                    if not self.replay_changed:
                        break
                    self.candidate_text, self._ = _regenerate_codegen_text_safely(
                        self.dec.codegen,
                        context=f"{hex(self.function.addr)} {self.function.name} (non-optimized call-arity replay)",
                    )
                    self.candidate_score = (
                        _expected_call_presence_score_8616(self.candidate_text, self.effective_cod_metadata),
                        _expected_call_arity_score_8616(self.candidate_text, self.effective_cod_metadata),
                    )
                    if os.environ.get("INERTIA_DEBUG_CALL_MATERIALIZATION"):
                        logging.getLogger(__name__).warning(
                            "[call-semantics-stage] nonpost-replay function=%#x score=%r deficit=%d selected=%s",
                            function_original_addr(self.function),
                            self.candidate_score,
                            _expected_call_arity_deficit_8616(self.candidate_text, self.effective_cod_metadata),
                            self.candidate_score > self.best_score,
                        )
                    if self.candidate_score > self.best_score:
                        self.best_rendered_text = self.candidate_text
                        self.best_score = self.candidate_score
                        self.rendered_text = self.candidate_text
                        self.formatted = _format_minimal_codegen_output(
                            self.project,
                            self.function,
                            self.rendered_text,
                            self.api_style,
                            self.binary_path,
                            self.effective_cod_metadata,
                        )
                    if _expected_call_arity_deficit_8616(self.best_rendered_text, self.effective_cod_metadata) == 0:
                        break


    @cython.ccall
    def phase_postprocess_setup_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 4361-4496."""
        self._debug_cli_stage_marker_8616("postprocess-cli-entry")
        typing.cast(typing.Any, self.project)._inertia_rewrite_cache = {}
        if self.synthetic_globals:
            typing.cast(typing.Any, self.project)._inertia_synthetic_globals = self.synthetic_globals
            typing.cast(typing.Any, self.dec.codegen)._inertia_synthetic_globals = self.synthetic_globals
        self.stack_local_candidates = snapshot_stack_local_candidates_8616(self.dec.codegen)
        typing.cast(typing.Any, self.dec.codegen)._inertia_stack_local_declaration_candidates = self.stack_local_candidates
        self.changed = False
        self.small_function = bool(self.profile.get("wrapper_like") or self.profile.get("tiny_single_call_helper"))
        self.large_x86_16_function = bool(self.project.arch.name == "86_16" and self.block_count >= 40)
        self.fold_values_cod_outlier = (
            self.binary_path is not None
            and self.binary_path.name.lower().endswith(".cod")
            and getattr(self.function, "name", "") == "fold_values"
        )
        typing.cast(typing.Any, self.project)._inertia_structuring_enabled = bool(self.enable_structured_simplify and not self.small_function and not self.fold_values_cod_outlier)
        self.semantic_call_helper_names = _SEMANTIC_CODEGEN_HELPER_NAMES_8616







        self.trusted_core_tail_snapshot = _tail_validation_snapshot_for_function_run(self.project, self.function)
        self.trusted_core_cfunc = (
            self._snapshot_codegen_cfunc()
            if _tail_validation_snapshot_complete_for_cli_rewrite_8616(self.trusted_core_tail_snapshot)
            else None
        )
        self.trusted_core_snapshot = (
            TrustedCoreSnapshot8616(self.trusted_core_cfunc, self.trusted_core_tail_snapshot)
            if self.trusted_core_cfunc is not None and isinstance(self.trusted_core_tail_snapshot, dict)
            else None
        )
        return None

    def phase_rewrite_registry_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 4670-4756."""
        self.postprocess_semantic_contract_active = bool(
            getattr(self.dec.codegen, "_inertia_return_selector_materialized_8616", False)
            or getattr(self.dec.codegen, "_inertia_pointer_memory_materialized_8616", None)
            or getattr(self.dec.codegen, "_inertia_global_byte_sum_loop_materialized_8616", False)
            or getattr(self.dec.codegen, "_inertia_nested_stack_counter_loop_materialized_8616", False)
            or getattr(self.dec.codegen, "_inertia_stack_arg_accumulator_loop_materialized_8616", False)
        )
        self.dynamic_codegen = typing.cast(typing.Any, self.dec.codegen)
        try:
            self.pointer_memory_contract_active = self.dynamic_codegen._inertia_pointer_memory_materialized_8616 is not None
        except AttributeError:
            self.pointer_memory_contract_active = False
        # ── FACT-BASED STACK LOWERING: transfer + materialize BEFORE old-style passes ──
        # AGENTS rule: alias facts must be transferred and materialized early.
        # If this produces bindings but no materialized variables, PipelineHardError raises.
        # If postprocess has already materialized a whole-function semantic body,
        # later CLI AST rewrites must not reopen it with generic stack lowering.
        if not self.postprocess_semantic_contract_active:
            if not getattr(self.dec.codegen, "_inertia_semantic_facts_transferred", False):
                transfer_semantic_alias_facts_to_codegen_8616(self.project, self.dec.codegen)
            self.alias_facts = getattr(self.dec.codegen, "_inertia_semantic_alias_facts", None)
            if self.alias_facts:
                try:
                    lower_stack_accesses_from_alias_facts_8616(self.dec.codegen, self.alias_facts)
                except Exception as ex:
                    logging.getLogger(__name__).debug(
                        "Alias-fact stack lowering failed at function=%#x stage=rewrite-prepass: %s",
                        function_original_addr(self.function),
                        ex,
                    )

        self.rewrite_codegen: Any = self.dec.codegen
        self.rewrite_passes: tuple[Callable[[], Any], ...] = (
            lambda: _attach_dos_pseudo_callees(self.project, self.function, self.rewrite_codegen, self.api_style),
            lambda: _attach_interrupt_wrapper_callees(self.project, self.rewrite_codegen, self.api_style),
            lambda: _lower_interrupt_wrapper_result_reads(self.project, self.rewrite_codegen, self.api_style),
            lambda: _attach_segment_register_names(self.dec.codegen, self.project),
            lambda: _attach_register_names(self.project, self.dec.codegen),
            lambda: _normalize_scalar_byte_register_types(self.dec.codegen),
            lambda: _elide_redundant_segment_pointer_dereferences(self.project, self.dec.codegen),
            self._run_runtime_segment_lowering_pass,
            lambda: run_segment_global_materialization_8616(
                self.project, self.dec.codegen, self.synthetic_globals, cod_metadata=self.effective_cod_metadata
            ).changed,
            lambda: _run_typed_widening_pass(self.project, self.dec.codegen),
            lambda: _attach_ss_stack_variables(self.project, self.dec.codegen),
            self._run_fact_backed_stack_rewrite_pass,
            self._run_callsite_stack_fact_pass,
            self._run_stack_lowering_pass,
            lambda: _run_typed_widening_pass(self.project, self.dec.codegen),
            lambda: _coalesce_linear_recurrence_statements(self.project, self.dec.codegen),
            lambda: run_direct_instruction_materialization_8616(self.project, self.dec.codegen, function=self.function).changed,
            lambda: _prune_unused_unnamed_memory_declarations(self.dec.codegen),
            lambda: _prune_dead_local_assignments(self.dec.codegen),
            lambda: _prune_unused_local_declarations(self.dec.codegen),
            lambda: _prune_void_function_return_values(self.dec.codegen),
            lambda: _coalesce_cod_word_global_loads(self.project, self.dec.codegen, self.synthetic_globals),
            lambda: run_segment_global_materialization_8616(
                self.project, self.dec.codegen, self.synthetic_globals, cod_metadata=self.effective_cod_metadata
            ).changed,
            lambda: _coalesce_segmented_word_load_expressions(self.project, self.dec.codegen),
            lambda: _coalesce_cod_word_global_statements(self.project, self.dec.codegen, self.synthetic_globals),
            lambda: _attach_cod_global_names(self.project, self.dec.codegen, self.synthetic_globals),
            lambda: _attach_cod_global_declaration_names(self.dec.codegen, self.synthetic_globals),
            lambda: _attach_cod_global_declaration_types(self.dec.codegen, self.synthetic_globals),
            lambda: _collect_access_traits(self.project, self.dec.codegen),
            lambda: _coalesce_far_pointer_stack_expressions(self.project, self.dec.codegen),
            lambda: _simplify_nested_mk_fp_calls(self.dec.codegen),
            lambda: _attach_access_trait_field_names(self.project, self.dec.codegen),
            lambda: _attach_pointer_member_names(self.project, self.dec.codegen),
            lambda: _attach_cod_variable_names(self.dec.codegen, self.effective_cod_metadata),
            self._run_simplify_structured_c_expressions_pass,
            lambda: _simplify_basic_algebraic_identities(self.dec.codegen),
            self._run_materialize_missing_terminal_ax_return_pass,
            self._run_materialize_missing_stack_local_declarations_pass,
            self._run_materialize_missing_register_local_declarations_pass,
            lambda: _prune_unused_local_declarations(self.dec.codegen),
            lambda: _dedupe_codegen_variable_names_8616(self.dec.codegen),
            self._run_evidence_dce_pass,
            self._run_callsite_stack_fact_pass,
            self._run_fact_backed_stack_rewrite_pass,
            self._run_stack_lowering_pass,
            lambda: _run_typed_widening_pass(self.project, self.dec.codegen),
            lambda: _attach_cod_variable_names(self.dec.codegen, self.effective_cod_metadata),
            lambda: _prune_dead_local_assignments(self.dec.codegen),
            lambda: _prune_unused_local_declarations(self.dec.codegen),
        )
        return None

    def phase_rewrite_dispatch_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 4757-4851."""
        if self.small_function:
            self.rewrite_passes = (
                lambda: _attach_dos_pseudo_callees(self.project, self.function, self.rewrite_codegen, self.api_style),
                lambda: _attach_interrupt_wrapper_callees(self.project, self.rewrite_codegen, self.api_style),
                lambda: _lower_interrupt_wrapper_result_reads(self.project, self.rewrite_codegen, self.api_style),
                lambda: _attach_segment_register_names(self.dec.codegen, self.project),
                lambda: _attach_register_names(self.project, self.dec.codegen),
                lambda: _normalize_scalar_byte_register_types(self.dec.codegen),
                self._run_runtime_segment_lowering_pass,
                lambda: run_segment_global_materialization_8616(
                    self.project, self.dec.codegen, self.synthetic_globals, cod_metadata=self.effective_cod_metadata
                ).changed,
                lambda: _run_typed_widening_pass(self.project, self.dec.codegen),
                lambda: _attach_ss_stack_variables(self.project, self.dec.codegen),
                self._run_fact_backed_stack_rewrite_pass,
                self._run_callsite_stack_fact_pass,
                self._run_stack_lowering_pass,
                lambda: _run_typed_widening_pass(self.project, self.dec.codegen),
                lambda: run_direct_instruction_materialization_8616(self.project, self.dec.codegen, function=self.function).changed,
                lambda: _coalesce_segmented_word_load_expressions(self.project, self.dec.codegen),
                lambda: _prune_tiny_wrapper_staging_locals(self.dec.codegen),
                lambda: _prune_unused_unnamed_memory_declarations(self.dec.codegen),
                lambda: _prune_dead_local_assignments(self.dec.codegen),
                lambda: _prune_unused_local_declarations(self.dec.codegen),
                lambda: _prune_void_function_return_values(self.dec.codegen),
                lambda: _coalesce_cod_word_global_loads(self.project, self.dec.codegen, self.synthetic_globals),
                lambda: run_segment_global_materialization_8616(
                    self.project, self.dec.codegen, self.synthetic_globals, cod_metadata=self.effective_cod_metadata
                ).changed,
                lambda: _coalesce_linear_recurrence_statements(self.project, self.dec.codegen),
                lambda: _attach_cod_global_names(self.project, self.dec.codegen, self.synthetic_globals),
                lambda: _attach_cod_global_declaration_names(self.dec.codegen, self.synthetic_globals),
                lambda: _attach_cod_global_declaration_types(self.dec.codegen, self.synthetic_globals),
                lambda: _collect_access_traits(self.project, self.dec.codegen),
                lambda: _coalesce_far_pointer_stack_expressions(self.project, self.dec.codegen),
                lambda: _simplify_nested_mk_fp_calls(self.dec.codegen),
                lambda: _attach_access_trait_field_names(self.project, self.dec.codegen),
                lambda: _attach_pointer_member_names(self.project, self.dec.codegen),
                lambda: _attach_cod_variable_names(self.dec.codegen, self.effective_cod_metadata),
                self._run_simplify_structured_c_expressions_pass,
                lambda: _simplify_basic_algebraic_identities(self.dec.codegen),
                self._run_materialize_missing_terminal_ax_return_pass,
                self._run_materialize_missing_stack_local_declarations_pass,
                self._run_materialize_missing_register_local_declarations_pass,
                lambda: _prune_unused_local_declarations(self.dec.codegen),
                lambda: _dedupe_codegen_variable_names_8616(self.dec.codegen),
                self._run_evidence_dce_pass,
                self._run_callsite_stack_fact_pass,
                self._run_fact_backed_stack_rewrite_pass,
                self._run_stack_lowering_pass,
                lambda: _run_typed_widening_pass(self.project, self.dec.codegen),
                lambda: run_direct_instruction_materialization_8616(self.project, self.dec.codegen, function=self.function).changed,
                lambda: _attach_cod_variable_names(self.dec.codegen, self.effective_cod_metadata),
                lambda: _prune_dead_local_assignments(self.dec.codegen),
                lambda: _prune_unused_local_declarations(self.dec.codegen),
            )
            if self.lst_metadata is not None:
                logging.getLogger(__name__).debug(
                    "Skipping x86-16 postpasses for tiny function %s (%d blocks, %d bytes).",
                    self.function,
                    self.block_count,
                    self.byte_count,
                )
        else:
            if self.fold_values_cod_outlier:
                self.rewrite_passes = ()
            else:
                self.rewrite_passes = (
                    self.rewrite_passes[:6]
                    + self.rewrite_passes[6:14]
                    + (lambda: _attach_lst_data_names(self.project, self.dec.codegen, self.lst_metadata),)
                    + self.rewrite_passes[14:]
                )
        if not self.enable_structured_simplify or self.small_function or self.fold_values_cod_outlier:
            logging.getLogger(__name__).debug(
                "Skipping x86-16 structuring for function %s (%d blocks, %d bytes).",
                self.function,
                self.block_count,
                self.byte_count,
            )
        if getattr(self.dec.codegen, "_inertia_postprocess_discarded", False):
            self.rewrite_passes = ()
        if self.postprocess_semantic_contract_active:
            self.rewrite_passes = ()
        if _legacy_rewrite_refused_for_frame_object_8616(self.dec.codegen):
            # The loop models stack slots as scalars alone. Over a function with
            # a call-addressed frame object it declares the member slots as
            # scalars again and merges their names with neighbouring locals.
            self.rewrite_passes = ()
            typing.cast(typing.Any, self.dec.codegen)._inertia_legacy_cli_rewrite_refused_frame_object_8616 = (
                int(getattr(self.dec.codegen, "_inertia_legacy_cli_rewrite_refused_frame_object_8616", 0) or 0) + 1
            )
            logging.getLogger(__name__).warning(
                "Skipping legacy CLI rewrite loop for a call-addressed frame object at function=%#x: "
                "its stack-slot bookkeeping is scalar-only",
                function_original_addr(self.function),
            )
        self.expected_non_prologue_calls: tuple[str, ...] = ()
        self.expected_call_guard_active = bool(self.expected_non_prologue_calls)
        self.function_has_call_evidence = bool(
            _profile_int_8616(self.profile, "call_site_count")
            or _profile_int_8616(self.profile, "internal_call_count")
        )
        self.call_loss_guard_active = self.function_has_call_evidence or self.expected_call_guard_active
        self._stack_lowering_already_attempted = False
        self.rewrite_pass_names = {
            id(rewrite): getattr(rewrite, "__name__", type(rewrite).__name__) for rewrite in iter(self.rewrite_passes)
        }
        return None

    @cython.ccall
    def phase_rewrite_loop_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 4852-5145."""
        result: object
        try:
            self.rehydrate_metadata = self.effective_cod_metadata or _sidecar_cod_metadata_for_function(
                self.project,
                self.function,
                self.binary_path,
                self.lst_metadata,
            )
            self._debug_cli_stage_marker_8616("before-live-snapshot")
            self._live_snapshot = _snapshot_codegen_text(self.dec.codegen)
            self._debug_cli_stage_marker_8616("after-live-snapshot")
            self._rehydrated = _rehydrate_missing_evidenced_calls_on_live_codegen_8616(
                self.project,
                self.dec.codegen,
                self.rehydrate_metadata,
                self._live_snapshot,
            )
            self._debug_cli_stage_marker_8616("after-live-rehydrate")
            if isinstance(self._rehydrated, str) and self._rehydrated.strip():
                typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = self._rehydrated
        except Exception as ex:
            logging.getLogger(__name__).debug("live call rehydration skipped: %s", ex)
        with span(
            "decompile.structuring_loop_body_repair",
            addr=hex(self.current_func_addr),
            name=getattr(self.function, "name", None),
        ):
            self.loop_body_repair_changed = repair_empty_counted_loop_body_from_evidence_8616(self.project, self.dec.codegen)
        self._rewrite_late_materialize_8616()
        result = self._rewrite_safe_dce_and_gate_8616()
        if result is not None:
            return result
        self._debug_cli_stage_marker_8616("before-cli-rewrite-loop")
        for round_idx in range(2):
            if not self._rewrite_round_8616(round_idx):
                break
        self._debug_cli_stage_marker_8616("after-cli-rewrite-loop")
        return None

    @cython.ccall
    def _rewrite_late_materialize_8616(self) -> None:
        """Run the late materialization lanes before the rewrite loop."""
        if self.loop_body_repair_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._live_snapshot = ""
        self.segmented_global_load_changed = materialize_named_segmented_global_loads_8616(
            self.project,
            self.dec.codegen,
            self.synthetic_globals,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.segmented_global_load_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._live_snapshot = ""
        self.compare_register_global_changed = materialize_compare_register_global_carriers_8616(
            self.project,
            self.dec.codegen,
            self.synthetic_globals,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.compare_register_global_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._live_snapshot = ""
        self.direct_global_store_changed = materialize_direct_global_symbol_stores_8616(
            self.project,
            self.dec.codegen,
            self.synthetic_globals,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.direct_global_store_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._live_snapshot = ""
        self.direct_stack_instruction_result = run_direct_instruction_materialization_8616(
            self.project,
            self.dec.codegen,
            function=self.function,
            include_direct_stack_mov=not self.pointer_memory_contract_active,
            include_direct_global_incdec=False,
        )
        if self.direct_stack_instruction_result.direct_stack_mov_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._live_snapshot = ""
            if self._run_dead_local_prune_with_call_guard("direct-stack materialization prune removed call expressions"):
                self._live_snapshot = ""
        self.direct_global_instruction_result = run_direct_instruction_materialization_8616(
            self.project,
            self.dec.codegen,
            function=self.function,
            include_direct_stack_mov=False,
        )
        if self.direct_global_instruction_result.direct_global_incdec_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._live_snapshot = ""
        self.indexed_segmented_global_changed = materialize_indexed_segmented_global_loads_8616(
            self.project,
            self.dec.codegen,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.indexed_segmented_global_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._live_snapshot = ""

    @cython.ccall
    def _rewrite_safe_dce_and_gate_8616(self) -> object:
        """Run evidence DCE and the legacy-CLI-rewrite refusal gate."""
        self.before_safe_dce_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else 0
        self.safe_dce_changed = self._run_evidence_dce_pass()
        if self.safe_dce_changed:
            self.after_safe_dce_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else self.before_safe_dce_calls
            if self.after_safe_dce_calls < self.before_safe_dce_calls:
                raise PipelineHardError(
                    "safe DCE removed call expressions",
                    layer="optimization",
                    function_addr=function_original_addr(self.function),
                    details={
                        "before_calls": self.before_safe_dce_calls,
                        "after_calls": self.after_safe_dce_calls,
                    },
                )
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._live_snapshot = ""
        self.tail_validation_snapshot_for_rewrite_gate = _tail_validation_snapshot_for_function_run(self.project, self.function)
        self.tail_validation_complete_for_rewrite_gate = _tail_validation_snapshot_complete_for_cli_rewrite_8616(
            self.tail_validation_snapshot_for_rewrite_gate
        )
        if os.environ.get("INERTIA_DEBUG_REWRITE_GATE"):
            logging.getLogger(__name__).warning(
                "[rewrite-gate] snapshot=%r",
                {
                    stage: {
                        "status": (entry or {}).get("status"),
                        "changed": (entry or {}).get("changed"),
                        "summary": str((entry or {}).get("summary_text"))[:120],
                    }
                    for stage, entry in (
                        self.tail_validation_snapshot_for_rewrite_gate or {}
                    ).items()
                    if isinstance(entry, dict)
                },
            )
        self.tail_validation_failed_for_rewrite_gate = _tail_validation_snapshot_failed_for_cli_rewrite_8616(
            self.tail_validation_snapshot_for_rewrite_gate
        )
        self.sidecar_free_for_rewrite_gate = self.lst_metadata is None and self.effective_cod_metadata is None
        if _should_refuse_legacy_cli_rewrite_8616(
            self.project,
            small_function=self.small_function,
            sidecar_free=self.sidecar_free_for_rewrite_gate,
        ):
            if _validated_rewrite_refusal_needs_render_refresh_8616(self._live_snapshot):
                self.changed = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_legacy_cli_rewrite_refused_large_validated_ast = int(getattr(self.dec.codegen, "_inertia_legacy_cli_rewrite_refused_large_validated_ast", 0) or 0) + 1
            logging.getLogger(__name__).warning(
                "Skipping legacy CLI rewrite loop after core validation for nontrivial x86-16 AST "
                "at function=%#x blocks=%d text_bytes=%d",
                function_original_addr(self.function),
                self.block_count,
                len(self._live_snapshot) if isinstance(self._live_snapshot, str) else 0,
            )
            _emit_typed_edge_switch_replacement_safety_stats_8616(self.dec.codegen)
            self.rewrite_passes = ()
            if self.tail_validation_failed_for_rewrite_gate:
                with span(
                    "decompile.failed_core_partial_render",
                    addr=hex(self.current_func_addr),
                    name=getattr(self.function, "name", None),
                ):
                    self.partial_text = _snapshot_codegen_text(self.dec.codegen)
                    if not isinstance(self.partial_text, str) or not self.partial_text.strip():
                        self.partial_text, self._regenerated = _regenerate_codegen_text_safely(
                            self.dec.codegen,
                            context=f"{hex(self.function.addr)} {self.function.name} failed-core-partial",
                        )
                self.partial_text = _materialize_codegen_global_externs_text_8616(
                    self.partial_text, self.dec.codegen
                )
                self._remember_tail_validation_snapshot(self.dec.codegen)
                _emit_c_stage_trace(
                    self.project,
                    self.function,
                    "failed-core-partial-c",
                    self.partial_text,
                    layer_dump_state=self.layer_dump_state,
                )
                typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = self.partial_text
                return (
                    "validation_failed",
                    "Core tail validation failed; emitted the unmodified structured C as partial output.",
                )
        if os.environ.get("INERTIA_DEBUG_CALL_MUTATION"):
            try:
                self.pre_rewrite_text = _snapshot_codegen_text(self.dec.codegen)
                _debug_dump_calls_8616(
                    "pre-cli-rewrite",
                    self.pre_rewrite_text,
                    function_original_addr(self.function),
                )
            except Exception:
                pass
        return None

    @cython.ccall
    def _rewrite_round_8616(self, round_idx: cython.longlong) -> cython.bint:
        """Run one rewrite-loop round; False stops the loop."""
        rewrite: object
        rewrite_idx: object
        self.iter_changed = False
        self.stack_lowering_dirty = not self._stack_lowering_already_attempted
        for rewrite_idx, rewrite in enumerate(self.rewrite_passes):
            if not self._rewrite_round_prepare_8616(rewrite, round_idx):
                continue
            self._rewrite_round_apply_8616(rewrite, round_idx, rewrite_idx)
        if not self.iter_changed:
            return False
        self.changed = True
        return True

    @cython.ccall
    def phase_callsite_guard_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 5146-5188."""
        if self.function_has_call_evidence and self.rewrite_passes:
            self.before_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else 0
            self.snapshot = self._snapshot_codegen_cfunc() if self.call_loss_guard_active else None
            if self.call_loss_guard_active and self.snapshot is None:
                # Dynamic angr/codegen compatibility boundary.
                typing.cast(typing.Any, self.dec.codegen)._inertia_final_callsite_stack_fact_skipped_no_snapshot_8616 = (
                    int(
                        # Dynamic angr/codegen compatibility boundary.
                        getattr(
                            self.dec.codegen,
                            "_inertia_final_callsite_stack_fact_skipped_no_snapshot_8616",
                            0,
                        )
                        or 0
                    )
                    + 1
                )
                self.final_callsite_changed = False
            else:
                self.final_callsite_changed = self._run_callsite_stack_fact_pass()
            if self.final_callsite_changed and self.call_loss_guard_active:
                self.after_calls = self._codegen_call_expr_count()
                if self.after_calls < self.before_calls and self._restore_codegen_cfunc(self.snapshot):
                    logging.getLogger(__name__).warning(
                        "Rejected final callsite stack-fact rewrite due to call loss at function=%#x (%d -> %d calls)",
                        function_original_addr(self.function),
                        self.before_calls,
                        self.after_calls,
                    )
                    self.final_callsite_changed = False
                elif self.after_calls < self.before_calls:
                    raise PipelineHardError(
                        "final callsite stack-fact rewrite removed call expressions",
                        layer="call_lowering",
                        function_addr=function_original_addr(self.function),
                        details={
                            "before_calls": self.before_calls,
                            "after_calls": self.after_calls,
                        },
                    )
            if self.final_callsite_changed:
                self.changed = True
        self._debug_cli_stage_marker_8616("after-final-callsite-pass")
        return None

    @cython.ccall
    def _rewrite_round_prepare_8616(self, rewrite: Callable[[], cython.bint], round_idx: cython.longlong) -> cython.bint:
        """Return False when the pass should be skipped this iteration."""
        # Method lookup creates a fresh wrapper; equality retains its binding.
        if operator.eq(rewrite, self._run_stack_lowering_pass) and not self.stack_lowering_dirty:
            return False
        self.recurrence_rebound = bool(
            getattr(self.dec.codegen, "_inertia_has_rebound_materialized_recurrence", False)
        ) or bool(
            int(
                (getattr(self.dec.codegen, "_inertia_stack_lowering_debug", {}) or {}).get(
                    "recurrence_bound_to_materialized_local",
                    0,
                )
                or 0
            )
        )
        if (
            round_idx > 0
            and self.recurrence_rebound
            and rewrite
            in {
                self._run_materialize_missing_stack_local_declarations_pass,
                self._run_materialize_missing_register_local_declarations_pass,
            }
        ):
            return False
        self.pass_name = self.rewrite_pass_names.get(id(rewrite), getattr(rewrite, "__name__", type(rewrite).__name__))
        return True

    @cython.ccall
    def _rewrite_round_apply_8616(self, rewrite: Callable[[], cython.bint], round_idx: cython.longlong, rewrite_idx: cython.longlong) -> None:
        """Run one rewrite pass and fold its result into round state."""
        with span(
            "decompile.cli_rewrite_pass",
            addr=hex(self.current_func_addr),
            name=getattr(self.function, "name", None),
            pass_name=self.pass_name,
            round=round_idx,
            index=rewrite_idx,
        ):
            before_inventory = (
                self._codegen_call_inventory_8616(with_names=self.expected_call_guard_active)
                if self.call_loss_guard_active or self.expected_call_guard_active
                else CliCallInventory8616(0, {})
            )
            self.before_calls = before_inventory.total if self.call_loss_guard_active else 0
            self.before_missing = (
                self._missing_expected_call_names_8616(before_inventory.name_counts)
                if self.expected_call_guard_active
                else ()
            )
            # A zero call count cannot decrease. Keep the guard itself active
            # and retain snapshots whenever named-call coverage is checked.
            needs_call_loss_snapshot: cython.bint = self.call_loss_guard_active and (
                self.before_calls != 0 or self.expected_call_guard_active
            )
            self.snapshot = self._snapshot_codegen_cfunc() if needs_call_loss_snapshot else None
            rewrite_changed = rewrite()
        rewrite_changed = self._rewrite_round_guarded_evidence_8616(rewrite_idx, rewrite_changed)
        if rewrite_changed:
            self.iter_changed = True
            _debug_dump_rewrite_pass_lines_8616(
                self.dec.codegen,
                pass_index=rewrite_idx,
                pass_name=self.pass_name,
                function_addr=function_original_addr(self.function),
            )
        if operator.eq(rewrite, self._run_stack_lowering_pass):
            self._stack_lowering_already_attempted = True
            self.stack_lowering_dirty = False
        elif rewrite_changed and self._stack_lowering_already_attempted:
            self.stack_lowering_dirty = True
    @cython.ccall
    def _rewrite_round_guarded_evidence_8616(self, rewrite_idx: cython.longlong, rewrite_changed: cython.bint) -> cython.bint:
        """Apply the call-loss evidence guard; return the effective pass-changed flag."""
        if rewrite_changed and self.call_loss_guard_active:
            after_inventory = self._codegen_call_inventory_8616(
                with_names=self.expected_call_guard_active
            )
            self.after_calls = after_inventory.total
            if self.after_calls < self.before_calls and self._restore_codegen_cfunc(self.snapshot):
                logging.getLogger(__name__).warning(
                    "Rejected CLI rewrite pass due to call loss at function=%#x pass=%s idx=%d (%d -> %d calls)",
                    function_original_addr(self.function),
                    self.pass_name,
                    rewrite_idx,
                    self.before_calls,
                    self.after_calls,
                )
                rewrite_changed = False
            elif self.after_calls < self.before_calls:
                logging.getLogger(__name__).warning(
                    "CLI rewrite pass removed call expressions without restorable snapshot at function=%#x pass=%s idx=%d (%d -> %d calls)",
                    function_original_addr(self.function),
                    self.pass_name,
                    rewrite_idx,
                    self.before_calls,
                    self.after_calls,
                )
                raise PipelineHardError(
                    "rewrite pass removed call expressions",
                    layer="rewrite",
                    function_addr=function_original_addr(self.function),
                    details={
                        "pass": self.pass_name,
                        "before_calls": self.before_calls,
                        "after_calls": self.after_calls,
                    },
                )
            elif self.expected_call_guard_active:
                self.after_missing = self._missing_expected_call_names_8616(
                    after_inventory.name_counts
                )
                if len(self.after_missing) > len(self.before_missing) and self._restore_codegen_cfunc(self.snapshot):
                    logging.getLogger(__name__).warning(
                        "Rejected CLI rewrite pass due to worse source-evidenced call coverage at function=%#x pass=%s idx=%d (missing %d -> %d)",
                        function_original_addr(self.function),
                        self.pass_name,
                        rewrite_idx,
                        len(self.before_missing),
                        len(self.after_missing),
                    )
                    rewrite_changed = False
                elif len(self.after_missing) > len(self.before_missing):
                    raise PipelineHardError(
                        "rewrite pass reduced source-evidenced call coverage",
                        layer="rewrite",
                        function_addr=function_original_addr(self.function),
                        details={
                            "pass": self.pass_name,
                            "before_missing": self.before_missing,
                            "after_missing": self.after_missing,
                        },
                    )


        return rewrite_changed

    @cython.ccall
    def phase_late_lowering_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 5189-5283."""
        self._late_lowering_globals_a_8616()
        self._late_lowering_globals_b_8616()
        self._late_lowering_finalize_8616()
        return None

    @cython.ccall
    def _late_lowering_globals_a_8616(self) -> None:
        """Repair loop bodies, then materialize segmented/compare-register globals."""
        with span(
            "decompile.structuring_loop_body_repair_late",
            addr=hex(self.current_func_addr),
            name=getattr(self.function, "name", None),
        ):
            self.late_loop_body_repair_changed = repair_empty_counted_loop_body_from_evidence_8616(self.project, self.dec.codegen)
        if self.late_loop_body_repair_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        self.late_lowering_changed = bool(self.late_loop_body_repair_changed)
        self.late_segmented_global_load_changed = materialize_named_segmented_global_loads_8616(
            self.project,
            self.dec.codegen,
            self.synthetic_globals,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.late_segmented_global_load_changed:
            self.changed = True
            self.late_lowering_changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        self.late_compare_register_global_changed = materialize_compare_register_global_carriers_8616(
            self.project,
            self.dec.codegen,
            self.synthetic_globals,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.late_compare_register_global_changed:
            self.changed = True
            self.late_lowering_changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True

    @cython.ccall
    def _late_lowering_globals_b_8616(self) -> None:
        """Materialize direct-global stores, instruction results, and indexed globals."""
        self.late_direct_global_store_changed = materialize_direct_global_symbol_stores_8616(
            self.project,
            self.dec.codegen,
            self.synthetic_globals,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.late_direct_global_store_changed:
            self.changed = True
            self.late_lowering_changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        self.late_direct_instruction_result = run_direct_instruction_materialization_8616(
            self.project,
            self.dec.codegen,
            function=self.function,
            include_direct_stack_mov=False,
        )
        if self.late_direct_instruction_result.direct_global_incdec_changed:
            self.changed = True
            self.late_lowering_changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        self.late_indexed_segmented_global_changed = materialize_indexed_segmented_global_loads_8616(
            self.project,
            self.dec.codegen,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.late_indexed_segmented_global_changed:
            self.changed = True
            self.late_lowering_changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        if self.late_lowering_changed and _run_typed_widening_pass(self.project, self.dec.codegen):
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True

    @cython.ccall
    def _late_lowering_finalize_8616(self) -> None:
        """Run late-lowering dependent repair and refresh when any pass changed codegen."""
        if self.late_lowering_changed:
            self.before_late_dce_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else 0
            self.late_dce_changed = self._run_evidence_dce_pass()
            if self.late_dce_changed:
                self.after_late_dce_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else self.before_late_dce_calls
                if self.after_late_dce_calls < self.before_late_dce_calls:
                    raise PipelineHardError(
                        "late safe DCE removed call expressions",
                        layer="optimization",
                        function_addr=function_original_addr(self.function),
                        details={
                            "before_calls": self.before_late_dce_calls,
                            "after_calls": self.after_late_dce_calls,
                        },
                    )
                self.changed = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self.late_declaration_prune_changed = bool(
                _prune_unused_unnamed_memory_declarations(self.dec.codegen) or _prune_unused_local_declarations(self.dec.codegen)
            )
            if self.late_declaration_prune_changed:
                self.changed = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True


    @cython.ccall
    def phase_cleanup_finalize_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 5284-5398."""
        self._cleanup_dead_local_and_stats_8616()
        self.postprocess_semantic_changed = bool(
            getattr(self.dec.codegen, "_inertia_postprocess_changed", False)
            or getattr(self.dec.codegen, "_inertia_pointer_memory_materialized_8616", None)
        )
        self.metadata_repairs = _repair_missing_cnode_codegen_metadata_8616(
            getattr(self.dec.codegen, "cfunc", None), self.dec.codegen
        )
        if self.metadata_repairs:
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
        self._cleanup_switch_finalize_8616()
        if _stabilize_regenerated_noncall_ast_8616(self.dec.codegen):
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        self.final_stack_stats = getattr(self.dec.codegen, "_inertia_direct_stack_move_lowering_8616", None)
        if (
            not self.pointer_memory_contract_active
            and
            isinstance(self.final_stack_stats, dict)
            and int(self.final_stack_stats.get("raw_fact_count", 0) or 0) > 0
        ):
            self.bounded_stack_result = run_direct_instruction_materialization_8616(
                self.project,
                self.dec.codegen,
                function=self.function,
                include_direct_stack_incdec=False,
                include_direct_global_incdec=False,
                source_kinds=frozenset(
                    {
                        DirectStackMoveSourceKind8616.SEGMENTED_MEMORY,
                        DirectStackMoveSourceKind8616.STACK_SLOT,
                    }
                ),
                materialize_stack_reloads=False,
                include_callee_saved_spill_prune=False,
                enforce_direct_stack_branch_contract=True,
            )
            if self.bounded_stack_result.changed:
                self.changed = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
                self._run_dead_local_prune_with_call_guard("bounded direct-stack materialization prune removed call expressions")
        if _replay_final_codegen_projections_after_regen_8616(self.dec.codegen):
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        return None

    @cython.ccall
    def _cleanup_dead_local_and_stats_8616(self) -> None:
        """Dead-local prune, late AST cleanup, and stack-probe stats."""
        self.postprocess_already_lowered_stack_moves = bool(getattr(self.dec.codegen, "_inertia_postprocess_changed", False))
        self.final_direct_instruction_result = None
        if not self.postprocess_already_lowered_stack_moves and not self.pointer_memory_contract_active:
            self.final_direct_instruction_result = run_direct_instruction_materialization_8616(
                self.project,
                self.dec.codegen,
                function=self.function,
                include_direct_global_incdec=False,
                source_kinds=frozenset(
                    {
                        DirectStackMoveSourceKind8616.IMMEDIATE,
                        DirectStackMoveSourceKind8616.STACK_SLOT,
                        DirectStackMoveSourceKind8616.STACK_SLOT_EXPR,
                        DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER,
                        DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH,
                    }
                ),
            )
        if self.final_direct_instruction_result is not None and self.final_direct_instruction_result.direct_stack_mov_changed:
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self._run_dead_local_prune_with_call_guard("final direct-stack materialization prune removed call expressions")
        if self._run_dead_local_prune_with_call_guard("late pre-cleanup dead-local prune removed call expressions"):
            self.changed = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
            typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        self.late_ast_cleanup_result = finalize_late_ast_cleanup_8616(self.project, self.dec.codegen)
        if self.late_ast_cleanup_result.changed:
            self.changed = True
        if self.late_ast_cleanup_result.requires_dce_after_cleanup:
            if self._run_dead_local_prune_with_call_guard("late AST cleanup prune removed call expressions"):
                typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self.changed = True
        self.stack_probe_fact_stats = format_stack_probe_fact_stats_8616(self.dec.codegen)
        if self.stack_probe_fact_stats is not None:
            logging.getLogger(__name__).debug(
                "stack-probe fact stats for %#x: %s",
                self.function.addr,
                self.stack_probe_fact_stats,
            )

    @cython.ccall
    def _finalize_typed_switch_cleanup_8616(self) -> None:
        """Finalize typed edge-switch replacement and mark codegen refresh."""
        self.typed_switch_finalize_result = finalize_typed_edge_switch_replacement_if_enabled_8616(
            self.project,
            self.dec.codegen,
            self.synthetic_globals,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.typed_switch_finalize_result.changed:
            self.changed = True

    @cython.ccall
    def _finalize_seqnode_replay_cleanup_8616(self) -> None:
        """Finalize SeqNode switch replay and mark codegen refresh."""
        self.seqnode_replay_finalize_result = finalize_seqnode_switch_replay_after_replacement_8616(
            self.project,
            self.dec.codegen,
            self.synthetic_globals,
            self._run_call_loss_guarded_evidence_dce_pass,
            cod_metadata=self.effective_cod_metadata,
        )
        if self.seqnode_replay_finalize_result.changed:
            self.changed = True

    @cython.ccall
    def _finalize_post_switch_cleanup_8616(self) -> None:
        """Finalize post-switch cleanup and mark codegen refresh."""
        self.post_switch_cleanup_result = finalize_post_switch_cleanup_after_seqnode_replacement_8616(self.project, self.dec.codegen)
        if self.post_switch_cleanup_result.changed:
            self.changed = True

    @cython.ccall
    def _cleanup_switch_finalize_8616(self) -> None:
        """Typed-switch and SeqNode-replay finalization cleanup."""
        self._finalize_typed_switch_cleanup_8616()
        self._finalize_seqnode_replay_cleanup_8616()
        self._finalize_post_switch_cleanup_8616()
        if self.post_switch_cleanup_result.requires_dce_after_cleanup:
            self.post_switch_dce_result = self._run_call_loss_guarded_evidence_dce_pass(
                "post-switch trivial-copy DCE removed call expressions"
            )
            if self.post_switch_dce_result.changed:
                typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            self.changed = True

    def phase_render_refresh_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 5399-5497."""
        if rollback_final_semantic_drift_8616(
            self.project,
            self.dec.codegen,
            self.trusted_core_snapshot,
            refresh_validation=lambda active_project, active_codegen: (
                refresh_x86_16_final_semantic_validation_8616(
                    active_project,
                    active_codegen,
                    persist_failures=False,
                    include_virtual_carriers=True,
                )
            ),
            restore_cfunc=self._restore_codegen_cfunc,
            replay_projections=_replay_final_codegen_projections_after_regen_8616,
            function_addr=function_original_addr(self.function),
        ):
            self.changed = True
            self.postprocess_semantic_changed = False
        self.changed = _finalize_typed_interfaces_and_projections_before_render_8616(self.dec.codegen) or self.changed
        self.render_refresh_required = bool(
            self.changed
            or self.postprocess_semantic_changed
            or _codegen_requires_render_refresh_8616(self.dec.codegen)
        )
        self.call_args_render_refresh_required = bool(
            getattr(self.dec.codegen, "_inertia_codegen_call_args_render_refresh_required_8616", False)
        )
        self.force_codegen_regeneration = bool(getattr(self.dec.codegen, "_inertia_force_codegen_regeneration_8616", False))
        if os.environ.get("INERTIA_DEBUG_CLI_RENDER_REFRESH") == "1":
            self.cfunc_repr = _normalize_text_payload_8616(getattr(self.dec.codegen, "text", "") or "")
            self.stats_obj = getattr(self.dec.codegen, "_inertia_live_register_declaration_repair_stats_8616", None)
            logging.getLogger(__name__).warning(
                "[cli-render-refresh] function=%#x changed=%s postprocess_changed=%r pointer_memory=%r refresh=%s force_regen=%s call_args_refresh=%s postprocess_regenerated=%s live_reg_stats=%r codegen=%#x text=%r",
                function_original_addr(self.function),
                self.changed,
                getattr(self.dec.codegen, "_inertia_postprocess_changed", None),
                getattr(self.dec.codegen, "_inertia_pointer_memory_materialized_8616", None),
                self.render_refresh_required,
                self.force_codegen_regeneration,
                self.call_args_render_refresh_required,
                _postprocess_regenerated_text_available_8616(self.dec.codegen),
                self.stats_obj,
                id(self.dec.codegen),
                "\n".join(self.cfunc_repr.splitlines()[:8]),
            )
        if self.render_refresh_required:
            self.cached_rendered_text = _snapshot_codegen_text(self.dec.codegen)
            self.recurrence_rebound = bool(
                getattr(self.dec.codegen, "_inertia_has_rebound_materialized_recurrence", False)
            ) or bool(
                int(
                    (getattr(self.dec.codegen, "_inertia_stack_lowering_debug", {}) or {}).get(
                        "recurrence_bound_to_materialized_local",
                        0,
                    )
                    or 0
                )
            )
            if os.environ.get("INERTIA_DEBUG_CALL_MUTATION"):
                _debug_dump_calls_8616(
                    "pre-regenerate-codegen-snapshot",
                    self.cached_rendered_text,
                    function_original_addr(self.function),
                )
            with span(
                "decompile.regenerate_codegen",
                addr=hex(self.current_func_addr),
                name=getattr(self.function, "name", None),
            ):
                self.rendered_text, self.regenerated = _regenerate_codegen_text_safely(
                    self.dec.codegen,
                    context=f"{hex(self.function.addr)} {self.function.name}",
                )
            _clear_codegen_render_refresh_8616(self.dec.codegen)
            self.semantic_materialization_active = _codegen_has_semantic_materialization_8616(self.dec.codegen)
            if _prefer_cached_render_when_regen_empty_8616(
                self.regenerated, self.cached_rendered_text, self.recurrence_rebound, self.rendered_text
            ):
                self.rendered_text = self.cached_rendered_text
            # Evidence gate: regeneration may occasionally collapse a call-heavy body
            # to scaffolding-only text. Prefer richer cached text in that case.
            if _prefer_richer_cached_render_8616(
                self.regenerated,
                self.semantic_materialization_active,
                self.cached_rendered_text,
                self.rendered_text,
                self.effective_cod_metadata,
            ):
                self.rendered_text = self.cached_rendered_text
            if (
                self.regenerated
                and isinstance(self.cached_rendered_text, str)
                and self.cached_rendered_text.strip()
                and _regeneration_introduced_arg_local_split_8616(self.cached_rendered_text, self.rendered_text)
            ):
                self.rendered_text = self.cached_rendered_text
                typing.cast(typing.Any, self.dec.codegen)._inertia_regeneration_arg_local_split_rollback_8616 = int(getattr(self.dec.codegen, "_inertia_regeneration_arg_local_split_rollback_8616", 0) or 0) + 1
        else:
            self.rendered_text = _snapshot_codegen_text(self.dec.codegen)
        return None

    @cython.ccall
    def phase_emit_retry_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 5498-5622."""
        self.debug_call_addr = function_original_addr(self.function)
        _debug_dump_calls_8616("post-structured-codegen", self.rendered_text, self.debug_call_addr)
        self._emit_x87_debug_8616()
        _emit_c_stage_trace(
            self.project,
            self.function,
            "post-structured-codegen",
            self.rendered_text,
            layer_dump_state=self.layer_dump_state,
        )
        if os.environ.get("INERTIA_DEBUG_CALL_MATERIALIZATION"):
            logging.getLogger(__name__).warning(
                "[call-semantics-stage] post-structured function=%#x presence=%d arity=%d deficit=%d",
                function_original_addr(self.function),
                _expected_call_presence_score_8616(self.rendered_text, self.effective_cod_metadata),
                _expected_call_arity_score_8616(self.rendered_text, self.effective_cod_metadata),
                _expected_call_arity_deficit_8616(self.rendered_text, self.effective_cod_metadata),
            )
        self.retry_for_call_semantics, self.missing_calls_for_retry, self.arity_deficit_for_retry = (
            _call_semantics_retry_evidence_8616(self.rendered_text, self.effective_cod_metadata)
        )
        return self._call_semantics_retry_lane_8616()

    def _emit_x87_debug_8616(self) -> None:
        """Emit the x87 prototype debug block when enabled."""
        if os.environ.get("INERTIA_DEBUG_X87_PROTO") == "1":
            self.codegen_dynamic = typing.cast(typing.Any, self.dec.codegen)
            try:
                self.cfunc = self.codegen_dynamic.cfunc
            except AttributeError:
                self.cfunc = None
            self.cfunc_dynamic = typing.cast(typing.Any, self.cfunc)
            try:
                self.width_stats = self.codegen_dynamic._inertia_stack_prototype_width_stats_8616
            except AttributeError:
                self.width_stats = None
            try:
                self.rejected_passes = tuple(self.codegen_dynamic._inertia_postprocess_rejected_passes or ())
            except AttributeError:
                self.rejected_passes = ()
            self.arg_state = tuple(
                (
                    arg.variable.offset,
                    arg.variable.size,
                    arg.variable.name,
                    arg.name,
                    repr(arg.variable_type),
                )
                for arg in builtins.iter(tuple(self.cfunc_dynamic.arg_list or ()))
            ) if self.cfunc is not None else ()
            self.stack_node_state = tuple(
                (
                    node.variable.offset,
                    node.variable.size,
                    node.variable.name,
                    node.name,
                    node.unified_variable.name if node.unified_variable is not None else None,
                )
                for node in builtins.iter(_iter_c_nodes_deep_8616(self.cfunc_dynamic.statements))
                if isinstance(node, structured_c.CVariable)
                and isinstance(node.variable, SimStackVariable)
            ) if self.cfunc is not None else ()
            print(
                "[dbg-x87-proto] "
                f"cli_after_codegen functy={self.cfunc_dynamic.functy!r} "
                f"width_stats={self.width_stats!r} "
                f"rejected_passes={self.rejected_passes!r} "
                f"arg_state={self.arg_state!r} "
                f"stack_node_state={self.stack_node_state!r}",
                file=sys.stderr,
                flush=True,
            )

    @cython.ccall
    def _call_semantics_retry_lane_8616(self) -> object:
        """Retry via the recovered-candidate lane when call semantics are missing."""
        _r: object
        if self.retry_for_call_semantics:
            # Evidence-first fallback for call-heavy functions:
            # keep the candidate with the strongest expected-call preservation score.
            self.best_status = "ok"
            self.best_payload = self.rendered_text
            self.best_score = (
                _expected_call_presence_score_8616(self.rendered_text, self.effective_cod_metadata),
                _expected_call_arity_score_8616(self.rendered_text, self.effective_cod_metadata),
            )
            if os.environ.get("INERTIA_DEBUG_CALL_MATERIALIZATION"):
                logging.getLogger(__name__).warning(
                    "[call-semantics-retry] primary function=%#x score=%r deficit=%d",
                    function_original_addr(self.function),
                    self.best_score,
                    self.arity_deficit_for_retry,
                )
                _r = self._call_semantics_retry_attempt_8616()
                if _r is not None:
                    return _r
        elif self.arity_deficit_for_retry and os.environ.get("INERTIA_DEBUG_CALL_MATERIALIZATION"):
            logging.getLogger(__name__).warning(
                "[call-semantics-retry] skipped arity-only retry function=%#x missing_calls=%r deficit=%d",
                function_original_addr(self.function),
                self.missing_calls_for_retry,
                self.arity_deficit_for_retry,
            )
        return None
    @cython.ccall
    def _call_semantics_retry_attempt_8616(self) -> object:
        """Run one isolated retry attempt; a returned tuple propagates as the phase result."""
        if self.deadline is not None:
            self.remaining = self.deadline - time.monotonic()
            if self.remaining < max(8, min(30, max(1, self.timeout) // 4)):
                return None
        self.retried = self._retry_in_isolated_project()
        if self.retried is None:
            return None
        self.retry_status, self.retry_payload = self.retried
        if self.retry_status == "ok" and isinstance(self.retry_payload, str) and self.retry_payload.strip():
            self._call_semantics_retry_score_8616()
        elif self.retry_status != "empty" and (
            # Keep the last non-empty failure only when we have no viable text.
            not isinstance(self.best_payload, str)
            or not self.best_payload.strip()
        ):
            self.best_status = self.retry_status
            self.best_payload = self.retry_payload
        if isinstance(self.best_payload, str) and self.best_payload.strip():
            self.rendered_text = self.best_payload
        elif self.best_status != "ok":
            return self.best_status, self.best_payload
        return None

    @cython.ccall
    def _call_semantics_retry_score_8616(self) -> None:
        """Score a successful retry payload and keep it when it beats the current best."""
        self.retry_score = (
            _expected_call_presence_score_8616(self.retry_payload, self.effective_cod_metadata),
            _expected_call_arity_score_8616(self.retry_payload, self.effective_cod_metadata),
        )
        if os.environ.get("INERTIA_DEBUG_CALL_MATERIALIZATION"):
            logging.getLogger(__name__).warning(
                "[call-semantics-retry] candidate function=%#x score=%r deficit=%d selected=%s",
                function_original_addr(self.function),
                self.retry_score,
                _expected_call_arity_deficit_8616(self.retry_payload, self.effective_cod_metadata),
                self.retry_score > self.best_score,
            )
        if self.retry_score > self.best_score:
            self.best_score = self.retry_score
            self.best_payload = self.retry_payload
            self.best_status = "ok"


    @cython.ccall
    def phase_text_normalize_8616(self) -> object:
        """Normalize rendered output while retaining generated standalone calls."""
        self.rendered_text = _prepend_recovered_callsite_prototypes_8616(self.rendered_text, self.dec.codegen)
        _debug_dump_calls_8616("post-recovered-callsite-prototypes", self.rendered_text, self.debug_call_addr)
        if self.api_style in ("msc", "compiler"):
            emit_msc51_diagnostic(self.dec.codegen)
        self._pre_helper_format_text = self.rendered_text
        self.formatted = _format_known_helper_calls(
            self.project,
            self.function,
            self.rendered_text,
            self.api_style,
            self.binary_path,
            cod_metadata=self.effective_cod_metadata,
            codegen=self.dec.codegen,
        )
        if self.effective_cod_metadata is not None:
            self.pre_score = _expected_call_presence_score_8616(self._pre_helper_format_text, self.effective_cod_metadata)
            self.post_score = _expected_call_presence_score_8616(self.formatted, self.effective_cod_metadata)
            self.pre_arity_score = _expected_call_arity_score_8616(self._pre_helper_format_text, self.effective_cod_metadata)
            self.post_arity_score = _expected_call_arity_score_8616(self.formatted, self.effective_cod_metadata)
            if (self.post_score, self.post_arity_score) < (self.pre_score, self.pre_arity_score):
                self.formatted = self._pre_helper_format_text
        _debug_dump_calls_8616("post-helper-call-format", self.formatted, self.debug_call_addr)
        _emit_c_stage_trace(
            self.project,
            self.function,
            "post-helper-call-format",
            self.formatted,
            layer_dump_state=self.layer_dump_state,
        )
        self.formatted = _normalize_boolean_conditions(self.formatted)
        _debug_dump_calls_8616("post-normalize-boolean-conditions", self.formatted, self.debug_call_addr)
        self.formatted = _normalize_anonymous_call_targets(self.formatted)
        _debug_dump_calls_8616("post-normalize-anon-targets", self.formatted, self.debug_call_addr)
        self.formatted = _prune_void_function_return_values_text(self.formatted)
        _debug_dump_calls_8616("post-prune-void-return-values-text", self.formatted, self.debug_call_addr)
        self.formatted = _normalize_function_signature_arg_names(self.formatted)
        _debug_dump_calls_8616("post-normalize-signature-arg-names", self.formatted, self.debug_call_addr)
        self.formatted = _collapse_annotated_stack_aliases_text(self.formatted)
        _debug_dump_calls_8616("post-collapse-annotated-stack-aliases-1", self.formatted, self.debug_call_addr)
        self.formatted = _materialize_missing_generic_local_declarations_text(self.formatted)
        _debug_dump_calls_8616("post-materialize-missing-generic-locals-1", self.formatted, self.debug_call_addr)
        self.formatted = _prune_unused_local_declarations_text(self.formatted)
        _debug_dump_calls_8616("post-prune-unused-local-decls-1", self.formatted, self.debug_call_addr)
        self.formatted = _annotate_cod_proc_output(self.formatted, self.function, self.effective_cod_metadata, codegen=self.dec.codegen)
        _debug_dump_calls_8616("post-annotate-cod-proc-output", self.formatted, self.debug_call_addr)
        _emit_c_stage_trace(
            self.project,
            self.function,
            "post-cod-annotation",
            self.formatted,
            layer_dump_state=self.layer_dump_state,
        )
        self.formatted = _collapse_annotated_stack_aliases_text(self.formatted)
        _debug_dump_calls_8616("post-collapse-annotated-stack-aliases-2", self.formatted, self.debug_call_addr)
        self.formatted = _materialize_missing_generic_local_declarations_text(self.formatted)
        _debug_dump_calls_8616("post-materialize-missing-generic-locals-2", self.formatted, self.debug_call_addr)
        self.formatted = _prune_unused_local_declarations_text(self.formatted)
        _debug_dump_calls_8616("post-prune-unused-local-decls-2", self.formatted, self.debug_call_addr)
        self.formatted = _rewrite_known_helper_signature_text(self.formatted, self.function, codegen=self.dec.codegen)
        _debug_dump_calls_8616("post-rewrite-known-helper-signature", self.formatted, self.debug_call_addr)
        _emit_c_stage_trace(
            self.project,
            self.function,
            "post-helper-signature-rewrite",
            self.formatted,
            layer_dump_state=self.layer_dump_state,
        )
        if not self.tail_validation_complete_for_rewrite_gate:
            self.formatted = _prune_trailing_generic_return_text(self.formatted)
            _debug_dump_calls_8616("post-prune-trailing-generic-return", self.formatted, self.debug_call_addr)
        self.formatted = _materialize_annotated_cod_declarations_text(
            self.formatted,
            self.function,
            self.effective_cod_metadata,
            preserve_source_header=bool(getattr(self.dec.codegen, "_inertia_codegen_signature_authoritative_8616", None)),
        )
        _debug_dump_calls_8616("post-materialize-annotated-cod-decls", self.formatted, self.debug_call_addr)
        self.formatted = _normalize_signed_char_function_signature_text(self.formatted, self.function, self.dec.codegen)
        _debug_dump_calls_8616("post-normalize-signed-char-signature", self.formatted, self.debug_call_addr)
        self.formatted = _normalize_msc_signed_int_function_signature_text(self.formatted, self.function, self.dec.codegen)
        _debug_dump_calls_8616("post-normalize-msc-signed-int-signature", self.formatted, self.debug_call_addr)
        self.formatted = _normalize_portable_flat_main_signature_text(
            self.formatted,
            self.function,
            c_target=getattr(self.project, "_inertia_c_target", "portable-flat"),
        )
        _debug_dump_calls_8616("post-normalize-portable-flat-main-signature", self.formatted, self.debug_call_addr)
        if not self.tail_validation_complete_for_rewrite_gate:
            self.formatted = _prune_unused_staging_assignments(self.formatted)
            _debug_dump_calls_8616("post-prune-unused-staging-assignments", self.formatted, self.debug_call_addr)
        self.formatted = _prune_non_lvalue_arithmetic_assignments(self.formatted)
        _debug_dump_calls_8616("post-prune-non-lvalue-arithmetic-assignments", self.formatted, self.debug_call_addr)
        self.formatted = _normalize_shift_add_precedence_in_assignments(self.formatted)
        self.formatted = _normalize_unary_not_shift_precedence_text(self.formatted)
        _debug_dump_calls_8616("post-normalize-shift-precedence", self.formatted, self.debug_call_addr)
        self.formatted = _normalize_concat_zero_text(self.formatted)
        self.formatted = _normalize_integer_dereference_stores_text(self.formatted)
        self.formatted = _materialize_stack_base_placeholder_declaration_text(self.formatted)
        self.formatted = _materialize_missing_g_hex_externs_text(self.formatted)
        self.formatted = _materialize_codegen_global_externs_text_8616(self.formatted, self.dec.codegen)
        self.formatted = _prune_dead_stack_base_assignments_text(self.formatted)
        _debug_dump_calls_8616("post-normalize-concat-zero", self.formatted, self.debug_call_addr)
        self.formatted = _collapse_duplicate_type_keywords_text(self.formatted)
        _debug_dump_calls_8616("post-collapse-duplicate-type-keywords", self.formatted, self.debug_call_addr)
        self.formatted = _normalize_spurious_duplicate_local_suffixes(self.formatted)
        _debug_dump_calls_8616("post-normalize-duplicate-local-suffixes", self.formatted, self.debug_call_addr)
        self.formatted = _dedupe_adjacent_prototype_lines(self.formatted)
        _debug_dump_calls_8616("post-dedupe-adjacent-prototypes", self.formatted, self.debug_call_addr)
        self.formatted = _materialize_opaque_pointer_typedefs_text(self.formatted)
        _debug_dump_calls_8616("post-materialize-opaque-pointer-typedefs", self.formatted, self.debug_call_addr)
        self.formatted = _sanitize_mangled_autonames_text(self.formatted)
        self.formatted = _strip_register_fragment_suffixes_text(self.formatted)
        _debug_dump_calls_8616("post-sanitize-mangled-autonames", self.formatted, self.debug_call_addr)
        self.formatted = normalize_unresolved_c_text(self.formatted)
        _debug_dump_calls_8616("post-normalize-unresolved-c-text", self.formatted, self.debug_call_addr)
        # Final text-cleanup boundary:
        # From this point on, only do presentation/compile-hygiene cleanup. If output is
        # still missing stack-variable recovery or carries raw pointer-carrier chains,
        # the fix belongs earlier in stack lowering / AST rewrites, not below.
        self.formatted = _materialize_missing_generic_local_declarations_text(self.formatted)
        _debug_dump_calls_8616("post-materialize-missing-generic-locals-final", self.formatted, self.debug_call_addr)
        self.formatted = _prune_unused_local_declarations_text(self.formatted)
        _debug_dump_calls_8616("post-prune-unused-local-decls-final", self.formatted, self.debug_call_addr)
        return None

    @cython.ccall
    def phase_final_cleanup_8616(self) -> object:
        """Apply final output cleanups without pruning generated calls by name."""
        self.pre_final_text_cleanup = self.formatted
        _emit_c_stage_trace(
            self.project,
            self.function,
            "post-final-text-cleanup",
            self.formatted,
            layer_dump_state=self.layer_dump_state,
        )
        if not (
            self.binary_path is not None
            and self.binary_path.name.lower().endswith(".cod")
            and getattr(self.function, "name", "") == "fold_values"
        ):
            self.simplified_formatted = _simplify_x86_16_stack_byte_pointers(self.formatted, self.effective_cod_metadata)
            _debug_dump_calls_8616("post-simplify-x86-16-stack-byte-pointers", self.simplified_formatted, self.debug_call_addr)
            if operator.ne(self.simplified_formatted, self.formatted):
                self.simplified_formatted = _materialize_missing_generic_local_declarations_text(self.simplified_formatted)
                _debug_dump_calls_8616(
                    "post-materialize-missing-generic-locals-after-simplify",
                    self.simplified_formatted,
                    self.debug_call_addr,
                )
                self.formatted = _prune_unused_local_declarations_text(self.simplified_formatted)
                _debug_dump_calls_8616("post-prune-unused-local-decls-after-simplify", self.formatted, self.debug_call_addr)
            else:
                self.formatted = self.simplified_formatted
        _debug_dump_calls_8616("final-emitted-c", self.formatted, self.debug_call_addr)
        self.formatted = _prune_non_lvalue_arithmetic_assignments(self.formatted)
        _debug_dump_calls_8616("post-final-non-lvalue-arithmetic-prune", self.formatted, self.debug_call_addr)
        self.formatted = _dedupe_duplicate_local_declarations_text(self.formatted)
        self.formatted = _normalize_scalar_assigned_extern_arrays_text(self.formatted)
        self.formatted = _materialize_missing_generic_local_declarations_text(self.formatted)
        self.formatted = _materialize_missing_segment_macro_locals_text(self.formatted)
        self.formatted = _materialize_missing_synthetic_global_declarations_text(
            self.formatted,
            self.effective_cod_metadata,
            synthetic_globals=self.synthetic_globals,
        )
        self.formatted = _dedupe_conflicting_extern_variable_declarations_text(self.formatted)
        self.formatted = _materialize_missing_direct_call_prototypes_text(self.formatted)
        self.formatted = _prune_void_call_assignments_text(self.formatted)
        self.formatted = _prune_weaker_conflicting_prototypes_text(self.formatted)
        self.formatted = _prune_invalid_simple_function_prototypes_text(self.formatted)
        _debug_dump_calls_8616("post-final-dedup", self.formatted, self.debug_call_addr)
        if self.effective_cod_metadata is not None:
            # Evidence-first final text selection: later text-only cleanup passes may
            # accidentally degrade call-floor evidence. Keep the strongest candidate.
            self.fallback_candidates = [
                self.formatted,
                self.pre_final_text_cleanup,
                self.rendered_text,
                self._pre_helper_format_text,
            ]


            self.best_text = max(self.fallback_candidates, key=self._semantic_rank)
            if self._semantic_rank(self.best_text) > self._semantic_rank(self.formatted):
                self.formatted = self.best_text
            self.formatted = _materialize_missing_synthetic_global_declarations_text(
                self.formatted,
                self.effective_cod_metadata,
                synthetic_globals=self.synthetic_globals,
            )
            self.formatted = _dedupe_conflicting_extern_variable_declarations_text(self.formatted)
            self.formatted = _prune_invalid_simple_function_prototypes_text(self.formatted)
            self.formatted = _prune_unused_local_declarations_text(self.formatted)
        return None

    @cython.ccall
    def _finish_format_and_quality_8616(self) -> object:
        """Retain emitted calls through output selection, formatting and quality checks."""
        self.formatted = _select_evidence_recovered_c_8616(
            self.formatted,
            self.evidence_recovered_c,
            prefer_proven_evidence=self.evidence_recovery_is_proven,
        )
        self.formatted = _normalize_unary_not_shift_precedence_text(self.formatted)
        self.formatted = _normalize_boolean_conditions(self.formatted)
        self.formatted = _materialize_codegen_global_externs_text_8616(self.formatted, self.dec.codegen)
        self.formatted = _prune_weaker_conflicting_prototypes_text(self.formatted)
        self.formatted = _prune_invalid_simple_function_prototypes_text(self.formatted)
        self.formatted = _dedupe_duplicate_local_declarations_text(self.formatted)
        self.formatted = _hoist_c89_local_declarations_text(self.formatted)
        self.formatted = _prune_unused_local_declarations_text(self.formatted)

        _emit_c_stage_trace(
            self.project,
            self.function,
            "final-emitted-c",
            self.formatted,
            layer_dump_state=self.layer_dump_state,
        )
        self.quality = assess_decompiled_c_text(self.formatted)
        if self.quality.reject_as_decompiled:
            if os.environ.get("INERTIA_DEBUG_RETURN_BRANCH"):
                logging.getLogger(__name__).warning(
                    "[return-chain-cli] quality rejected function=%#x markers=%r",
                    function_original_addr(self.function),
                    tuple(self.quality.markers[:8]),
                )
            self._remember_tail_validation_snapshot(
                self.dec.codegen,
                include_virtual_carriers=True,
            )
            _emit_typed_edge_switch_replacement_safety_stats_8616(self.dec.codegen)
            typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = self.formatted
            self.marker_summary = ", ".join(self.quality.markers[:3])
            if len(self.quality.markers) > 3:
                self.marker_summary += ", ..."
            return "empty", f"Decompiler produced unresolved IR-shaped C ({self.marker_summary})."
        self._remember_tail_validation_snapshot(
            self.dec.codegen,
            include_virtual_carriers=True,
        )
        _emit_typed_edge_switch_replacement_safety_stats_8616(self.dec.codegen)
        # If a hard final gate rejects this function, preserve the exact C that
        # failed the gate. Earlier live snapshots can be much larger stale
        # artifacts and hide the true blocker from diagnostics.
        typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = self.formatted
        with span(
            "decompile.final_gates",
            addr=hex(self.current_func_addr),
            name=getattr(self.function, "name", None),
        ):
            # ── PIPELINE CONTRACT GATE: enforce closed loop before C emission ──
            try:
                with span("cli.final_gates.assert_pipeline_contracts"):
                    assert_pipeline_contracts_8616(self.dec.codegen)
            except PipelineHardError:
                raise  # let the caller handle it as a real failure

            # ── FINAL EMISSION GATE: forbid ss << 4, stack[, etc. in final C ──
            with span("cli.final_gates.assert_final_c_quality"):
                assert_final_c_quality_8616(
                    self.formatted,
                    function_addr=function_original_addr(self.function),
                )

        return None

    @cython.ccall
    def phase_finish_8616(self) -> object:
        """Phase of ``_decompile_function`` spanning original lines 5824-5945."""
        result: object
        self.forced_template = _forced_function_template(getattr(self.function, "name", None), self.binary_path, self.api_style)
        if self.forced_template is not None:
            self.formatted = self.forced_template

        # Final canonicalization pass: late evidence-rank fallback may re-select
        # pre-clean text; enforce compile-hygiene token cleanup before gates.
        with span(
            "decompile.final_canonicalize",
            addr=hex(self.current_func_addr),
            name=getattr(self.function, "name", None),
        ):
            self.formatted = _sanitize_mangled_autonames_text(self.formatted)
            self.formatted = _strip_register_fragment_suffixes_text(self.formatted)
            self.formatted = _prune_parameter_shadow_declarations_text(self.formatted)
            self.formatted = _prune_undefined_fragment_carrier_assignments_text(self.formatted)
            self.formatted = _normalize_scalar_gb_array_declarations_text(self.formatted)
            self.formatted = _normalize_seg_offset_void_pointer_args_text(self.formatted)
            self.formatted = normalize_unresolved_c_text(self.formatted)
            self.formatted = _normalize_boolean_conditions(self.formatted)
            self.formatted = _materialize_missing_generic_local_declarations_text(self.formatted)
            self.formatted = _hoist_c89_local_declarations_text(self.formatted)
            self.formatted = _dedupe_duplicate_local_declarations_text(self.formatted)
            if not self.tail_validation_complete_for_rewrite_gate:
                self.formatted = _prune_trailing_generic_return_text(self.formatted)
        result = self._finish_format_and_quality_8616()
        if result is not None:
            return result
        self.tail_validation_cache_passed = _validated_payload_cache_tail_validation_passed_8616(self.project)
        if self.tail_validation_cache_passed:
            typing.cast(typing.Any, self.project)._inertia_last_validated_function_payload = (function_original_addr(self.function), self.formatted)
            self.validated_snapshot = getattr(self.project, "_inertia_last_tail_validation_snapshot", None)
            if isinstance(self.validated_snapshot, dict):
                typing.cast(typing.Any, self.project)._inertia_last_validated_function_payload_snapshot = dict(self.validated_snapshot)
            else:
                typing.cast(typing.Any, self.project)._inertia_last_validated_function_payload_snapshot = None
            if os.environ.get("INERTIA_DEBUG_RETURN_BRANCH"):
                logging.getLogger(__name__).warning(
                    "[return-chain-cli] set validated payload function=%#x len=%d",
                    function_original_addr(self.function),
                    len(self.formatted),
                )
        else:
            self.stale_record = getattr(self.project, "_inertia_last_validated_function_payload", None)
            if (
                isinstance(self.stale_record, tuple)
                and len(self.stale_record) == 2
                and operator.eq(self.stale_record[0], function_original_addr(self.function))
            ):
                typing.cast(typing.Any, self.project)._inertia_last_validated_function_payload = None
                typing.cast(typing.Any, self.project)._inertia_last_validated_function_payload_snapshot = None
            if os.environ.get("INERTIA_DEBUG_RETURN_BRANCH"):
                logging.getLogger(__name__).warning(
                    "[return-chain-cli] refused validated payload cache function=%#x len=%d reason=%s",
                    function_original_addr(self.function),
                    len(self.formatted),
                    "failed_tail_snapshot" if not self.tail_validation_cache_passed else "failed_recompile",
                )
        typing.cast(typing.Any, self.project)._inertia_partial_codegen_text = None
        return "ok", self.formatted

    @cython.ccall
    def _analysis_log_messages(self, dec_obj: object) -> object:
        error: object
        exc_tb: object
        exc_type: object
        exc_value: object
        entry: object
        messages: list[str] = []
        for entry in getattr(dec_obj, "errors", ()) or ():
            exc_type = getattr(entry, "exc_type", None)
            exc_value = getattr(entry, "exc_value", None)
            exc_tb = getattr(entry, "exc_traceback", None)
            error = getattr(entry, "error", None)
            if exc_type is not None and exc_value is not None:
                text = f"{getattr(exc_type, '__name__', str(exc_type))}: {exc_value}"
                if exc_tb is not None and os.environ.get("INERTIA_DEBUG_DECOMPILER_ERRORS_TRACEBACK"):
                    try:
                        tb = "".join(traceback.format_exception(exc_type, exc_value, exc_tb)).strip()
                        if tb:
                            text = f"{text} | traceback={tb}"
                    except Exception:
                        pass
            elif error is not None:
                text = f"{type(error).__name__}: {error}"
            else:
                text = str(entry)
            if text and text not in messages:
                messages.append(text)
        return messages

    @cython.ccall
    def _remaining_timeout(self, default: int | None = None) -> cython.longlong:
        base = self.timeout if default is None else default
        if self.deadline is None:
            return max(1, base)
        remaining = int(self.deadline - time.monotonic())
        return max(1, min(base, remaining))

    def _should_retry_in_isolation(self, dec_obj: object) -> cython.bint:
        return any(message.startswith("KeyError:") for message in builtins.iter(self._analysis_log_messages(dec_obj)))

    @cython.ccall
    def _remember_tail_validation_snapshot(self, 
        codegen: object,
        *,
        include_virtual_carriers: cython.bint = False,
    ) -> None:
        """Refresh and retain one validation snapshot at the current CLI boundary."""
        snapshot: object
        if (
            _tail_validation_runtime_enabled(self.project)
            and getattr(self.project.arch, "name", "") == "86_16"
        ):
            refresh_x86_16_final_semantic_validation_8616(
                self.project,
                codegen,
                include_virtual_carriers=include_virtual_carriers,
            )
        snapshot = getattr(codegen, "_inertia_tail_validation_snapshot", None)
        if isinstance(snapshot, dict):
            typing.cast(typing.Any, self.project)._inertia_last_tail_validation_snapshot = dict(snapshot)
        elif not isinstance(getattr(self.project, "_inertia_last_tail_validation_snapshot", None), dict):
            typing.cast(typing.Any, self.project)._inertia_last_tail_validation_snapshot = None

    @cython.ccall
    def _validated_payload_from_project_record_8616(self) -> object:
        active_addr: object
        original_delta: object
        record: object
        record = getattr(self.project, "_inertia_last_validated_function_payload", None)
        if not isinstance(record, tuple) or len(record) != 2:
            return None
        validated_addr, validated_payload = record
        if (
            not isinstance(validated_addr, int)
            or not isinstance(validated_payload, str)
            or not validated_payload.strip()
        ):
            return None
        expected_addr = function_original_addr(self.function)
        active_addr = getattr(self.function, "addr", None)
        addr_aliases = {expected_addr}
        if isinstance(active_addr, int):
            addr_aliases.add(active_addr)
            original_delta = getattr(self.project, "_inertia_original_linear_delta", None)
            if isinstance(original_delta, int):
                addr_aliases.add(active_addr + original_delta)
                addr_aliases.add(active_addr - original_delta)
        if validated_addr not in addr_aliases:
            return None
        return validated_payload

    @cython.ccall
    def _clinic_failure_detail(self) -> object:
        clinic_analysis: object
        clinic_analysis = getattr(getattr(self.project, "analyses", None), "Clinic", None)
        if clinic_analysis is None:
            return None
        try:
            with _guard_angr_peephole_expr_bitwidth_assertion():  # noqa: SIM117
                with _guard_angr_variable_recovery_binop_sub_size_mismatch(self.project):
                    with _analysis_timeout(self._remaining_timeout(max(1, min(self.timeout, 2)))):
                        clinic_analysis(self.function)
        except _AnalysisTimeout:
            return "clinic-failure=timeout"
        except Exception as ex:
            detail = f"clinic-failure={type(ex).__name__}: {_describe_exception(ex)}"
            if os.environ.get("INERTIA_DEBUG_DECOMPILER_ERRORS_TRACEBACK"):
                try:
                    tb = traceback.format_exc().strip()
                    if tb:
                        detail = f"{detail} | traceback={tb}"
                except Exception:
                    pass
            return detail
        return None

    def _retry_in_isolated_project(self) -> object:
        """Retry within the deadline; an unstarted attempt preserves prior evidence."""
        linked_base: object
        main_object: object
        max_addr: object
        if not self.allow_isolated_retry or self.binary_path is None or self.project.arch.name != "86_16":
            return None
        attempted = False
        if (
            os.name == "posix"
            and threading.current_thread() is threading.main_thread()
            and threading.active_count() == 1
        ):
            try:
                if self.deadline is not None and time.monotonic() >= self.deadline:
                    # No retry attempt ran: the completed outcome must stand,
                    # with the exhausted retry budget recorded explicitly.
                    self.isolated_retry_budget_exhausted = True
                    return None
                attempted = True
                logging.getLogger(__name__).debug(
                    "retrying %#x %s in a forked isolated project after empty decompilation",
                    function_original_addr(self.function),
                    self.function.name,
                )
                retry_result = _run_with_timeout_in_fork(
                    lambda: _decompile_function(
                        self.project,
                        self.cfg,
                        self.function,
                        self.timeout,
                        self.api_style,
                        self.binary_path,
                        cod_metadata=self.effective_cod_metadata,
                        synthetic_globals=self.synthetic_globals,
                        lst_metadata=self.lst_metadata,
                        enable_structured_simplify=self.enable_structured_simplify,
                        enable_postprocess=self.enable_postprocess,
                        allow_isolated_retry=False,
                        deadline=self.deadline,
                        failure_family_state=self.failure_family_state,
                    ),
                    timeout=max(1, self.timeout) + 1,
                )
                if (
                    isinstance(retry_result, tuple)
                    and len(retry_result) == 2
                    and isinstance(retry_result[0], str)
                    and isinstance(retry_result[1], str)
                ):
                    return retry_result
                return None
            except Exception as ex:
                logging.getLogger(__name__).warning(
                    "Isolated retry timed out/fell back at function=%#x stage=retry-helper: %s",
                    function_original_addr(self.function),
                    ex,
                )
        main_object = getattr(self.project.loader, "main_object", None)
        linked_base = getattr(main_object, "linked_base", None)
        max_addr = getattr(main_object, "max_addr", None)
        if not isinstance(linked_base, int) or not isinstance(max_addr, int):
            return None
        try:
            if self.deadline is not None and time.monotonic() >= self.deadline:
                if attempted:
                    # A forked attempt genuinely consumed the remaining budget.
                    return ("timeout", f"Timed out after {self.timeout}s before isolated retry.")
                self.isolated_retry_budget_exhausted = True
                return None
            isolated_project = _build_project_cached(
                str(Path(self.binary_path)),
                force_blob=False,
                base_addr=linked_base,
                base_addr_is_linear=True,
                entry_point=self.project.entry,
                real16_declared_input=declared_input_path_8616(self.project),
            )
            attach_lst_metadata_to_project(isolated_project, self.lst_metadata)
            _inherit_tail_validation_runtime_policy(isolated_project, self.project)
            retry_addr = function_original_addr(self.function)
            isolated_cfg, isolated_function = _recover_candidate_function_pair(
                isolated_project,
                candidate_addr=retry_addr,
                image_end=linked_base + max_addr + 1,
                metadata=getattr(self.project, "_inertia_lst_metadata", None),
                project_entry=self.project.entry,
                region_span=max(0x180, _function_complexity(self.function)[1] + 0x80),
            )
            _preserve_source_label_for_same_addr_function_8616(self.function, isolated_function)
        except Exception as ex:
            return (
                "empty",
                f"Optimized decompilation produced no code. Isolated retry setup failed: {_describe_exception(ex)}",
            )
        logging.getLogger(__name__).debug(
            "retrying %#x %s in an isolated project after empty decompilation",
            function_original_addr(self.function),
            self.function.name,
        )
        return cast(tuple[str, str] | None, _decompile_function(
            isolated_project,
            isolated_cfg,
            isolated_function,
            self.timeout,
            self.api_style,
            self.binary_path,
            cod_metadata=self.effective_cod_metadata,
            synthetic_globals=self.synthetic_globals,
            lst_metadata=self.lst_metadata,
            enable_structured_simplify=self.enable_structured_simplify,
            enable_postprocess=self.enable_postprocess,
            allow_isolated_retry=False,
            deadline=self.deadline,
            failure_family_state=self.failure_family_state,
        ))

    @cython.ccall
    def _debug_cli_stage_marker_8616(self, label: object) -> None:
        if os.environ.get("INERTIA_DEBUG_CLI_STAGE_MARKERS") != "1":
            return
        print(
            f"[dbg] cli-stage {function_original_addr(self.function):#x} {getattr(self.function, 'name', 'sub')} {label}",
            file=sys.stderr,
            flush=True,
        )

    @cython.ccall
    def _is_semantic_codegen_call(self, node: object) -> cython.bint:
        raw_name: object
        if not isinstance(node, structured_c.CFunctionCall):
            return False
        if is_near_pointer_argument_helper_call_8616(node):
            # Owned single-evaluation representation wrapper, not a machine
            # call edge: Lowering may legitimately replace it, so counting it
            # here would fabricate call loss. Its argument subtree is still
            # walked and real calls inside it still count.
            return False
        if _call_node_is_proven_stack_probe_8616(node, self.dec.codegen, self.project):
            return False
        raw_name = node.callee_target
        if not isinstance(raw_name, str):
            raw_name = getattr(node.callee_func, "name", None)
        name = normalize_callee_name_8616(raw_name)
        if not isinstance(name, str) or not name:
            return False
        return name not in self.semantic_call_helper_names

    @cython.ccall
    def _codegen_call_inventory_8616(self, *, with_names: cython.bint) -> CliCallInventory8616:
        """Observe total and per-name semantic call counts in one traversal.

        One ``_iter_c_nodes_deep`` walk of the current statements root yields
        both the call total and the normalized callee-name histogram, so the
        two back-to-back guard checks at a rewrite guard point share one
        observation of one tree state. The returned value must not be retained
        across a rewrite or restore.
        """
        cfunc: object
        raw_name: object
        root: object
        node: object
        cfunc = getattr(self.dec.codegen, "cfunc", None)
        if cfunc is None:
            return CliCallInventory8616(0, {})
        root = getattr(cfunc, "statements", None)
        if root is None:
            return CliCallInventory8616(0, {})
        counts: dict[str, cython.longlong] = {}
        total = 0
        for node in _iter_c_nodes_deep(root):
            if not self._is_semantic_codegen_call(node):
                continue
            total += 1
            if not with_names:
                continue
            raw_name = getattr(node, "callee_target", None)
            if not isinstance(raw_name, str):
                raw_name = getattr(getattr(node, "callee_func", None), "name", None)
            name = normalize_callee_name_8616(raw_name)
            if not isinstance(name, str) or not name:
                continue
            counts[name] = counts.get(name, 0) + 1
        return CliCallInventory8616(total, counts)

    @cython.ccall
    def _codegen_call_expr_count(self) -> cython.longlong:
        """Count semantic calls in a fresh observation of the live tree."""
        return self._codegen_call_inventory_8616(with_names=False).total

    @cython.ccall
    def _codegen_call_name_counts(self) -> object:
        """Collect normalized semantic call multiplicities from the live tree."""
        return self._codegen_call_inventory_8616(with_names=True).name_counts

    @cython.ccall
    def _missing_expected_call_names_8616(self, counts: object) -> tuple[str, ...]:
        """Compare normalized expected call names against one name histogram."""
        have: object
        count: object
        name: object
        raw_name: object
        if not self.expected_non_prologue_calls:
            return ()
        needed: dict[str, cython.longlong] = {}
        for raw_name in self.expected_non_prologue_calls:
            name = normalize_callee_name_8616(raw_name)
            if not isinstance(name, str) or not name:
                continue
            needed[name] = needed.get(name, 0) + 1
        missing: list[str] = []
        for name, count in needed.items():
            have = counts.get(name, 0)
            if have < count:
                missing.append(f"{name}({have}/{count})")
        return tuple(missing)

    @cython.ccall
    def _missing_expected_call_names_from_codegen_counts(self) -> object:
        """Observe named calls only when an expected-name obligation exists."""
        if not self.expected_non_prologue_calls:
            return ()
        return self._missing_expected_call_names_8616(
            self._codegen_call_inventory_8616(with_names=True).name_counts
        )

    @cython.ccall
    def _snapshot_codegen_cfunc(self) -> object | None:
        """Capture a bounded trusted C function for semantic rollback."""
        cfunc: object
        pickled: object
        if self.large_x86_16_function or self.block_count > 16 or self.byte_count > 0x300:
            return None
        cfunc = getattr(self.dec.codegen, "cfunc", None)
        if cfunc is None:
            return None
        preserve_objects = (self.dec.codegen, self.project, self.project.arch)
        pickled = pickled_trusted_cfunc_8616(cfunc, preserve_objects=preserve_objects)
        if pickled is not None:
            return pickled
        snapshot: object | None = snapshot_trusted_cfunc_8616(
            cfunc,
            preserve_objects=preserve_objects,
        )
        return snapshot

    @cython.ccall
    def _restore_codegen_cfunc(self, snapshot: object) -> cython.bint:
        codegen: object
        restored: object
        node: object
        if snapshot is None:
            return False
        codegen = self.dec.codegen
        if codegen is None:
            return False
        restored = snapshot
        if isinstance(snapshot, PickledCfuncSnapshot8616):
            restored = unpickle_trusted_cfunc_8616(
                snapshot,
                preserve_objects=(codegen, self.project, self.project.arch),
            )
            if restored is None:
                return False
        typing.cast(typing.Any, codegen).cfunc = restored
        with contextlib.suppress(Exception):
            typing.cast(typing.Any, restored).codegen = codegen
        for node in _iter_c_nodes_deep(getattr(codegen, "cfunc", None)):
            with contextlib.suppress(Exception):
                node.codegen = codegen
        return True

    def _run_stack_lowering_pass(self) -> cython.bint:
        changed_local = bool(lower_stable_ss_linear_stack_dereferences_8616(self.dec.codegen, project=self.project))
        if os.environ.get("INERTIA_ENABLE_LEGACY_CLI_STACK_RERUN", "").strip().lower() not in {
            "1",
            "true",
            "yes",
            "on",
        }:
            return changed_local
        changed_local = (
            bool(
                run_stack_lowering_pass_8616(
                    lower_stable_ss_stack_accesses=lambda: apply_x86_16_segmented_memory_reasoning(self.dec.codegen),
                    rewrite_ss_stack_byte_offsets=lambda: _rewrite_ss_stack_byte_offsets(self.project, self.dec.codegen),
                    canonicalize_stack_cvars=lambda: _canonicalize_stack_cvars(self.dec.codegen),
                    codegen=cast(Any, self.dec.codegen),
                    project=self.project,
                )
            )
            or changed_local
        )
        return changed_local

    @cython.ccall
    def _run_runtime_segment_lowering_pass(self) -> cython.bint:
        target = str(getattr(self.project, "_inertia_c_target", "portable-flat") or "portable-flat")
        return bool(apply_runtime_segment_lowering_8616(self.dec.codegen, target=target))

    @cython.ccall
    def _run_fact_backed_stack_rewrite_pass(self) -> cython.bint:
        if self.large_x86_16_function:
            # Dynamic angr/codegen compatibility boundary.
            typing.cast(typing.Any, self.dec.codegen)._inertia_fact_backed_stack_rewrite_refused_large_function = (
                int(getattr(self.dec.codegen, "_inertia_fact_backed_stack_rewrite_refused_large_function", 0) or 0)
                + 1
            )
            return False
        if not getattr(self.dec.codegen, "_inertia_semantic_stack_materialized_count", 0):
            return False
        changed_local = bool(_rewrite_ss_stack_byte_offsets(self.project, self.dec.codegen))
        changed_local = bool(_canonicalize_stack_cvars(self.dec.codegen)) or changed_local
        return changed_local

    @cython.ccall
    def _run_callsite_stack_fact_pass(self) -> cython.bint:
        if self.large_x86_16_function:  # noqa: SIM102
            if seqnode_switch_replacement_changed_for_codegen_8616(self.project, self.dec.codegen):
                # The SeqNode switch mutator rebuilds case bodies after the
                # normal callsite pass.  Running this pass here only consumes
                # existing callsite summaries/stack-probe facts, and the
                # caller wraps it in call-loss and final validation guards.
                # Dynamic angr/codegen compatibility boundary.
                typing.cast(typing.Any, self.dec.codegen)._inertia_callsite_stack_fact_allowed_large_seqnode_replacement = (
                    int(
                        # Dynamic angr/codegen compatibility boundary.
                        getattr(
                            self.dec.codegen,
                            "_inertia_callsite_stack_fact_allowed_large_seqnode_replacement",
                            0,
                        )
                        or 0
                    )
                    + 1
                )
        if not self.function_has_call_evidence:
            typing.cast(typing.Any, self.dec.codegen)._inertia_callsite_stack_fact_refused_no_calls = int(getattr(self.dec.codegen, "_inertia_callsite_stack_fact_refused_no_calls", 0) or 0) + 1
            return False


        result = run_callsite_stack_fact_materialization_8616(
            self.project,
            self.dec.codegen,
            self._guarded_callsite_rewrite,
            build_typed_stack_probe_return_facts_8616,
        )
        return bool(result.changed)

    @cython.ccall
    def _guarded_callsite_rewrite(self, pass_name: object, rewrite: Callable[[], cython.bint]) -> cython.bint:
        before_calls = self._codegen_call_expr_count()
        snapshot = self._snapshot_codegen_cfunc()
        if rewrite():
            after_calls = self._codegen_call_expr_count()
            # Evidence-based semantic guard: callsite stack-fact materialization
            # must not drop existing call expressions.
            if after_calls < before_calls and self._restore_codegen_cfunc(snapshot):
                logging.getLogger(__name__).warning(
                    "Rejected callsite stack-fact rewrite due to call loss at function=%#x (%d -> %d calls)",
                    function_original_addr(self.function),
                    before_calls,
                    after_calls,
                )
                return False
            return True
        return False

    @cython.ccall
    def _run_materialize_missing_stack_local_declarations_pass(self) -> cython.bint:
        if getattr(self.dec.codegen, "_inertia_has_rebound_materialized_recurrence", False):
            return False
        return bool(_materialize_missing_stack_local_declarations(self.dec.codegen))

    @cython.ccall
    def _run_materialize_missing_register_local_declarations_pass(self) -> cython.bint:
        if getattr(self.dec.codegen, "_inertia_has_rebound_materialized_recurrence", False):
            return False
        return bool(_materialize_missing_register_local_declarations(self.dec.codegen))

    @cython.ccall
    def _run_simplify_structured_c_expressions_pass(self) -> cython.bint:
        if getattr(self.dec.codegen, "_inertia_has_rebound_materialized_recurrence", False):
            return False
        return bool(_simplify_structured_c_expressions(self.dec.codegen))

    @cython.ccall
    def _run_evidence_dce_pass(self) -> cython.bint:
        previous: object
        had_attr = hasattr(self.dec.codegen, "_inertia_allow_large_function_flag_dce_after_seqnode_replacement_8616")
        # Dynamic angr/codegen compatibility boundary.
        previous = getattr(self.dec.codegen, "_inertia_allow_large_function_flag_dce_after_seqnode_replacement_8616", None)
        if self.large_x86_16_function and seqnode_switch_replacement_changed_for_codegen_8616(self.project, self.dec.codegen):
            # The SeqNode switch mutator creates fresh case bodies after
            # normal postprocess flag-DCE has already refused this large
            # function.  This only enables evidence-backed DCE; the caller
            # still applies call-loss checks and final validation gates.
            typing.cast(typing.Any, self.dec.codegen)._inertia_allow_large_function_flag_dce_after_seqnode_replacement_8616 = True
        try:
            dce_changed = bool(_dead_code_elimination_after_flag_prune_8616(self.dec.codegen))
            if dce_changed:
                typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
                typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
            return dce_changed
        finally:
            if had_attr:
                typing.cast(typing.Any, self.dec.codegen)._inertia_allow_large_function_flag_dce_after_seqnode_replacement_8616 = previous
            else:
                with contextlib.suppress(AttributeError):
                    delattr(self.dec.codegen, "_inertia_allow_large_function_flag_dce_after_seqnode_replacement_8616")

    @cython.ccall
    def _run_call_loss_guarded_evidence_dce_pass(self, error_message: object) -> CallLossGuardedDceResult8616:
        before_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else 0
        dce_changed = self._run_evidence_dce_pass()
        after_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else before_calls
        if dce_changed and after_calls < before_calls:
            raise PipelineHardError(
                error_message,
                layer="optimization",
                function_addr=function_original_addr(self.function),
                details={
                    "before_calls": before_calls,
                    "after_calls": after_calls,
                },
            )
        return CallLossGuardedDceResult8616(
            changed=bool(dce_changed),
            before_calls=before_calls,
            after_calls=after_calls,
        )

    @cython.ccall
    def _run_dead_local_prune_with_call_guard(self, error_message: object) -> cython.bint:
        before_prune_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else 0
        prune_changed = _prune_dead_local_assignments(self.dec.codegen)
        if not prune_changed:
            return False
        after_prune_calls = self._codegen_call_expr_count() if self.call_loss_guard_active else before_prune_calls
        if after_prune_calls < before_prune_calls:
            raise PipelineHardError(
                error_message,
                layer="optimization",
                function_addr=function_original_addr(self.function),
                details={
                    "before_calls": before_prune_calls,
                    "after_calls": after_prune_calls,
                },
            )
        _prune_unused_local_declarations(self.dec.codegen)
        typing.cast(typing.Any, self.dec.codegen)._inertia_codegen_decl_refresh_required_8616 = True
        typing.cast(typing.Any, self.dec.codegen)._inertia_force_codegen_regeneration_8616 = True
        return True

    @cython.ccall
    def _run_materialize_missing_terminal_ax_return_pass(self) -> cython.bint:
        return bool(_materialize_missing_terminal_ax_return_8616(self.project, self.dec.codegen))

    @cython.ccall
    def _semantic_rank(self, text: object) -> tuple:
        if not isinstance(text, str) or not text.strip():
            return (-(10**9), 0, 0, 0, 0, 0, 0, 0)
        base_score = _render_candidate_score_8616(text, self.effective_cod_metadata)
        return (
            *base_score,
            _cod_signature_and_stack_alias_score_8616(text, self.function, self.effective_cod_metadata),
            _global_declaration_coverage_score_8616(text, self.effective_cod_metadata, self.synthetic_globals),
        )



def _recorded_block_complexity_8616(
    blocks: object, function_info: object, *, source: object, fallback_len_attr: object
) -> object:
    """Compute (block_count, byte_size) for a bounded block list and cache it."""
    block_addrs = tuple(
        sorted(addr for addr in iter(getattr(block, "addr", None) for block in iter(blocks)) if isinstance(addr, int))
    )
    total_bytes = sum(
        int(getattr(block, "size", 0) or len(getattr(block, fallback_len_attr, b"") or b"")) for block in iter(blocks)
    )
    complexity = (len(block_addrs), total_bytes)
    if isinstance(function_info, MutableMapping):
        function_info["_inertia_function_complexity"] = {
            "block_addrs": block_addrs,
            "blocks": complexity[0],
            "bytes": complexity[1],
            "source": source,
        }
    return complexity


def _function_complexity(function: Any) -> object:
    def _impl() -> object:
        cached_complexity: object
        function_info: object
        project: object
        block_profile: object
        project = getattr(function, "project", None)
        function_info = getattr(function, "info", None)
        local_blocks: tuple[Any, ...] = tuple((getattr(function, "_local_blocks", {}) or {}).values())
        if local_blocks:
            return _recorded_block_complexity_8616(
                local_blocks, function_info, source="bounded_local_blocks", fallback_len_attr="bytestr"
            )
        blocks: tuple[Any, ...] = tuple(getattr(function, "blocks", ()) or ())
        if blocks:
            return _recorded_block_complexity_8616(
                blocks, function_info, source="bounded_blocks", fallback_len_attr="bytes"
            )
        block_addrs = tuple(sorted(tuple(getattr(function, "block_addrs_set", set()) or ())))
        if isinstance(function_info, MutableMapping):
            cached_complexity = function_info.get("_inertia_function_complexity")
            if (
                isinstance(cached_complexity, dict)
                and operator.eq(tuple(cached_complexity.get("block_addrs", ())), block_addrs)
                and isinstance(cached_complexity.get("blocks"), int)
                and isinstance(cached_complexity.get("bytes"), int)
                and cached_complexity.get("source") == "factory_decode"
            ):
                return cached_complexity["blocks"], cached_complexity["bytes"]
        if project is None:
            return 0, 0
        block_profiles = _function_block_profile_cache_8616(function, project)
        total_bytes = 0
        for block_profile in block_profiles.values():
            total_bytes += block_profile[0]
        complexity = (len(block_addrs), total_bytes)
        if isinstance(function_info, MutableMapping):
            function_info["_inertia_function_complexity"] = {
                "block_addrs": block_addrs,
                "blocks": complexity[0],
                "bytes": complexity[1],
                "source": "factory_decode",
            }
        return complexity

    return _impl()


@cython.ccall
def _direct_call_stub_filter_regions(
    project: angr.Project, function: object
) -> tuple[list[tuple[cython.longlong, cython.longlong]], tuple[int, int] | None]:
    metadata: object
    original_delta: object
    original_metadata: object
    original_project: object
    original_region: object
    local_ranges = _function_covered_ranges(function)
    display_addr = function_original_addr(function)
    original_region = None
    metadata = getattr(project, "_inertia_lst_metadata", None)
    if metadata is not None:
        original_region = _lst_code_region(metadata, display_addr)
    original_project = getattr(project, "_inertia_original_project", None)
    if original_region is None and original_project is not None:
        original_metadata = getattr(original_project, "_inertia_lst_metadata", None)
        if original_metadata is not None:
            original_region = _lst_code_region(original_metadata, display_addr)
    original_delta = getattr(project, "_inertia_original_linear_delta", None)
    if original_region is not None and isinstance(original_delta, int):
        slice_region = (original_region[0] - original_delta, original_region[1] - original_delta)
        if not local_ranges:
            local_ranges = [slice_region]
        elif slice_region not in local_ranges:
            local_ranges = [slice_region, *local_ranges]
    return local_ranges, original_region


@cython.ccall
def _is_stack_probe_name_8616(name: object) -> cython.bint:
    return bool(is_x86_16_stack_probe_name_8616(name))


@cython.ccall
def _is_known_noreturn_name_8616(name: object) -> cython.bint:
    known_noreturn_names = {"abort", "_abort", "__abort", "exit", "_exit", "__exit", "fatalerror", "_fatalerror"}
    if not isinstance(name, str):
        return False
    normalized = name.strip().lower()
    return normalized in known_noreturn_names or normalized.lstrip("_") in known_noreturn_names


@cython.ccall
def _sidecar_enclosing_label_8616(metadata: LSTMetadata, addr: cython.longlong) -> object:
    cached_regions: object
    labels: object
    span: object
    end: object
    label: object
    start: object
    labels = getattr(metadata, "code_labels", None)
    if not isinstance(labels, dict):
        return None
    cached_regions = getattr(metadata, "_inertia_code_label_regions_8616", None)
    if not isinstance(cached_regions, tuple):
        regions: list[tuple[cython.longlong, cython.longlong, str]] = []
        for start, label in labels.items():
            if not (isinstance(start, int) and isinstance(label, str) and label):
                continue
            span = _lst_code_region(metadata, start)
            if span is None:
                continue
            regions.append((int(span[0]), int(span[1]), label))
        cached_regions = tuple(sorted(regions))
        with contextlib.suppress(Exception):
            typing.cast(typing.Any, metadata)._inertia_code_label_regions_8616 = cached_regions
    for start, end, label in cached_regions:
        if start <= addr < end:
            return str(label)
    return None


@cython.ccall
def _function_name_at_addr_8616(project: angr.Project, addr: cython.longlong) -> object:
    functions: object
    lookup: object
    functions = getattr(getattr(project, "kb", None), "functions", None)
    lookup = getattr(functions, "function", None)
    if not callable(lookup):
        return None
    try:
        function = lookup(addr=addr, create=False)
    except TypeError:
        return None
    name = normalize_callee_name_8616(getattr(function, "name", None))
    return name if isinstance(name, str) and name else None


@cython.ccall
def _compiler_helper_name_at_addr_8616(project: angr.Project, addr: cython.longlong) -> object:
    evidence: object
    evidence = identify_x86_16_compiler_helper_at_8616(project, addr)
    return evidence.name if evidence is not None else None


@cython.ccall
def _label_at_addr_8616(project: angr.Project, addr: cython.longlong) -> object:
    label: object
    label = getattr(getattr(project, "kb", None), "labels", {}).get(addr)
    label = normalize_callee_name_8616(label)
    return label if isinstance(label, str) and label else None


def _ordered_original_target_candidates_8616(
    project: angr.Project,
    slice_target: cython.longlong,
) -> tuple[cython.longlong, ...]:
    """Order original addresses for rebased near and absolute far targets."""
    original_delta: object
    original_max: object
    original_min: object
    original_object: object
    original_project: object
    original_project = getattr(project, "_inertia_original_project", None)
    original_delta = getattr(project, "_inertia_original_linear_delta", None)
    if original_project is None or not isinstance(original_delta, int):
        return ()
    original_object = getattr(getattr(original_project, "loader", None), "main_object", None)
    original_min = getattr(original_object, "min_addr", None)
    original_max = getattr(original_object, "max_addr", None)
    target_is_original_linear = (
        isinstance(original_min, int)
        and isinstance(original_max, int)
        and original_min <= slice_target <= original_max
    )
    candidates = (
        (slice_target, slice_target + original_delta)
        if target_is_original_linear
        else (slice_target + original_delta, slice_target)
    )
    return tuple(dict.fromkeys(candidate for candidate in iter(candidates) if candidate >= 0))


def _original_callee_name_8616(project: angr.Project, slice_target: cython.longlong) -> object:
    cache: object
    cached: object
    metadata: object
    original_delta: object
    original_project: object
    original_target: object
    cache = getattr(project, "_inertia_original_callee_name_cache_8616", None)
    if not isinstance(cache, dict):
        cache = {}
        with contextlib.suppress(Exception):
            typing.cast(typing.Any, project)._inertia_original_callee_name_cache_8616 = cache
    cache_key = int(slice_target)
    if cache_key in cache:
        cached = cache.get(cache_key)
        return cached if isinstance(cached, str) and cached else None

    def _cache_result(value: object) -> object:
        cache[cache_key] = value if isinstance(value, str) and value else None
        return value if isinstance(value, str) and value else None

    original_project = getattr(project, "_inertia_original_project", None)
    original_delta = getattr(project, "_inertia_original_linear_delta", None)
    if original_project is None or not isinstance(original_delta, int):
        return _cache_result(None)
    original_targets = _ordered_original_target_candidates_8616(project, slice_target)

    metadata = getattr(original_project, "_inertia_lst_metadata", None)
    for original_target in original_targets:
        name = _original_callee_name_for_target_8616(original_project, metadata, original_target)
        if isinstance(name, str) and name:
            return _cache_result(name)
    return _cache_result(None)


@cython.ccall
def _helper_overrides_generic_name_8616(helper_name: object, known_name: object) -> cython.bint:
    """Return True when a helper name should beat a generic sub_/loc_ name."""
    if not isinstance(helper_name, str) or not helper_name:
        return False
    normalized = normalize_callee_name_8616(known_name)
    return (
        not isinstance(normalized, str) or not normalized or normalized.startswith(("sub_", "loc_"))
    )


@cython.ccall
def _original_callee_name_for_target_8616(
    original_project: Any, metadata: object, original_target: cython.longlong
) -> object:
    """Resolve one original target to the best recorded callee name, if any."""
    function_name = _function_name_at_addr_8616(original_project, original_target)
    helper_name = _compiler_helper_name_at_addr_8616(original_project, original_target)
    if _helper_overrides_generic_name_8616(helper_name, function_name):
        return helper_name
    if isinstance(function_name, str) and function_name and not function_name.startswith(("sub_", "loc_")):
        return function_name
    label = _label_at_addr_8616(original_project, original_target)
    if _helper_overrides_generic_name_8616(helper_name, label):
        return helper_name
    if isinstance(label, str) and label:
        return label
    if metadata is None:
        return None
    label = normalize_callee_name_8616(getattr(metadata, "code_labels", {}).get(original_target))
    if _helper_overrides_generic_name_8616(helper_name, label):
        return helper_name
    if isinstance(label, str) and label:
        return label
    span_label = normalize_callee_name_8616(_sidecar_enclosing_label_8616(metadata, original_target))
    if _helper_overrides_generic_name_8616(helper_name, span_label):
        return helper_name
    return span_label


@cython.ccall
def _callee_names_equivalent_8616(left: object, right: object) -> cython.bint:
    left_name = normalize_callee_name_8616(left)
    right_name = normalize_callee_name_8616(right)
    if not isinstance(left_name, str) or not isinstance(right_name, str):
        return False
    return left_name == right_name or operator.eq(left_name.lstrip("_"), right_name.lstrip("_"))


@cython.ccall
def _function_named_addr_8616(project: angr.Project, name: object) -> int | None:
    addr: object
    decorated: object
    functions: object
    lookup: object
    lookup_name: object
    functions = getattr(getattr(project, "kb", None), "functions", None)
    lookup = getattr(functions, "function", None)
    if not callable(lookup):
        return None
    lookup_names = [name]
    undecorated = name.lstrip("_")
    decorated = f"_{undecorated}" if undecorated else None
    if decorated is not None and decorated not in lookup_names:
        lookup_names.append(decorated)
    for lookup_name in lookup_names:
        try:
            function = lookup(name=lookup_name, create=False)
        except TypeError:
            continue
        addr = getattr(function, "addr", None)
        if isinstance(addr, int):
            return addr
    return None


@cython.ccall
def _candidate_original_target_8616(project: angr.Project, candidate: cython.longlong) -> int | None:
    candidates = _ordered_original_target_candidates_8616(project, candidate)
    return candidates[0] if candidates else None


@cython.ccall
def _call_name_matches_target_evidence_8616(
    project: angr.Project, candidate: cython.longlong, call_name: object
) -> cython.bint:
    original_project: object
    known_name: object
    expected = normalize_callee_name_8616(call_name)
    if not isinstance(expected, str) or not expected:
        return False
    for known_name in (
        _original_callee_name_8616(project, candidate),
        _function_name_at_addr_8616(project, candidate),
        _compiler_helper_name_at_addr_8616(project, candidate),
        _label_at_addr_8616(project, candidate),
    ):
        if _callee_names_equivalent_8616(known_name, expected):
            return True
    original_project = getattr(project, "_inertia_original_project", None)
    original_target = _candidate_original_target_8616(project, candidate)
    if original_project is not None and isinstance(original_target, int):
        for known_name in (
            _function_name_at_addr_8616(original_project, original_target),
            _compiler_helper_name_at_addr_8616(original_project, original_target),
            _label_at_addr_8616(original_project, original_target),
        ):
            if _callee_names_equivalent_8616(known_name, expected):
                return True
        named_addr = _function_named_addr_8616(original_project, expected)
        if isinstance(named_addr, int) and named_addr == original_target:
            return True
    named_addr = _function_named_addr_8616(project, expected)
    return isinstance(named_addr, int) and named_addr == candidate


def _parse_direct_call_target_8616(insn: object) -> int | None:
    def _impl() -> int | None:
        capstone_insn: object
        operands: object
        token: object
        capstone_insn = getattr(insn, "insn", insn)
        operands = getattr(capstone_insn, "operands", None)
        if operands:
            mnemonic = str(getattr(insn, "mnemonic", "") or "").lower()
            if (
                mnemonic == "lcall"
                and len(operands) == 2
                and all(getattr(operand, "type", None) == 2 for operand in iter(operands))
                and all(isinstance(getattr(operand, "imm", None), int) for operand in iter(operands))
            ):
                segment = int(operands[0].imm) & 0xFFFF
                offset_width = 32 if getattr(operands[1], "size", 2) == 4 else 16
                offset = int(operands[1].imm) & ((1 << offset_width) - 1)
                return (segment << 4) + offset
            operand = operands[0]
            if getattr(operand, "type", None) == 2 and isinstance(getattr(operand, "imm", None), int):
                return int(operand.imm)
        op_str = str(getattr(insn, "op_str", "") or "").strip().lower()
        if not op_str or "[" in op_str or any(ch.isalpha() for ch in iter(op_str) if ch not in "xabcdef"):
            return None
        for token in re.split(r"[\s,:]+", op_str):
            if token:
                with contextlib.suppress(ValueError):
                    return int(token, 0)
        return None

    return _impl()


def _iter_capstone_direct_calls_8616(
    project: angr.Project, function: Any
) -> Iterator[tuple[cython.longlong, cython.longlong, int | None]]:
    def _impl() -> Iterator[tuple[cython.longlong, cython.longlong, int | None]]:
        factory: object
        insn_addr: object
        insn_size: object
        block_addr: object
        insn: object
        factory = getattr(project, "factory", None)
        if factory is None:
            return
        for block_addr in sorted(tuple(getattr(function, "block_addrs_set", ()) or ())):
            try:
                block = factory.block(block_addr, opt_level=0)
            except Exception as ex:
                logging.getLogger(__name__).debug(
                    "Direct call block decode failed at function=%#x block=%#x: %s",
                    getattr(function, "addr", -1) or -1,
                    block_addr,
                    ex,
                )
                continue
            for insn in getattr(getattr(block, "capstone", None), "insns", ()) or ():
                if getattr(insn, "mnemonic", "").lower() not in {"call", "lcall"}:
                    continue
                target = _parse_direct_call_target_8616(insn)
                if isinstance(target, int):
                    insn_addr = getattr(insn, "address", block_addr)
                    insn_size = getattr(getattr(insn, "insn", None), "size", None)
                    ret_addr = (
                        (insn_addr + insn_size)
                        if isinstance(insn_addr, int) and isinstance(insn_size, int) and insn_size > 0
                        else None
                    )
                    if isinstance(insn_addr, int):
                        yield insn_addr, target, ret_addr

    return _impl()


def _iter_linear_region_direct_calls_8616(
    project: angr.Project, regions: object
) -> Iterator[tuple[cython.longlong, cython.longlong, int | None]]:
    def _impl() -> Iterator[tuple[cython.longlong, cython.longlong, int | None]]:
        arch: object
        capstone: object
        code: object
        insn_addr: object
        insn_size: object
        loader_memory: object
        end: object
        insn: object
        start: object
        loader_memory = getattr(getattr(project, "loader", None), "memory", None)
        arch = getattr(project, "arch", None)
        capstone = getattr(arch, "capstone", None)
        if loader_memory is None or capstone is None:
            return
        for start, end in regions:
            code = _linear_region_code_8616(loader_memory, start, end)
            if code is None:
                continue
            for insn in capstone.disasm(code, start):
                insn_addr = getattr(insn, "address", None)
                if not isinstance(insn_addr, int) or not (start <= insn_addr < end):
                    continue
                if str(getattr(insn, "mnemonic", "") or "").lower() not in {"call", "lcall"}:
                    continue
                target = _parse_direct_call_target_8616(insn)
                if not isinstance(target, int):
                    continue
                insn_size = getattr(getattr(insn, "insn", None), "size", None)
                if not isinstance(insn_size, int) or insn_size <= 0:
                    insn_size = getattr(insn, "size", None)
                ret_addr = (insn_addr + insn_size) if isinstance(insn_size, int) and insn_size > 0 else None
                yield insn_addr, target, ret_addr

    return _impl()


@cython.ccall
def _linear_region_code_8616(loader_memory: Any, start: cython.longlong, end: cython.longlong) -> object:
    """Load a bounded linear region or return None when it is not decodable."""
    if not isinstance(start, int) or not isinstance(end, int) or end <= start:
        return None
    size = end - start
    if size > 0x1000:
        return None
    try:
        return bytes(loader_memory.load(start, size))
    except Exception as ex:
        logging.getLogger(__name__).debug(
            "Direct call linear region decode failed at region=%#x-%#x: %s",
            start,
            end,
            ex,
        )
        return None


@cython.ccall
def _callsite_addr_points_to_call_insn_8616(
    project: angr.Project, function: object, callsite: cython.longlong
) -> cython.bint:
    factory: object
    insn: object
    factory = getattr(project, "factory", None)
    if factory is None:
        return True
    try:
        block = factory.block(callsite, opt_level=0)
    except Exception:
        return True
    for insn in getattr(getattr(block, "capstone", None), "insns", ()) or ():
        if operator.ne(getattr(insn, "address", None), callsite):
            continue
        mnemonic = str(getattr(insn, "mnemonic", "") or "").lower()
        return mnemonic in {"call", "lcall"}
    return False


@cython.ccall
def _compute_candidate_targets_8616(target: cython.longlong, linked_base: int | None, image_end: object) -> object:
    candidates = {target}
    if isinstance(linked_base, int):
        if target < linked_base:
            linked_target = linked_base + target
            if image_end is None or linked_target < image_end:
                candidates.add(linked_target)
        elif image_end is None or target < image_end:
            unbased_target = target - linked_base
            if 0 <= unbased_target < 0x10000:
                candidates.add(unbased_target)
    return candidates


def _choose_preferred_candidate_8616(
    project: angr.Project,
    candidates: object,
    local_ranges: object,
    original_region: object,
    original_delta: int | None,
) -> object:
    def _impl() -> tuple[int | None, str | None]:
        preferred_rank: object
        slice_entry: object
        candidate: object
        preferred_candidate: int | None = None
        preferred_rank = None
        fallback_call_name: object = None
        for candidate in sorted(candidates):
            original_target = candidate + original_delta if isinstance(original_delta, int) else None
            if _addr_in_ranges(candidate, local_ranges):
                continue
            if (
                isinstance(original_target, int)
                and original_region is not None
                and original_region[0] <= original_target < original_region[1]
            ):
                continue
            original_label = _original_callee_name_8616(project, candidate)
            slice_entry = getattr(project, "entry", None)
            unbased_penalty = 1 if isinstance(slice_entry, int) and candidate < slice_entry else 0
            # Exact original-target evidence is stronger than the based/unbased
            # address preference. In exact-region slices the true near target may
            # be below the slice entry, while adding the linked base can point at
            # an unrelated internal function.
            rank = (0 if isinstance(original_label, str) and bool(original_label) else 1, unbased_penalty, -candidate)
            if preferred_rank is None or rank < preferred_rank:
                preferred_candidate = candidate
                preferred_rank = rank
            if isinstance(original_label, str) and original_label:
                fallback_call_name = original_label
        return preferred_candidate, fallback_call_name

    return _impl()


@cython.ccall
def _collect_callsite_direct_calls_8616(
    project: angr.Project, function: object, function_dynamic: Any
) -> object:
    """Collect (callsite, target, ret_addr) rows from angr call-site records."""
    callsite: object
    direct_calls: list[tuple[int | None, cython.longlong, int | None]] = []
    for callsite in getattr(function, "get_call_sites", list)() or ():
        if isinstance(callsite, int) and not _callsite_addr_points_to_call_insn_8616(project, function, callsite):
            continue
        try:
            target = function_dynamic.get_call_target(callsite)
        except Exception as ex:
            logging.getLogger(__name__).debug(
                "Call target lookup failed at function=%#x callsite=%#x: %s",
                getattr(function, "addr", -1) or -1,
                callsite,
                ex,
            )
            continue
        ret_addr = None
        with contextlib.suppress(Exception):
            ret_addr = function_dynamic.get_call_return(callsite)
        direct_calls.append((callsite, target, ret_addr))
    return direct_calls


@cython.ccall
def _merge_direct_call_8616(
    direct_calls: object,
    call_index_by_site: object,
    callsite: int | None,
    target: cython.longlong,
    ret_addr: int | None,
    *,
    replace: cython.bint,
) -> None:
    """Merge one decoded call row into the deduplicated direct-call list."""
    if isinstance(callsite, int) and callsite in call_index_by_site:
        if replace:
            direct_calls[call_index_by_site[callsite]] = (callsite, target, ret_addr)
        return
    if isinstance(callsite, int):
        call_index_by_site[callsite] = len(direct_calls)
    direct_calls.append((callsite, target, ret_addr))


@cython.ccall
@cython.ccall
def _declared_entry_extent_regions_8616(
    project: angr.Project, function_addr: object,
) -> tuple[tuple[cython.longlong, cython.longlong], ...]:
    """Return the authenticated declared extents that start at this function.

    The invocation source's ``function_entries`` carry immutable, revalidated
    specs whose ``range_start``/``range_end`` bound the function's own code.
    The angr Function's block attribution can miss branch-local tail blocks
    (short-circuit ``||`` continuations), so the authenticated extent is the
    authoritative census bound for the entry's own call sites.
    """
    entry: object
    spec: object
    source = getattr(project, "_inertia_real16_invocation_source_8616", None)
    entries = getattr(source, "function_entries", None)
    if not isinstance(entries, tuple) or not isinstance(function_addr, int):
        return ()
    regions: list[tuple[cython.longlong, cython.longlong]] = []
    for entry in builtins.iter(entries):
        spec = getattr(entry, "spec", None)
        if spec is None:
            continue
        entry_segment = getattr(spec, "entry_segment", None)
        entry_offset = getattr(spec, "entry_offset", None)
        range_start = getattr(spec, "range_start", None)
        range_end = getattr(spec, "range_end", None)
        if not (
            isinstance(entry_segment, int)
            and isinstance(entry_offset, int)
            and isinstance(range_start, int)
            and isinstance(range_end, int)
            and range_start < range_end
            and operator.eq((entry_segment << 4) + entry_offset, function_addr)
        ):
            continue
        regions.append((range_start, range_end))
    return tuple(regions)


def _collect_direct_calls_8616(
    project: angr.Project, function: object
) -> object:
    callsite: object
    ret_addr: object
    target: object
    function_dynamic = cast(Any, function)
    direct_calls = _collect_callsite_direct_calls_8616(project, function, function_dynamic)
    call_index_by_site = {
        callsite: index
        for index, (callsite, _target, _ret_addr) in builtins.iter(enumerate(direct_calls))
        if isinstance(callsite, int)
    }
    for callsite, target, ret_addr in _iter_capstone_direct_calls_8616(project, function):
        _merge_direct_call_8616(direct_calls, call_index_by_site, callsite, target, ret_addr, replace=True)
    if isinstance(getattr(project, "_inertia_original_linear_delta", None), int):
        local_ranges, _original_region = _direct_call_stub_filter_regions(project, function)
        for callsite, target, ret_addr in _iter_linear_region_direct_calls_8616(project, local_ranges):
            _merge_direct_call_8616(direct_calls, call_index_by_site, callsite, target, ret_addr, replace=False)
    # A declared entry's authenticated extent closes the census when the angr
    # Function's block attribution missed branch-local tail blocks: without
    # the site row the callee stays an unbound target expression in the C
    # (CMP16 main || chain, 2026-11-16).
    for callsite, target, ret_addr in _iter_linear_region_direct_calls_8616(
        project, _declared_entry_extent_regions_8616(project, getattr(function, "addr", None))
    ):
        _merge_direct_call_8616(direct_calls, call_index_by_site, callsite, target, ret_addr, replace=False)
    return direct_calls


@cython.ccall
def _candidate_is_filtered_8616(
    candidate: cython.longlong,
    *,
    original_delta: int | None,
    local_ranges: object,
    original_region: object,
) -> cython.bint:
    original_target = candidate + original_delta if isinstance(original_delta, int) else None
    if _addr_in_ranges(candidate, local_ranges):
        return True
    return bool(
        isinstance(original_target, int)
        and original_region is not None
        and original_region[0] <= original_target < original_region[1]
    )


@cython.ccall
def _seed_direct_callee_prototype_from_original_project_8616(
    project: angr.Project,
    stub: object,
    candidate: cython.longlong,
) -> cython.bint:
    """Seed a callee ABI from the full binary or an exact slice's source project."""
    original_function: object
    original_project: object
    target: object
    # Dynamic exact-slice project extension boundary.
    original_project = getattr(project, "_inertia_original_project", None)
    if not isinstance(original_project, angr.Project):
        main_object = project.loader.main_object
        try:
            min_addr = main_object.min_addr
            max_addr = main_object.max_addr
        except AttributeError:
            return False
        if not min_addr <= candidate <= max_addr:
            return False
        return bool(seed_wide_stack_prototype_from_binary_address_8616(
            project,
            stub,
            stub,
            candidate,
        ))
    # Dynamic exact-slice project extension boundary.
    targets = _ordered_original_target_candidates_8616(project, candidate)
    original_object = original_project.loader.main_object
    original_min = original_object.min_addr
    original_max = original_object.max_addr
    for target in targets:
        if not original_min <= target <= original_max:
            continue
        original_function = original_project.kb.functions.function(addr=target, create=True)
        if original_function is None:
            continue
        if not seed_wide_stack_prototype_from_binary_address_8616(
            original_project,
            original_function,
            stub,
            target,
            target_project=project,
            target_address=candidate,
        ):
            continue
        return True
    return False


def _create_or_update_direct_call_stub_8616(
    *,
    project: angr.Project,
    function: Any,
    callsite_addr: int | None,
    ret_addr: int | None,
    candidate: cython.longlong,
    preferred_candidate: int | None,
    fallback_call_name: object,
    debug_enabled: cython.bint,
) -> cython.bint:
    """Register a callee in its caller's KB, preserving binary-proven identity."""
    caller_kb = function_knowledge_base_8616(project, function)

    def _impl() -> cython.bint:
        stub: object
        try:
            helper_evidence = hook_x86_16_compiler_helper_at_8616(project, candidate)
            stub = caller_kb.functions.function(addr=candidate, create=True)
            if stub is None:
                return False
            try:
                current_stub_name = stub.name
            except AttributeError:
                current_stub_name = None
            if preferred_candidate is None or operator.eq(candidate, preferred_candidate):
                _record_direct_callsite_target_8616(function, callsite_addr, ret_addr, candidate)
            stub_name = _direct_stub_name_8616(project, candidate, helper_evidence, fallback_call_name)
            if isinstance(stub_name, str) and stub_name:
                with contextlib.suppress(Exception):
                    stub.name = stub_name
                    current_stub_name = stub_name
            _seed_direct_callee_prototype_from_original_project_8616(
                project,
                stub,
                candidate,
            )
            _seed_callsite_prototype_and_trace_8616(
                project, function, stub, callsite_addr, candidate, preferred_candidate, debug_enabled
            )
            _apply_stub_returning_flags_8616(stub, current_stub_name)
            if debug_enabled and isinstance(callsite_addr, int):
                print(
                    f"[dbg] callsite-seed fn={function.addr:#x} cs={callsite_addr:#x} "
                    f"target={candidate:#x} preferred={preferred_candidate:#x} "
                    f"name={current_stub_name}",
                    file=sys.stderr,
                    flush=True,
                )
            return True
        except Exception as ex:
            try:
                function_addr = function.addr
            except AttributeError:
                function_addr = -1
            logging.getLogger(__name__).debug(
                "Stub creation failed at function=%#x stub=%#x: %s",
                function_addr or -1,
                candidate,
                ex,
            )
            return False

    return _impl()


@cython.ccall
def _direct_stub_name_8616(
    project: angr.Project, candidate: cython.longlong, helper_evidence: object, fallback_call_name: object
) -> object:
    """Resolve the best stub name from helper evidence, original project, or fallback."""
    stub_name = helper_evidence.name if helper_evidence is not None else None
    if not isinstance(stub_name, str) or not stub_name:
        stub_name = _original_callee_name_8616(project, candidate)
    if not isinstance(stub_name, str) or not stub_name:
        stub_name = _compiler_helper_name_at_addr_8616(project, candidate)
    if (
        (not isinstance(stub_name, str) or not stub_name)
        and isinstance(fallback_call_name, str)
        and _call_name_matches_target_evidence_8616(project, candidate, fallback_call_name)
    ):
        stub_name = fallback_call_name
    return stub_name


@cython.ccall
def _seed_callsite_prototype_and_trace_8616(
    project: angr.Project,
    function: object,
    stub: object,
    callsite_addr: int | None,
    candidate: cython.longlong,
    preferred_candidate: object,
    debug_enabled: cython.bint,
) -> None:
    """Seed the physical callsite prototype for the preferred candidate and trace."""
    if not (
        isinstance(callsite_addr, int)
        and (preferred_candidate is None or operator.eq(candidate, preferred_candidate))
    ):
        return
    seed_result = seed_physical_callsite_prototype_8616(
        project,
        function,
        stub,
        callsite_addr,
    )
    if debug_enabled and seed_result.decision is not CallsitePrototypeSeedDecision8616.NO_SUMMARY:
        print(
            f"[dbg] callsite-prototype-seed cs={callsite_addr:#x} "
            f"target={candidate:#x} decision={seed_result.decision.value}",
            file=sys.stderr,
            flush=True,
        )


@cython.ccall
def _apply_stub_returning_flags_8616(stub: Any, current_stub_name: object) -> None:
    """Mark the stub returning unless it is a known noreturn name."""
    if not _is_known_noreturn_name_8616(current_stub_name):
        with contextlib.suppress(Exception):
            stub.returning = True
    if _is_stack_probe_name_8616(current_stub_name):
        with contextlib.suppress(Exception):
            stub.returning = True


@cython.ccall
def _record_direct_callsite_target_8616(
    function: object, callsite_addr: int | None, ret_addr: int | None, candidate: cython.longlong
) -> cython.bint:
    if not isinstance(callsite_addr, int):
        return False
    try:
        function_dynamic = cast(Any, function)
        call_return = ret_addr
        if not isinstance(call_return, int):
            call_return = function_dynamic.get_call_return(callsite_addr)
        function_dynamic._call_sites[callsite_addr] = (candidate, call_return)
        return True
    except Exception:
        return False


def _register_direct_call_target_function_stubs(
    project: angr.Project, function: Any, cod_metadata: CODProcMetadata | None = None
) -> cython.longlong:
    def _impl() -> cython.longlong:
        original_delta: object
        callsite_addr: object
        ret_addr: object
        target: object
        if project.arch.name != "86_16":
            return 0
        measure_single_function_context = _single_function_context_measuring_enabled()
        metric_candidates = 0
        metric_start = time.perf_counter() if measure_single_function_context else 0.0
        main_object = project.loader.main_object
        linked_base = main_object.linked_base
        max_addr = main_object.max_addr
        image_end = linked_base + max_addr + 1 if isinstance(linked_base, int) and isinstance(max_addr, int) else None
        if os.environ.get("INERTIA_DEBUG_CALLSITE_SEEDING"):
            print(
                f"[dbg] callsite-seed-config fn={cast(Any, function).addr:#x} "
                f"entry={project.entry} "
                f"linked_base={linked_base} image_end={image_end}",
                file=sys.stderr,
                flush=True,
            )

        created = 0
        seen: set[cython.longlong] = set()
        direct_calls = _collect_direct_calls_8616(project, function)
        local_ranges, original_region = _direct_call_stub_filter_regions(project, function)
        original_delta = getattr(project, "_inertia_original_linear_delta", None)
        for callsite_addr, target, ret_addr in direct_calls:
            if not isinstance(target, int):
                continue
            created_one, candidate_count = _stub_candidates_for_direct_call_8616(
                project=project,
                function=function,
                seen=seen,
                callsite_addr=callsite_addr,
                target=target,
                ret_addr=ret_addr,
                linked_base=linked_base,
                image_end=image_end,
                local_ranges=local_ranges,
                original_region=original_region,
                original_delta=original_delta,
            )
            created += created_one
            metric_candidates += candidate_count
        if measure_single_function_context:
            _emit_single_function_context_metric(
                function,
                kind="direct-callee-stubs",
                candidates=metric_candidates,
                created=created,
                elapsed_ms=int((time.perf_counter() - metric_start) * 1000),
            )
        return created

    return _impl()


@cython.ccall
def _stub_candidates_for_direct_call_8616(
    *,
    project: angr.Project,
    function: Any,
    seen: object,
    callsite_addr: int | None,
    target: cython.longlong,
    ret_addr: int | None,
    linked_base: int | None,
    image_end: int | None,
    local_ranges: object,
    original_region: object,
    original_delta: int | None,
) -> tuple[cython.longlong, cython.longlong]:
    """Create stubs for one direct call's eligible targets; return (created, candidate count)."""
    candidate: object
    candidates = _compute_candidate_targets_8616(target, linked_base, image_end)
    preferred_candidate, fallback_call_name = _choose_preferred_candidate_8616(
        project, candidates, local_ranges, original_region, original_delta
    )
    eligible_candidates = [
        candidate
        for candidate in builtins.iter(sorted(candidates))
        if not _candidate_is_filtered_8616(
            candidate,
            original_delta=original_delta,
            local_ranges=local_ranges,
            original_region=original_region,
        )
    ]
    created = 0
    if preferred_candidate in seen:
        _record_direct_callsite_target_8616(function, callsite_addr, ret_addr, preferred_candidate)
    for candidate in eligible_candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        if _create_or_update_direct_call_stub_8616(
            project=project,
            function=function,
            callsite_addr=callsite_addr,
            ret_addr=ret_addr,
            candidate=candidate,
            preferred_candidate=preferred_candidate,
            fallback_call_name=fallback_call_name,
            debug_enabled=bool(os.environ.get("INERTIA_DEBUG_CALLSITE_SEEDING")),
        ):
            created += 1
    return created, len(candidates)


@cython.ccall
def _single_function_context_measuring_enabled() -> cython.bint:
    return os.environ.get("INERTIA_MEASURE_SINGLE_FUNCTION_CONTEXT", "").strip().lower() in {"1", "true", "yes", "on"}


@cython.ccall
def _emit_single_function_context_metric(
    function: object,
    *,
    kind: object,
    candidates: cython.longlong = 0,
    created: cython.longlong = 0,
    elapsed_ms: cython.longlong = 0,
) -> None:
    if not _single_function_context_measuring_enabled():
        return
    print(
        f"[metric] fn={getattr(function, 'addr', -1):#x} kind={kind} "
        f"candidates={candidates} created={created} elapsed_ms={elapsed_ms}",
        file=sys.stderr,
        flush=True,
    )



@cython.ccall
def _attach_project_context_to_function_8616(project: angr.Project, function: Any) -> None:
    """Attach CLI project context to an angr Function-like object."""
    current_project: object
    # Dynamic angr Function compatibility boundary.
    current_project = getattr(function, "project", None)
    # Dynamic angr/project compatibility boundary.
    if current_project is not None and getattr(current_project, "_inertia_original_project", None) is not None:
        return
    with contextlib.suppress(Exception):
        # Dynamic angr Function compatibility boundary.
        function.project = project
    with contextlib.suppress(Exception):
        # Dynamic angr Function compatibility boundary.
        function._project = project


@cython.ccall
def _emit_start_debug_8616(function: Any, display_addr_local: cython.longlong) -> None:
    """Print the start-of-decompile debug line for this function."""
    if operator.eq(display_addr_local, function.addr):
        print(
            f"[dbg] decompile_function: addr={display_addr_local:#x} name={function.name}",
            file=sys.stderr,
            flush=True,
        )
        return
    print(f"[dbg] decompile_function: addr={display_addr_local:#x} (slice={function.addr:#x}) name={function.name}")


@cython.ccall
def _maybe_normalize_function_8616(project: angr.Project, function: Any) -> None:
    """Normalize the function under a small budget when not already normalized."""
    if function.normalized:
        return
    print(f"[dbg] function {function.addr:#x} not normalized, normalizing...", file=sys.stderr, flush=True)
    block_count = len(getattr(function, "block_addrs_set", ()) or ())
    normalize_budget = 2 if block_count <= 1 else 6
    try:
        typing.cast(typing.Any, project)._inertia_decompiler_stage = "prepare:normalize"
        with _analysis_timeout(normalize_budget):
            function.normalize()
        if os.environ.get("INERTIA_DEBUG_NORMALIZE_STAGE"):
            print(f"[dbg] normalized function {function.addr:#x} {function.name}", file=sys.stderr, flush=True)
    except _AnalysisTimeout:
        print(f"[dbg] normalize timeout for {function.addr:#x} {function.name}; continuing without normalized form")


def _maybe_debug_function_blocks_8616(function: Any) -> None:
    """Print block addresses when INERTIA_DEBUG_FUNCTION_BLOCKS is set."""
    if not os.environ.get("INERTIA_DEBUG_FUNCTION_BLOCKS"):
        return
    try:
        blocks = sorted(int(a) for a in iter(getattr(function, "block_addrs_set", ()) or ()) if isinstance(a, int))
        print(
            f"[dbg] function-blocks fn={function.addr:#x} count={len(blocks)} first={blocks[:8]}",
            file=sys.stderr,
            flush=True,
        )
    except Exception:
        pass


@cython.ccall
def _maybe_debug_function_graph_8616(function: Any) -> None:
    """Print graph node/edge counts when INERTIA_DEBUG_FUNCTION_GRAPH is set."""
    graph: object
    saddr: object
    succ: object
    if not os.environ.get("INERTIA_DEBUG_FUNCTION_GRAPH"):
        return
    try:
        graph = getattr(function, "graph", None)
        nodes = list(getattr(graph, "nodes", list)()) if graph is not None else []
        edges = list(getattr(graph, "edges", list)()) if graph is not None else []
        entry_nodes = [n for n in iter(nodes) if operator.eq(getattr(n, "addr", None), function.addr)]
        succ_addrs: list[cython.longlong] = []
        if graph is not None and entry_nodes:
            for succ in graph.successors(entry_nodes[0]):
                saddr = getattr(succ, "addr", None)
                if isinstance(saddr, int):
                    succ_addrs.append(saddr)
        print(
            f"[dbg] function-graph fn={function.addr:#x} nodes={len(nodes)} edges={len(edges)} "
            f"entry_succ={sorted(tuple(set(succ_addrs)))[:8]}",
            file=sys.stderr,
            flush=True,
        )
    except Exception:
        pass


@cython.ccall
def _maybe_debug_callsite_returning_8616(project: angr.Project, function: Any) -> None:
    """Print per-callsite returning info when INERTIA_DEBUG_CALLSITE_RETURNING is set."""
    returning: object
    callsite: object
    if not os.environ.get("INERTIA_DEBUG_CALLSITE_RETURNING"):
        return
    try:
        callsites = tuple(getattr(function, "get_call_sites", list)() or ())
        print(
            f"[dbg] callsite-returning fn={function.addr:#x} callsite_count={len(callsites)}",
            file=sys.stderr,
            flush=True,
        )
        for callsite in callsites:
            target = None
            ret_site = None
            with contextlib.suppress(Exception):
                target = function.get_call_target(callsite)
            with contextlib.suppress(Exception):
                ret_site = function.get_call_return(callsite)
            if not isinstance(target, int):
                continue
            callee = None
            with contextlib.suppress(Exception):
                callee = function_knowledge_base_8616(project, function).functions.function(addr=target, create=False)
            returning = getattr(callee, "returning", None)
            hooked = project.is_hooked(target) if hasattr(project, "is_hooked") else None
            hook_no_ret = (
                getattr(project.hooked_by(target), "NO_RET", None)
                if hasattr(project, "is_hooked") and project.is_hooked(target)
                else None
            )
            ret_text = f"{ret_site:#x}" if isinstance(ret_site, int) else "None"
            print(
                f"[dbg] callsite-returning fn={function.addr:#x} cs={callsite:#x} "
                f"target={target:#x} callee={getattr(callee, 'name', None)} "
                f"ret={ret_text} returning={returning} hooked={hooked} hook_no_ret={hook_no_ret}",
                file=sys.stderr,
                flush=True,
            )
    except Exception:
        pass



@cython.ccall
def _prepare_function_for_decompilation(
    project: angr.Project,
    function: Any,
    cod_metadata: CODProcMetadata | None = None,
) -> cython.longlong:

    display_addr = function_original_addr(function)
    _attach_project_context_to_function_8616(project, function)
    _emit_start_debug_8616(function, display_addr)
    sys.stdout.flush()
    typing.cast(typing.Any, project)._inertia_current_function_debug = {"addr": display_addr, "slice_addr": function.addr, "name": function.name}
    typing.cast(typing.Any, project)._inertia_current_decompile_function_8616 = function
    _maybe_normalize_function_8616(project, function)
    sanitize_direct_call_sites_8616(function)
    created_helper_stubs = _register_direct_call_target_function_stubs(project, function, cod_metadata=cod_metadata)
    if created_helper_stubs:
        print(
            f"[dbg] registered {created_helper_stubs} direct callee stub(s) for {function.addr:#x}",
            file=sys.stderr,
            flush=True,
        )
    _maybe_debug_function_blocks_8616(function)
    _maybe_debug_function_graph_8616(function)
    _maybe_debug_callsite_returning_8616(project, function)
    return created_helper_stubs


def _function_decompilation_profile(
    function: Any,
    block_count: int | None = None,
    byte_count: int | None = None,
) -> object:
    def _impl() -> object:
        cached_profile: object
        function_info: object
        nonlocal block_count, byte_count
        if block_count is None or byte_count is None:
            block_count, byte_count = _function_complexity(function)

        function_info = getattr(function, "info", None)
        cached_profile = _cached_function_profile_8616(function_info, block_count, byte_count)
        if cached_profile is not None:
            return cached_profile

        call_sites = _profile_call_sites_8616(function)
        call_site_count = len(call_sites)
        stack_probe_call_count, internal_call_count, has_non_wrapper_traffic = _profile_call_counts_8616(function)
        semantic_call_site_count = max(0, call_site_count - stack_probe_call_count)

        wrapper_like = (
            block_count <= 2
            and byte_count <= 32
            and semantic_call_site_count <= 1
            and internal_call_count == 0
            and not has_non_wrapper_traffic
        )
        tiny_single_call_helper = (
            ((block_count <= 3 and byte_count <= 0x20) or (block_count <= 1 and byte_count <= 0x80))
            and semantic_call_site_count <= 1
            and internal_call_count <= 1
            and not has_non_wrapper_traffic
        )
        profile = {
            "block_count": block_count,
            "byte_count": byte_count,
            "call_site_count": semantic_call_site_count,
            "raw_call_site_count": call_site_count,
            "internal_call_count": internal_call_count,
            "stack_probe_call_count": stack_probe_call_count,
            "wrapper_like": wrapper_like,
            "tiny_single_call_helper": tiny_single_call_helper,
        }
        if isinstance(function_info, MutableMapping):
            function_info["_inertia_function_decompilation_profile"] = dict(profile)
        return profile

    return _impl()


@cython.ccall
def _cached_function_profile_8616(
    function_info: object, block_count: int | None, byte_count: int | None
) -> object:
    """Return the cached decompilation profile when it matches the shape metrics."""
    cached_profile: object
    if not isinstance(function_info, MutableMapping):
        return None
    cached_profile = function_info.get("_inertia_function_decompilation_profile")
    if (
        isinstance(cached_profile, dict)
        and operator.eq(cached_profile.get("block_count"), block_count)
        and operator.eq(cached_profile.get("byte_count"), byte_count)
        and isinstance(cached_profile.get("call_site_count"), int)
        and isinstance(cached_profile.get("internal_call_count"), int)
    ):
        return dict(cached_profile)
    return None


@cython.ccall
def _profile_call_sites_8616(function: object) -> tuple[object, ...]:
    """Enumerate call sites, recording failures as an empty result."""
    if not hasattr(function, "get_call_sites"):
        return ()
    try:
        return tuple(function.get_call_sites())
    except Exception as ex:
        logging.getLogger(__name__).debug(
            "Call-site enumeration failed at function=%#x stage=profile: %s",
            getattr(function, "addr", -1) or -1,
            ex,
        )
        return ()


def _profile_call_counts_8616(function: object) -> tuple[cython.longlong, cython.longlong, cython.bint]:
    """Count stack-probe/internal calls and detect non-wrapper traffic."""
    capstone_block: object
    local_blocks: object
    project: object
    block: object
    block_profile: object
    insn: object
    project = getattr(function, "project", None)
    internal_call_count = 0
    stack_probe_call_count = 0
    has_non_wrapper_traffic = False
    local_blocks = getattr(function, "_local_blocks", None)
    direct_blocks = tuple(local_blocks.values()) if isinstance(local_blocks, Mapping) else tuple(getattr(function, "blocks", ()) or ())
    if project is None:
        return stack_probe_call_count, internal_call_count, has_non_wrapper_traffic
    if direct_blocks:
        for block in direct_blocks:
            capstone_block = getattr(block, "capstone", None)
            for insn in tuple(getattr(capstone_block, "insns", ()) or ()):
                mnemonic = getattr(insn, "mnemonic", "").lower()
                op_str = getattr(insn, "op_str", "").lower()
                if mnemonic == "call":
                    if _is_compiler_stack_probe_call_insn_8616(project, insn):
                        stack_probe_call_count += 1
                        continue
                    internal_call_count += 1
                elif mnemonic.startswith("j") or ("[" in op_str and not any(marker in op_str for marker in iter(("[bp", "[sp", "[ss:")))):
                    has_non_wrapper_traffic = True
    else:
        for block_profile in _function_block_profile_cache_8616(function, project).values():
            _, _, stack_probe_calls, internal_calls, block_non_wrapper_traffic = block_profile
            stack_probe_call_count += stack_probe_calls
            internal_call_count += internal_calls
            has_non_wrapper_traffic = has_non_wrapper_traffic or block_non_wrapper_traffic
    return stack_probe_call_count, internal_call_count, has_non_wrapper_traffic


@cython.ccall
def _profile_int_8616(profile: Mapping[str, object], key: object) -> cython.longlong:
    """Return an integer profile counter from the CLI decompilation profile."""
    value: object
    value = profile.get(key, 0)
    return value if type(value) is int else 0


@cython.ccall
def _is_compiler_stack_probe_call_insn_8616(project: angr.Project, insn: object) -> cython.bint:
    target: object
    target = _capstone_direct_target_8616(insn)
    if target is None:
        return False
    return _is_compiler_stack_probe_call_target_8616(project, target)


@cython.ccall
def _capstone_direct_target_8616(insn: object) -> int | None:
    value: object
    operands = tuple(getattr(insn, "operands", ()) or ())
    if len(operands) != 1:
        return None
    operand = operands[0]
    if int(getattr(operand, "type", -1)) != 2:
        return None
    value = getattr(operand, "imm", None)
    return int(value) if isinstance(value, int) else None


_STACK_PROBE_CALL_TARGET_CACHE_8616: weakref.WeakKeyDictionary[angr.Project, dict[cython.longlong, cython.bint]] = weakref.WeakKeyDictionary()


@cython.ccall
def _is_compiler_stack_probe_call_target_8616(project: angr.Project, target: cython.longlong) -> cython.bint:
    """Memoize stack-probe helper classification per (project, target)."""
    cache: object
    cached: object
    original_project: object
    if not isinstance(target, int):
        return False
    try:
        cache = _STACK_PROBE_CALL_TARGET_CACHE_8616.get(project)
    except TypeError:
        cache = {}
    else:
        if cache is None:
            cache = {}
            _STACK_PROBE_CALL_TARGET_CACHE_8616[project] = cache
    cached = cache.get(target)
    if cached is not None:
        return cached
    candidates = {target, target & 0xFFFF}
    original_target = _candidate_original_target_8616(project, target)
    if isinstance(original_target, int):
        candidates.add(original_target)
    original_project = getattr(project, "_inertia_original_project", None)
    hit = _stack_probe_target_evidence_8616(project, sorted(candidates), original_project)
    cache[target] = hit
    return hit


@cython.ccall
def _stack_probe_target_evidence_8616(
    project: angr.Project, candidates: object, original_project: object
) -> cython.bint:
    """Identify stack-probe helper evidence for any candidate address/project."""
    candidate_project: object
    evidence: object
    candidate: object
    for candidate in candidates:
        for candidate_project in (project, original_project):
            if candidate_project is None:
                continue
            evidence = identify_x86_16_compiler_helper_at_8616(candidate_project, candidate)
            if evidence is not None and is_x86_16_stack_probe_evidence_kind_8616(evidence.kind):
                return True
    return False


@cython.ccall
def _function_block_profile_cache_8616(
    function: Any,
    project: angr.Project,
) -> object:
    """Cache low-cost project-decoded block facts for this function.

    The cache stores immutable tuples keyed by block address and reused by both
    complexity and profile calculations when block decoding is needed from
    ``block_addrs_set``.
    """
    cached_profiles: object
    function_info: object
    block_addr: object
    function_info = getattr(function, "info", None)
    block_addrs: tuple[cython.longlong, ...] = tuple(sorted(tuple(getattr(function, "block_addrs_set", set()) or ())))
    cached_profiles = _cached_block_profiles_8616(function_info, block_addrs, project)
    if cached_profiles is not None:
        return cached_profiles
    profiles: dict[cython.longlong, tuple[cython.longlong, cython.longlong, cython.longlong, cython.longlong, cython.bint]] = {}
    for block_addr in block_addrs:
        profiles[block_addr] = _block_profile_for_addr_8616(project, function, block_addr)
    if isinstance(function_info, MutableMapping):
        function_info["_inertia_function_block_profile_cache_8616"] = {
            "project_id": id(project),
            "block_addrs": block_addrs,
            "profiles": dict(profiles),
        }
    return profiles


@cython.ccall
def _cached_block_profiles_8616(
    function_info: object, block_addrs: object, project: angr.Project
) -> object:
    """Return validated cached block profiles for this project/block set, if any."""
    cached: object
    cached_profiles: object
    candidate: object
    addr: object
    if not isinstance(function_info, MutableMapping):
        return None
    cached = function_info.get("_inertia_function_block_profile_cache_8616")
    if not isinstance(cached, Mapping):
        return None
    if operator.ne(cached.get("project_id", None), id(project)) or operator.ne(tuple(cached.get("block_addrs", ())), block_addrs):
        return None
    cached_profiles = cached.get("profiles")
    if not isinstance(cached_profiles, Mapping):
        return None
    prepared_cache: dict[cython.longlong, tuple[cython.longlong, cython.longlong, cython.longlong, cython.longlong, cython.bint]] = {}
    for addr in block_addrs:
        candidate = cached_profiles.get(addr)
        if not (
            isinstance(candidate, tuple)
            and len(candidate) == 5
            and isinstance(candidate[0], int)
            and isinstance(candidate[1], int)
            and isinstance(candidate[2], int)
            and isinstance(candidate[3], int)
            and isinstance(candidate[4], bool)
        ):
            return None
        prepared_cache[addr] = (
            candidate[0],
            candidate[1],
            candidate[2],
            candidate[3],
            candidate[4],
        )
    return prepared_cache


def _block_profile_for_addr_8616(
    project: angr.Project, function: object, block_addr: cython.longlong
) -> tuple[cython.longlong, cython.longlong, cython.longlong, cython.longlong, cython.bint]:
    """Decode one block and count call/traffic facts for the profile cache."""
    insn: object
    try:
        block = project.factory.block(block_addr, opt_level=0)
    except Exception as ex:
        logging.getLogger(__name__).debug(
            "Profile block decode failed at function=%#x block=%#x: %s",
            getattr(function, "addr", -1) or -1,
            block_addr,
            ex,
        )
        return (0, 0, 0, 0, False)

    block_bytes = len(getattr(block, "bytes", b"") or b"")
    block_call_sites = 0
    stack_probe_calls = 0
    internal_calls = 0
    block_non_wrapper_traffic = False
    for insn in tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ()):
        mnemonic = getattr(insn, "mnemonic", "").lower()
        op_str = getattr(insn, "op_str", "").lower()
        if mnemonic == "call":
            block_call_sites += 1
            if _is_compiler_stack_probe_call_insn_8616(project, insn):
                stack_probe_calls += 1
                continue
            internal_calls += 1
        elif mnemonic.startswith("j") or ("[" in op_str and not any(marker in op_str for marker in iter(("[bp", "[sp", "[ss:")))):
            block_non_wrapper_traffic = True
    return (
        block_bytes,
        block_call_sites,
        stack_probe_calls,
        internal_calls,
        block_non_wrapper_traffic,
    )


@cython.ccall
def _preferred_decompiler_options(
    block_count: cython.longlong,
    byte_count: cython.longlong,
    *,
    wrapper_like: cython.bint = False,
    tiny_single_call_helper: cython.bint = False,
    no_call_helper: cython.bint = False,
    disable_dead_memdefs: cython.bint = False,
    large_16bit_function: cython.bint = False,
) -> object:
    """Choose a cheaper decompiler structurer for true wrapper-like functions."""
    if wrapper_like or tiny_single_call_helper:
        return [("structurer_cls", "Phoenix")]
    if no_call_helper:
        return [
            ("structurer_cls", "Phoenix"),
            ("rewrite_ites_to_diamonds", False),
            ("semvar_naming", False),
            ("remove_dead_memdefs", False),
        ]
    if large_16bit_function:
        return [
            ("rewrite_ites_to_diamonds", False),
            ("semvar_naming", False),
            ("remove_dead_memdefs", False),
        ]
    if disable_dead_memdefs:
        return [
            ("remove_dead_memdefs", False),
        ]
    return None


@cython.ccall
def _preferred_expr_collapse_depth(
    block_count: cython.longlong,
    byte_count: cython.longlong,
    *,
    wrapper_like: cython.bint = False,
    tiny_single_call_helper: cython.bint = False,
) -> cython.longlong:
    """Disable UI-only ellipses when exporting complete, recompilable source.

    Keep the caller's function-profile interface, but never use complexity to
    hide an expression. Angr expects an integer cutoff, not an optional value.
    """
    return sys.maxsize


@cython.ccall
def _pipeline_hard_error_context_8616(ex: PipelineHardError) -> object:
    """Render the typed layer/function/details context carried by a hard failure."""
    context_parts: list[str] = []
    if ex.layer:
        context_parts.append(f"layer={ex.layer}")
    if ex.function_addr is not None:
        context_parts.append(f"function={ex.function_addr:#x}")
    if ex.details is not None:
        context_parts.append(f"details={ex.details!r}")
    return f" ({'; '.join(context_parts)})" if context_parts else ""


@cast(Callable[..., Any], trace_function(name="function.decompile_with_stats"))
def _decompile_function_with_stats(
    project: angr.Project,
    cfg: Any,
    function: Any,
    timeout: cython.longlong,
    api_style: object,
    binary_path: Path | None = None,
    cod_metadata: CODProcMetadata | None = None,
    synthetic_globals: object = None,
    lst_metadata: LSTMetadata | None = None,
    enable_structured_simplify: cython.bint = True,
    enable_postprocess: cython.bint = True,
    allow_isolated_retry: cython.bint = True,
    failure_family_state: FailureFamilyState | None = None,
) -> tuple[str, str, str | None, cython.longlong, cython.longlong, cython.double, TerminalDecompileFailure8616 | None]:
    forced_payload: object
    partial_payload: object
    validated_payload_record: object
    block_count, byte_count = _function_complexity(function)
    effective_timeout = _effective_decompile_timeout_8616(
        project,
        timeout,
        block_count=block_count,
        byte_count=byte_count,
    )
    display_addr = function_original_addr(function)
    annotate_current_span(
        blocks=block_count,
        bytes=byte_count,
    )
    print(
        f"[dbg] function complexity for {display_addr:#x} {function.name}: blocks={block_count}, bytes={byte_count}",
        file=sys.stderr,
        flush=True,
    )
    sys.stdout.flush()
    start = time.perf_counter()
    deadline = time.monotonic() + max(1, effective_timeout)
    terminal_failure: TerminalDecompileFailure8616 | None = None
    try:
        status, payload = _decompile_function(
            project,
            cfg,
            function,
            effective_timeout,
            api_style,
            binary_path,
            cod_metadata=cod_metadata,
            synthetic_globals=synthetic_globals,
            lst_metadata=lst_metadata,
            enable_structured_simplify=enable_structured_simplify,
            enable_postprocess=enable_postprocess,
            allow_isolated_retry=allow_isolated_retry,
            deadline=deadline,
            failure_family_state=failure_family_state,
        )
    except PipelineHardError as ex:
        # Keep whole-binary sweeps alive: pipeline contract violations are
        # per-function validation failures and must not abort the entire run.
        status = "validation_failed"
        detail = str(ex)
        if detail.startswith("function leaked unresolved stack locals into final C"):
            detail = f"{function.name} leaked unresolved stack locals into final C"
        payload = f"Pipeline contract violation: {detail}{_pipeline_hard_error_context_8616(ex)}"
        terminal_failure = TerminalDecompileFailure8616(
            message=str(ex),
            layer=ex.layer,
            function_addr=ex.function_addr,
            details=ex.details,
        )
    forced_payload = _forced_function_template(getattr(function, "name", None), binary_path, api_style)
    if forced_payload is not None:
        status = "ok"
        payload = forced_payload
    validated_payload_record = getattr(project, "_inertia_last_validated_function_payload", None)
    if os.environ.get("INERTIA_DEBUG_RETURN_BRANCH"):
        logging.getLogger(__name__).warning(
            "[return-chain-cli] with-stats status=%s payload_len=%d record=%s payload=%r",
            status,
            len(payload) if isinstance(payload, str) else 0,
            (
                (validated_payload_record[0], len(validated_payload_record[1]))
                if isinstance(validated_payload_record, tuple)
                and len(validated_payload_record) == 2
                and isinstance(validated_payload_record[1], str)
                else None
            ),
            payload,
        )
    if status == "ok":
        payload = _apply_validated_payload_replacement_8616(
            project, function, payload, cod_metadata, binary_path, lst_metadata
        )
    partial_payload = getattr(project, "_inertia_partial_codegen_text", None)
    elapsed = time.perf_counter() - start
    annotate_current_span(status=status, elapsed_ms=round(elapsed * 1000.0, 1))
    advance_failure_family_state(failure_family_state)
    if _timing_output_enabled():
        print(
            f"[dbg] decompilation time for {display_addr:#x} {function.name}: {elapsed:.2f}s",
            file=sys.stderr,
            flush=True,
        )
        sys.stdout.flush()
    return status, payload, partial_payload, block_count, byte_count, elapsed, terminal_failure


@cython.ccall
def _apply_validated_payload_replacement_8616(
    project: angr.Project,
    function: object,
    payload: object,
    cod_metadata: CODProcMetadata | None,
    binary_path: Path | None,
    lst_metadata: LSTMetadata | None,
) -> object:
    """Replace the payload with the validated codegen artifact when evidence allows."""
    validated_payload_record: object
    validated_payload_record = getattr(project, "_inertia_last_validated_function_payload", None)
    if not (isinstance(validated_payload_record, tuple) and len(validated_payload_record) == 2):
        return payload
    validated_addr, validated_payload = validated_payload_record
    if not (
        operator.eq(validated_addr, function_original_addr(function))
        and isinstance(validated_payload, str)
        and validated_payload.strip()
    ):
        return payload
    replacement_cod_metadata = cod_metadata or _sidecar_cod_metadata_for_function(
        project,
        function,
        binary_path,
        lst_metadata,
    )
    replacement_evidence = _validated_payload_replacement_evidence_8616(
        payload if isinstance(payload, str) else "",
        validated_payload,
        replacement_cod_metadata,
    )
    replacement_decision = replacement_evidence.decision
    display_addr = function_original_addr(function)
    payload_len = len(payload) if isinstance(payload, str) else 0
    log = logging.getLogger(__name__)
    if replacement_decision is ValidatedPayloadReplacementDecision8616.REJECT_WORSE_CALL_EVIDENCE:
        log.warning(
            "Rejected validated codegen artifact replacement with worse call evidence at function=%#x current_score=%r validated_score=%r",
            display_addr,
            replacement_evidence.current_call_score,
            replacement_evidence.validated_call_score,
        )
    elif replacement_decision is ValidatedPayloadReplacementDecision8616.REJECT_WORSE_LOOP_EVIDENCE:
        log.warning(
            "Rejected validated codegen artifact replacement with worse loop evidence at function=%#x current_loop_score=%d validated_loop_score=%d",
            display_addr,
            replacement_evidence.current_loop_score,
            replacement_evidence.validated_loop_score,
        )
    elif payload != validated_payload:
        payload, replacement_decision = _validated_replacement_gate_8616(
            project, payload, validated_payload, display_addr, payload_len
        )
    else:
        payload = validated_payload
    typing.cast(typing.Any, project)._inertia_validated_payload_replacement_decision_8616 = replacement_decision
    return payload


@cython.ccall
def _validated_replacement_gate_8616(
    project: angr.Project, payload: object, validated_payload: object, display_addr: object, payload_len: cython.longlong
) -> tuple[str, ValidatedPayloadReplacementDecision8616]:
    """Gate the replacement on tail-validation snapshot and recompile evidence."""
    tail_snapshot: object
    log = logging.getLogger(__name__)
    tail_snapshot = getattr(project, "_inertia_last_validated_function_payload_snapshot", None)
    if not isinstance(tail_snapshot, dict):
        tail_snapshot = getattr(project, "_inertia_last_tail_validation_snapshot", None)
    tail_validation_passed = not _tail_validation_runtime_enabled(
        project
    ) or x86_16_tail_validation_snapshot_passed(tail_snapshot)
    if tail_validation_passed and _validated_payload_replacement_recompiles_8616(validated_payload):
        log.warning(
            "Using validated codegen artifact replacement at function=%#x current_len=%d validated_len=%d",
            display_addr,
            payload_len,
            len(validated_payload),
        )
        return validated_payload, ValidatedPayloadReplacementDecision8616.USE_VALIDATED
    if tail_validation_passed:
        log.warning(
            "Rejected validated codegen artifact replacement due to failed recompile at function=%#x current_len=%d validated_len=%d",
            display_addr,
            payload_len,
            len(validated_payload),
        )
        return payload, ValidatedPayloadReplacementDecision8616.REJECT_FAILED_RECOMPILE
    log.warning(
        "Rejected validated codegen artifact replacement due to failed tail snapshot at function=%#x current_len=%d validated_len=%d",
        display_addr,
        payload_len,
        len(validated_payload),
    )
    return payload, ValidatedPayloadReplacementDecision8616.REJECT_FAILED_TAIL_SNAPSHOT


@cython.ccall
def _emit_grouped_structuring_stats_8616(codegen: Any, grouped_stats: Any) -> None:
    final_graph_summary: object
    initial_graph_summary: object
    initial_graph_summary = grouped_stats.get("initial_graph_summary", {})
    final_graph_summary = grouped_stats.get("final_graph_summary", {})
    if not isinstance(initial_graph_summary, Mapping):
        initial_graph_summary = {}
    if not isinstance(final_graph_summary, Mapping):
        final_graph_summary = {}
    print(
        "[grouped-structuring-stats] "
        + json.dumps(
            {
                "edge_guard_switches_detected": int(
                    grouped_stats.get("edge_guard_switches_detected", 0) or 0
                ),
                "final_node_count": int(grouped_stats.get("final_node_count", 0) or 0),
                "initial_eq_guarded_regions": int(initial_graph_summary.get("eq_guarded_regions", 0) or 0),
                "initial_guarded_regions": int(initial_graph_summary.get("guarded_regions", 0) or 0),
                "initial_two_way_heads_with_eq_guarded_successor": int(
                    initial_graph_summary.get("two_way_heads_with_eq_guarded_successor", 0) or 0
                ),
                "final_eq_guarded_regions": int(final_graph_summary.get("eq_guarded_regions", 0) or 0),
                "final_guarded_regions": int(final_graph_summary.get("guarded_regions", 0) or 0),
                "regions_reduced": int(grouped_stats.get("regions_reduced", 0) or 0),
                "sequences_created": int(grouped_stats.get("sequences_created", 0) or 0),
            },
            sort_keys=True,
        ),
        file=sys.stderr,
        flush=True,
    )
    if os.environ.get("INERTIA_DEBUG_TYPED_SWITCH_GRAPH") == "1":
        print(
            "[grouped-structuring-sample] "
            + json.dumps(
                {
                    "candidate_heads": list(initial_graph_summary.get("candidate_heads", ()) or ()),
                    "initial": list(initial_graph_summary.get("sample_regions", ()) or ()),
                    "final": list(final_graph_summary.get("sample_regions", ()) or ()),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
            flush=True,
        )


@cython.ccall
def _emit_pre_codegen_seqnode_probe_stats_8616(codegen: Any, pre_codegen_records: Any) -> None:
    record: object
    latest_probe = pre_codegen_records[-1]
    if isinstance(latest_probe, Mapping):
        stage_mapping_summaries = []
        for record in list(latest_probe.get("pre_codegen_structuring_stage_mappings", ()) or ())[:6]:
            if not isinstance(record, Mapping):
                continue
            mappings = list(record.get("grouped_switch_artifact_mappings", ()) or ())
            first_mapping = mappings[0] if mappings and isinstance(mappings[0], Mapping) else {}
            stage_mapping_summaries.append(
                {
                    "expanded_root_body_mapping_status": first_mapping.get("expanded_root_body_mapping_status"),
                    "expanded_root_body_shape_status": first_mapping.get("expanded_root_body_shape_status"),
                    "expanded_root_common_parent_path": list(
                        first_mapping.get("expanded_root_common_parent_path", ()) or ()
                    ),
                    "expanded_root_direct_sibling_span": bool(
                        first_mapping.get("expanded_root_direct_sibling_span", False)
                    ),
                    "expanded_root_external_default_owner_path": list(
                        record.get("expanded_root_external_default_owner_path", ()) or ()
                    ),
                    "expanded_root_ladder_owner_path": list(
                        record.get("expanded_root_ladder_owner_path", ()) or ()
                    ),
                    "expanded_root_loop_internal_body_mapping_status": record.get(
                        "expanded_root_loop_internal_body_mapping_status"
                    ),
                    "expanded_root_loop_internal_body_shape_status": record.get(
                        "expanded_root_loop_internal_body_shape_status"
                    ),
                    "expanded_root_loop_exit_default_relation": dict(
                        record.get("expanded_root_loop_exit_default_relation", {}) or {}
                    ),
                    "expanded_root_loop_preserving_materialization_plan": dict(
                        record.get("expanded_root_loop_preserving_materialization_plan", {}) or {}
                    ),
                    "expanded_root_loop_internal_external_default_owner_path": list(
                        record.get("expanded_root_loop_internal_external_default_owner_path", ()) or ()
                    ),
                    "expanded_root_loop_internal_ladder_owner_path": list(
                        record.get("expanded_root_loop_internal_ladder_owner_path", ()) or ()
                    ),
                    "expanded_root_loop_internal_owner_blocker": record.get(
                        "expanded_root_loop_internal_owner_blocker"
                    ),
                    "expanded_root_loop_internal_owner_node_summaries": dict(
                        record.get("expanded_root_loop_internal_owner_node_summaries", {}) or {}
                    ),
                    "expanded_root_loop_internal_ready": bool(
                        record.get("expanded_root_loop_internal_ready", False)
                    ),
                    "expanded_root_materialization_owner_blocker": record.get(
                        "expanded_root_materialization_owner_blocker"
                    ),
                    "expanded_root_owner_node_summaries": dict(
                        record.get("expanded_root_owner_node_summaries", {}) or {}
                    ),
                    "expanded_root_owner_path_blocker": record.get("expanded_root_owner_path_blocker"),
                    "expanded_root_owner_paths_ready": bool(
                        record.get("expanded_root_owner_paths_ready", False)
                    ),
                    "expanded_root_transform_blocker_reason": first_mapping.get(
                        "expanded_root_transform_blocker_reason"
                    ),
                    "expanded_root_transform_ready": bool(
                        first_mapping.get("expanded_root_transform_ready", False)
                    ),
                    "grouped_switch_artifact_count": int(
                        record.get("grouped_switch_artifact_count", 0) or 0
                    ),
                    "node_count": int(record.get("node_count", 0) or 0),
                    "stage": record.get("stage"),
                    "switch_case_node_count": int(record.get("switch_case_node_count", 0) or 0),
                }
            )
        graph_region_stage_summaries = []
        for record in list(latest_probe.get("pre_codegen_graphregion_stage_mappings", ()) or ())[:4]:
            if not isinstance(record, Mapping):
                continue
            mappings = list(record.get("grouped_switch_artifact_mappings", ()) or ())
            first_mapping = mappings[0] if mappings and isinstance(mappings[0], Mapping) else {}
            pre_recursive_mappings = list(record.get("pre_recursive_grouped_switch_mappings", ()) or ())
            first_pre_recursive_mapping = (
                pre_recursive_mappings[0]
                if pre_recursive_mappings and isinstance(pre_recursive_mappings[0], Mapping)
                else {}
            )
            graph_region_stage_summaries.append(
                {
                    "expanded_root_ambiguous_case_region_ids": list(
                        first_mapping.get("expanded_root_ambiguous_case_region_ids", ()) or ()
                    ),
                    "expanded_root_ambiguous_default_region_ids": list(
                        first_mapping.get("expanded_root_ambiguous_default_region_ids", ()) or ()
                    ),
                    "expanded_root_ambiguous_mapping_samples": list(
                        first_mapping.get("expanded_root_ambiguous_mapping_samples", ()) or ()
                    )[:4],
                    "expanded_root_body_mapping_status": first_mapping.get("expanded_root_body_mapping_status"),
                    "expanded_root_body_shape_status": first_mapping.get("expanded_root_body_shape_status"),
                    "expanded_root_case_path_samples": list(
                        first_mapping.get("expanded_root_case_path_samples", ()) or ()
                    )[:12],
                    "expanded_root_common_parent_path": list(
                        first_mapping.get("expanded_root_common_parent_path", ()) or ()
                    ),
                    "expanded_root_default_path_samples": list(
                        first_mapping.get("expanded_root_default_path_samples", ()) or ()
                    )[:6],
                    "expanded_root_disambiguated_default_region_ids": list(
                        first_mapping.get("expanded_root_disambiguated_default_region_ids", ()) or ()
                    ),
                    "expanded_root_direct_sibling_span": bool(
                        first_mapping.get("expanded_root_direct_sibling_span", False)
                    ),
                    "expanded_root_transform_blocker_reason": first_mapping.get(
                        "expanded_root_transform_blocker_reason"
                    ),
                    "expanded_root_transform_ready": bool(
                        first_mapping.get("expanded_root_transform_ready", False)
                    ),
                    "grouped_switch_artifact_count": int(
                        record.get("grouped_switch_artifact_count", 0) or 0
                    ),
                    "full_graph_available": bool(record.get("full_graph_available", False)),
                    "node_count": int(record.get("node_count", 0) or 0),
                    "pre_recursive_grouped_switch_artifact_count": int(
                        record.get("pre_recursive_grouped_switch_artifact_count", 0) or 0
                    ),
                    "pre_recursive_grouped_switch_artifact_statuses": list(
                        record.get("pre_recursive_grouped_switch_artifact_statuses", ()) or ()
                    ),
                    "pre_recursive_grouped_switch_error": record.get("pre_recursive_grouped_switch_error"),
                    "pre_recursive_materialization_blocker_reasons": dict(
                        record.get("pre_recursive_materialization_blocker_reasons", {}) or {}
                    ),
                    "pre_recursive_materialization_external_default_owner_path": list(
                        record.get("pre_recursive_materialization_external_default_owner_path", ()) or ()
                    ),
                    "pre_recursive_materialization_ladder_owner_path": list(
                        record.get("pre_recursive_materialization_ladder_owner_path", ()) or ()
                    ),
                    "pre_recursive_materialization_owner_node_summaries": dict(
                        record.get("pre_recursive_materialization_owner_node_summaries", {}) or {}
                    ),
                    "pre_recursive_materialization_owner_path_blocker": record.get(
                        "pre_recursive_materialization_owner_path_blocker"
                    ),
                    "pre_recursive_materialization_owner_paths_ready": bool(
                        record.get("pre_recursive_materialization_owner_paths_ready", False)
                    ),
                    "pre_recursive_materialization_ready_count": int(
                        record.get("pre_recursive_materialization_ready_count", 0) or 0
                    ),
                    "pre_recursive_materialization_ready_region_ids": list(
                        record.get("pre_recursive_materialization_ready_region_ids", ()) or ()
                    ),
                    "pre_recursive_mapping_body_shape_status": first_pre_recursive_mapping.get(
                        "expanded_root_body_shape_status"
                    ),
                    "pre_recursive_mapping_status": first_pre_recursive_mapping.get(
                        "expanded_root_body_mapping_status"
                    ),
                    "pre_recursive_transform_blocker_reason": first_pre_recursive_mapping.get(
                        "expanded_root_transform_blocker_reason"
                    ),
                    "pre_recursive_transform_ready": bool(
                        first_pre_recursive_mapping.get("expanded_root_transform_ready", False)
                    ),
                    "source_graph_available": bool(record.get("source_graph_available", False)),
                    "stage": record.get("stage"),
                }
            )
        print(
            "[typed-switch-pre-codegen-seqnode] "
            + json.dumps(
                {
                    "addr_samples": list(latest_probe.get("addr_samples", ()) or ())[:8],
                    "cascading_condition_node_count": int(
                        latest_probe.get("cascading_condition_node_count", 0) or 0
                    ),
                    "condition_edge_block_addrs": list(
                        latest_probe.get("condition_edge_block_addrs", ()) or ()
                    )[:8],
                    "condition_edge_evidence_count": int(
                        latest_probe.get("condition_edge_evidence_count", 0) or 0
                    ),
                    "condition_edge_summaries": list(latest_probe.get("condition_edge_summaries", ()) or ())[:16],
                    "condition_fact_count": int(latest_probe.get("condition_fact_count", 0) or 0),
                    "condition_node_count": int(latest_probe.get("condition_node_count", 0) or 0),
                    "function_addr": latest_probe.get("function_addr"),
                    "incomplete_switch_case_node_count": int(
                        latest_probe.get("incomplete_switch_case_node_count", 0) or 0
                    ),
                    "loop_node_count": int(latest_probe.get("loop_node_count", 0) or 0),
                    "node_count": int(latest_probe.get("node_count", 0) or 0),
                    "pre_codegen_grouped_switch_artifact_count": int(
                        latest_probe.get("pre_codegen_grouped_switch_artifact_count", 0) or 0
                    ),
                    "pre_codegen_grouped_switch_artifact_mappings": list(
                        latest_probe.get("pre_codegen_grouped_switch_artifact_mappings", ()) or ()
                    )[:4],
                    "pre_codegen_graphregion_stage_mappings": graph_region_stage_summaries,
                    "pre_codegen_grouped_switch_error": latest_probe.get("pre_codegen_grouped_switch_error"),
                    "pre_codegen_structuring_stage_mappings": stage_mapping_summaries,
                    "root_type": latest_probe.get("root_type"),
                    "switch_case_node_count": int(latest_probe.get("switch_case_node_count", 0) or 0),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
            flush=True,
        )


@cython.ccall
def _emit_switch_lowering_status_stats_8616(codegen: Any, lowering_payload: Any) -> None:
    print(
        "[typed-switch-lowering-status] "
        + json.dumps(
                {
                    "artifact_count": int(lowering_payload.get("artifact_count", 0) or 0),
                    "attempted_count": int(lowering_payload.get("attempted_count", 0) or 0),
                    "blocker_layer": lowering_payload.get("blocker_layer"),
                    "blocker_reason": lowering_payload.get("blocker_reason"),
                    "changed": bool(lowering_payload.get("changed", False)),
                    "loop_break_default_blocker_reasons": dict(
                        lowering_payload.get("loop_break_default_blocker_reasons", {}) or {}
                    ),
                    "loop_break_default_candidate_count": int(
                        lowering_payload.get("loop_break_default_candidate_count", 0) or 0
                    ),
                    "normalization_ready_artifact_count": int(
                        lowering_payload.get("normalization_ready_artifact_count", 0) or 0
                    ),
                    "partial_artifact_count": int(lowering_payload.get("partial_artifact_count", 0) or 0),
                    "pre_codegen_transform_blocker_reasons": dict(
                        lowering_payload.get("pre_codegen_transform_blocker_reasons", {}) or {}
                    ),
                    "pre_codegen_transform_ready_artifact_count": int(
                        lowering_payload.get("pre_codegen_transform_ready_artifact_count", 0) or 0
                    ),
                    "ready_artifact_count": int(lowering_payload.get("ready_artifact_count", 0) or 0),
                    "status": lowering_payload.get("status"),
                },
            sort_keys=True,
        ),
        file=sys.stderr,
        flush=True,
    )


def _emit_seqnode_replacement_stats_8616(codegen: Any, seqnode_replacements: Any) -> None:
    function_addr: object
    function_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    relevant_seqnode_replacements = [
        record
        for record in iter(seqnode_replacements)
        if isinstance(record, Mapping)
        and (not isinstance(function_addr, int) or operator.eq(record.get("function_addr"), function_addr))
    ]
    if relevant_seqnode_replacements:
        latest_replacement = relevant_seqnode_replacements[-1]
        refusal_reasons = latest_replacement.get("refusal_reasons", ()) or ()
        if isinstance(refusal_reasons, Mapping):
            refusal_reason_counts = {
                str(reason): int(count or 0)
                for reason, count in builtins.iter(refusal_reasons.items())
            }
        else:
            refusal_reason_counts = dict(Counter(str(reason) for reason in iter(refusal_reasons)))
        print(
            "[typed-switch-seqnode-replacement] "
            + json.dumps(
                {
                    "attempt_history": [dict(record) for record in iter(relevant_seqnode_replacements)],
                    "attempted_count": int(latest_replacement.get("attempted_count", 0) or 0),
                    "case_count": int(latest_replacement.get("case_count", 0) or 0),
                    "changed": bool(latest_replacement.get("changed", False)),
                    "default_target_addr": latest_replacement.get("default_target_addr"),
                    "function_addr": latest_replacement.get("function_addr"),
                    "refusal_reasons": refusal_reason_counts,
                    "replaced_count": int(latest_replacement.get("replaced_count", 0) or 0),
                    **_typed_switch_seqnode_case_segment_quality_8616(codegen),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
            flush=True,
        )


def _emit_ast_replacement_stats_8616(codegen: Any, replacement_payload: Any) -> None:
    replacement_refusal_reasons = replacement_payload.get("refusal_reasons", {}) or {}
    if isinstance(replacement_refusal_reasons, Mapping):
        replacement_refusal_reason_counts = {
            str(reason): int(count or 0)
            for reason, count in builtins.iter(replacement_refusal_reasons.items())
        }
    else:
        replacement_refusal_reason_counts = dict(Counter(str(reason) for reason in iter(replacement_refusal_reasons)))
    replacement_report = {
        "attempted_count": int(replacement_payload.get("attempted_count", 0) or 0),
        "changed": bool(replacement_payload.get("changed", False)),
        "refusal_reasons": replacement_refusal_reason_counts,
        "refused_count": int(replacement_payload.get("refused_count", 0) or 0),
        "replaced_count": int(replacement_payload.get("replaced_count", 0) or 0),
    }
    if replacement_payload.get("tail_validation_status") is not None:
        replacement_report["tail_validation_status"] = replacement_payload.get("tail_validation_status")
    if replacement_payload.get("tail_validation_summary") is not None:
        replacement_report["tail_validation_summary"] = replacement_payload.get("tail_validation_summary")
    print(
        "[typed-switch-ast-replacement] "
        + json.dumps(
            replacement_report,
            sort_keys=True,
        ),
        file=sys.stderr,
        flush=True,
    )


@cython.ccall
def _emit_switch_graph_debug_8616(codegen: object) -> None:
    debug_payload: object
    debug_payload = getattr(codegen, "_inertia_typed_edge_switch_replacement_safety_debug_8616", None)
    if isinstance(debug_payload, Mapping):
        print(
            "[typed-switch-replacement-safety-debug] "
            + json.dumps(
                debug_payload,
                sort_keys=True,
            ),
            file=sys.stderr,
            flush=True,
        )
