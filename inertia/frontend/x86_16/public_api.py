# cython: language_level=3, infer_types=True
"""Canonical public API surface for the 16-bit x86 platform support.

Layer: Frontend/runtime package surface.
Responsibility: owns the public imports, lazy exports, and startup bootstrap
for the X86_16 platform surface. The historical ``inertia.frontend.x86_16.public_api``
package remains a thin facade re-exporting this surface.

Startup closure contract: importing this surface loads only the backend identity,
the canonical lifter, the pyvex runtime compatibility and the bootstrap hooks.
Every re-export that merely binds a name stays lazy, so a compiled startup never
imports an interpreted pure-mode module. Those legitimately require the Cython
build package (``tests/frontend/test_x86_16_lifter_cython_dependency.py``), which a
deployed binary must not need; registration stays explicit in
``inertia.frontend.x86_16.bootstrap``.
"""

from __future__ import annotations as _future_annotations

lazy import inertia.cli.corpus_recovery_artifact as corpus_recovery_artifact
lazy import inertia.cli.corpus_scan as corpus_scan
lazy import inertia.cli.targeted_recovery_artifact as targeted_recovery_artifact
lazy import inertia.frontend.x86_16.bootstrap as bootstrap
lazy import inertia.postprocess.decompiler_postprocess_inventory as decompiler_postprocess_inventory
lazy import inertia.postprocess.decompiler_postprocess_stage as decompiler_postprocess_stage
lazy import inertia.structuring.decompiler_structuring_stage as decompiler_structuring_stage
lazy from inertia.postprocess.decompiler_postprocess_inventory import (
    DecompilerPostprocessPassInventoryItem as DecompilerPostprocessPassInventoryItem,
)
lazy from inertia.postprocess.decompiler_postprocess_inventory import (
    DecompilerPostprocessPassInventoryViolation as DecompilerPostprocessPassInventoryViolation,
)
lazy from inertia.postprocess.decompiler_postprocess_inventory import (
    DecompilerPostprocessPassKind8616 as DecompilerPostprocessPassKind8616,
)
lazy from inertia.postprocess.decompiler_postprocess_inventory import (
    DecompilerPostprocessPassMigrationStatus8616 as DecompilerPostprocessPassMigrationStatus8616,
)
lazy from inertia.postprocess.decompiler_postprocess_inventory import (
    describe_x86_16_decompiler_postprocess_inventory_8616 as describe_x86_16_decompiler_postprocess_inventory_8616,
)
lazy from inertia.postprocess.decompiler_postprocess_inventory import (
    validate_x86_16_decompiler_postprocess_inventory_8616 as validate_x86_16_decompiler_postprocess_inventory_8616,
)
lazy from inertia.postprocess.decompiler_postprocess_stage import (
    DecompilerPostprocessPassSpec as DecompilerPostprocessPassSpec,
)
lazy from inertia.postprocess.decompiler_postprocess_stage import (
    apply_x86_16_decompiler_postprocess as apply_x86_16_decompiler_postprocess,
)
lazy from inertia.postprocess.decompiler_postprocess_stage import (
    describe_x86_16_decompiler_postprocess_stage as describe_x86_16_decompiler_postprocess_stage,
)
lazy from inertia.structuring.decompiler_structuring_stage import (
    DecompilerStructuringPassSpec as DecompilerStructuringPassSpec,
)
lazy from inertia.structuring.decompiler_structuring_stage import (
    apply_x86_16_decompiler_structuring as apply_x86_16_decompiler_structuring,
)
lazy from inertia.structuring.decompiler_structuring_stage import (
    describe_x86_16_decompiler_structuring_stage as describe_x86_16_decompiler_structuring_stage,
)

from . import lift_86_16
from .lifter_backend_selection import VEX_BACKEND
lazy from . import arch_86_16 as arch_86_16
lazy from . import calling_convention_compat as calling_convention_compat
lazy from . import cod_extract as cod_extract
lazy from . import compat as compat
lazy from . import decompiler_return_compat as decompiler_return_compat
lazy from . import load_dos_mz as load_dos_mz
lazy from . import load_dos_ne as load_dos_ne
lazy from . import patch_dirty as patch_dirty
lazy from . import simos_86_16 as simos_86_16
lazy from . import stack_compat as stack_compat
lazy from . import typehoon_compat as typehoon_compat
lazy from .addressing_helpers import (
    describe_x86_16_decode_width_matrix as describe_x86_16_decode_width_matrix,
)
lazy from .addressing_helpers import (
    describe_x86_16_mixed_width_extension_surface as describe_x86_16_mixed_width_extension_surface,
)
lazy from .addressing_helpers import (
    describe_x86_16_mixed_width_instruction_surface as describe_x86_16_mixed_width_instruction_surface,
)
lazy from .bootstrap import apply_x86_16_bootstrap as apply_x86_16_bootstrap
lazy from .calling_convention_compat import (
    apply_x86_16_calling_convention_compatibility as apply_x86_16_calling_convention_compatibility,
)
lazy from .cod_known_objects import (
    describe_x86_16_cod_known_objects as describe_x86_16_cod_known_objects,
)
lazy from .compat import apply_x86_16_compatibility as apply_x86_16_compatibility
lazy from .decompiler_return_compat import (
    apply_x86_16_decompiler_return_compatibility as apply_x86_16_decompiler_return_compatibility,
)
lazy from .instruction import (
    describe_x86_16_instruction_metadata_surface as describe_x86_16_instruction_metadata_surface,
)
lazy from .stack_compat import (
    apply_x86_16_stack_compatibility as apply_x86_16_stack_compatibility,
)

try:
    import pyvex_compat

    pyvex_compat.apply_pyvex_runtime_compatibility()
except Exception:
    pass

__all__ = [
    "COD_SOURCE_REWRITE_REGISTRY",
    "VEX_BACKEND",
    "CODSourceRewriteStatusKind",
    "DecompilerPostprocessPassInventoryItem",
    "DecompilerPostprocessPassInventoryViolation",
    "DecompilerPostprocessPassKind8616",
    "DecompilerPostprocessPassMigrationStatus8616",
    "DecompilerPostprocessPassSpec",
    "DecompilerStructuringPassSpec",
    "X86_16TailValidationSummary",
    "X86_16ValidationCacheDescriptor",
    "address_ir",
    "alias_domains",
    "alias_model",
    "alias_state",
    "alias_transfer",
    "annotations",
    "apply_cod_source_rewrites",
    "apply_x86_16_bootstrap",
    "apply_x86_16_calling_convention_compatibility",
    "apply_x86_16_compatibility",
    "apply_x86_16_decompiler_postprocess",
    "apply_x86_16_decompiler_return_compatibility",
    "apply_x86_16_metadata_annotations",
    "apply_x86_16_stack_compatibility",
    "arch_86_16",
    "bootstrap",
    "build_x86_16_tail_validation_aggregate",
    "build_x86_16_tail_validation_cached_result",
    "build_x86_16_tail_validation_surface",
    "build_x86_16_tail_validation_verdict",
    "build_x86_16_validation_cache_descriptor",
    "calling_convention_compat",
    "callsite_summary",
    "check_x86_16_tail_validation_surface_consistency",
    "cod_extract",
    "cod_source_rewrite_description",
    "cod_source_rewrite_names",
    "cod_source_rewrite_summary",
    "cod_source_rewrites",
    "collect_x86_16_tail_validation_summary",
    "compare_x86_16_tail_validation_summaries",
    "compat",
    "corpus_recovery_artifact",
    "corpus_scan",
    "correctness_goals",
    "decompiler_postprocess",
    "decompiler_postprocess_calls",
    "decompiler_postprocess_flags",
    "decompiler_postprocess_globals",
    "decompiler_postprocess_inventory",
    "decompiler_postprocess_simplify",
    "decompiler_postprocess_stage",
    "decompiler_postprocess_utils",
    "decompiler_return_compat",
    "decompiler_structuring_stage",
    "describe_x86_16_alias_recovery_api",
    "describe_x86_16_cod_known_objects",
    "describe_x86_16_correctness_goals",
    "describe_x86_16_decode_width_matrix",
    "describe_x86_16_decompiler_postprocess_inventory_8616",
    "describe_x86_16_decompiler_postprocess_stage",
    "describe_x86_16_decompiler_structuring_stage",
    "describe_x86_16_instruction_metadata_surface",
    "describe_x86_16_interrupt_api_surface",
    "describe_x86_16_interrupt_core_surface",
    "describe_x86_16_interrupt_lowering_boundary",
    "describe_x86_16_mixed_width_extension_surface",
    "describe_x86_16_mixed_width_instruction_surface",
    "describe_x86_16_object_recovery_focus",
    "describe_x86_16_projection_cleanup_rules",
    "describe_x86_16_readability_goals",
    "describe_x86_16_recovery_confidence_axes",
    "describe_x86_16_recovery_layers",
    "describe_x86_16_source_backed_rewrite_debt",
    "describe_x86_16_source_backed_rewrite_status",
    "describe_x86_16_tail_validation_scope",
    "describe_x86_16_validation_triage",
    "describe_x86_16_widening_pipeline",
    "extract_x86_16_tail_validation_snapshot",
    "fingerprint_x86_16_tail_validation_boundary",
    "format_x86_16_tail_validation_diff",
    "function_effect_summary",
    "function_summary",
    "get_cod_source_rewrite_spec",
    "lift_86_16",
    "load_dos_mz",
    "load_dos_ne",
    "milestone_report",
    "patch_dirty",
    "persist_x86_16_tail_validation_snapshot",
    "rank_readability_goal_queue",
    "readability_goals",
    "readability_set",
    "recompilable_subset",
    "recovery_artifact_cache",
    "recovery_artifact_manifest",
    "recovery_artifact_writer",
    "recovery_artifacts",
    "recovery_confidence",
    "recovery_manifest",
    "render_x86_16_tail_validation_console_summary",
    "resolve_x86_16_validation_cached_artifact",
    "rewrite_cod_source_stage",
    "simos_86_16",
    "stack_compat",
    "structuring_cross_entry",
    "structuring_grouped_graph_builder",
    "structuring_grouped_pass",
    "structuring_grouped_units",
    "summarize_readability_focus",
    "summarize_x86_16_function_effects",
    "summarize_x86_16_tail_validation_records",
    "tail_validation",
    "targeted_recovery_artifact",
    "typehoon_compat",
    "validate_x86_16_decompiler_postprocess_inventory_8616",
    "validation_manifest",
    "widening_alias",
    "widening_model",
    "x86_16_tail_validation_snapshot_passed",
]

lazy import inertia.lowering.annotations as annotations
lazy from inertia.alias import alias_model as alias_model
lazy from inertia.alias import domains as alias_domains
lazy from inertia.alias import state as alias_state
lazy from inertia.alias import transfer as alias_transfer
lazy from inertia.alias.alias_model_impl import describe_x86_16_alias_recovery_api as describe_x86_16_alias_recovery_api
lazy from inertia.cli import (
    cod_source_rewrites as cod_source_rewrites,
)
lazy from inertia.cli import (
    correctness_goals as correctness_goals,
)
lazy from inertia.cli import (
    milestone_report as milestone_report,
)
lazy from inertia.cli import (
    readability_goals as readability_goals,
)
lazy from inertia.cli import (
    readability_set as readability_set,
)
lazy from inertia.cli import (
    recompilable_subset as recompilable_subset,
)
lazy from inertia.cli import (
    recovery_artifact_cache as recovery_artifact_cache,
)
lazy from inertia.cli import (
    recovery_artifact_manifest as recovery_artifact_manifest,
)
lazy from inertia.cli import (
    recovery_artifact_writer as recovery_artifact_writer,
)
lazy from inertia.cli import (
    recovery_artifacts as recovery_artifacts,
)
lazy from inertia.cli import (
    recovery_manifest as recovery_manifest,
)
lazy from inertia.cli.cod_source_rewrites import (
    COD_SOURCE_REWRITE_REGISTRY as COD_SOURCE_REWRITE_REGISTRY,
)
lazy from inertia.cli.cod_source_rewrites import (
    CODSourceRewriteStatusKind as CODSourceRewriteStatusKind,
)
lazy from inertia.cli.cod_source_rewrites import (
    apply_cod_source_rewrites as apply_cod_source_rewrites,
)
lazy from inertia.cli.cod_source_rewrites import (
    cod_source_rewrite_description as cod_source_rewrite_description,
)
lazy from inertia.cli.cod_source_rewrites import (
    cod_source_rewrite_names as cod_source_rewrite_names,
)
lazy from inertia.cli.cod_source_rewrites import (
    cod_source_rewrite_summary as cod_source_rewrite_summary,
)
lazy from inertia.cli.cod_source_rewrites import (
    describe_x86_16_source_backed_rewrite_debt as describe_x86_16_source_backed_rewrite_debt,
)
lazy from inertia.cli.cod_source_rewrites import (
    describe_x86_16_source_backed_rewrite_status as describe_x86_16_source_backed_rewrite_status,
)
lazy from inertia.cli.cod_source_rewrites import (
    get_cod_source_rewrite_spec as get_cod_source_rewrite_spec,
)
lazy from inertia.cli.cod_source_rewrites import (
    rewrite_cod_source_stage as rewrite_cod_source_stage,
)
lazy from inertia.cli.correctness_goals import describe_x86_16_correctness_goals as describe_x86_16_correctness_goals
lazy from inertia.cli.milestone_report import (
    render_x86_16_tail_validation_console_summary as render_x86_16_tail_validation_console_summary,
)
lazy from inertia.cli.readability_goals import (
    describe_x86_16_readability_goals as describe_x86_16_readability_goals,
)
lazy from inertia.cli.readability_goals import (
    rank_readability_goal_queue as rank_readability_goal_queue,
)
lazy from inertia.cli.readability_goals import (
    summarize_readability_focus as summarize_readability_focus,
)
lazy from inertia.cli.recovery_manifest import (
    describe_x86_16_object_recovery_focus as describe_x86_16_object_recovery_focus,
)
lazy from inertia.cli.recovery_manifest import (
    describe_x86_16_recovery_layers as describe_x86_16_recovery_layers,
)
lazy from inertia.ir import address_ir_8616 as address_ir
lazy from inertia.lowering.analysis_helpers import (
    describe_x86_16_interrupt_api_surface as describe_x86_16_interrupt_api_surface,
)
lazy from inertia.lowering.analysis_helpers import (
    describe_x86_16_interrupt_core_surface as describe_x86_16_interrupt_core_surface,
)
lazy from inertia.lowering.analysis_helpers import (
    describe_x86_16_interrupt_lowering_boundary as describe_x86_16_interrupt_lowering_boundary,
)
lazy from inertia.lowering.annotations import apply_x86_16_metadata_annotations as apply_x86_16_metadata_annotations
lazy from inertia.postprocess import (
    decompiler_postprocess as decompiler_postprocess,
)
lazy from inertia.postprocess import (
    decompiler_postprocess_calls as decompiler_postprocess_calls,
)
lazy from inertia.postprocess import (
    decompiler_postprocess_globals as decompiler_postprocess_globals,
)
lazy from inertia.postprocess import (
    decompiler_postprocess_simplify as decompiler_postprocess_simplify,
)
lazy from inertia.postprocess import (
    decompiler_postprocess_utils as decompiler_postprocess_utils,
)
lazy from inertia.postprocess import flags_cleanup as decompiler_postprocess_flags
lazy from inertia.postprocess.decompiler_postprocess_simplify import (
    describe_x86_16_projection_cleanup_rules as describe_x86_16_projection_cleanup_rules,
)
lazy from inertia.semantics import callsite_summary as callsite_summary
lazy from inertia.semantics import function_effect_summary as function_effect_summary
lazy from inertia.semantics import function_summary as function_summary
lazy from inertia.semantics.function_effect_summary import (
    summarize_x86_16_function_effects as summarize_x86_16_function_effects,
)
lazy from inertia.structuring import (
    structuring_cross_entry as structuring_cross_entry,
)
lazy from inertia.structuring import (
    structuring_grouped_graph_builder as structuring_grouped_graph_builder,
)
lazy from inertia.structuring import (
    structuring_grouped_pass as structuring_grouped_pass,
)
lazy from inertia.structuring import (
    structuring_grouped_units as structuring_grouped_units,
)
lazy from inertia.validation import recovery_confidence as recovery_confidence
lazy from inertia.validation import tail_validation as tail_validation
lazy from inertia.validation import validation_manifest as validation_manifest
lazy from inertia.validation.recovery_confidence import (
    describe_x86_16_recovery_confidence_axes as describe_x86_16_recovery_confidence_axes,
)
lazy from inertia.validation.tail_validation import (
    X86_16TailValidationSummary as X86_16TailValidationSummary,
)
lazy from inertia.validation.tail_validation import (
    X86_16ValidationCacheDescriptor as X86_16ValidationCacheDescriptor,
)
lazy from inertia.validation.tail_validation import (
    build_x86_16_tail_validation_aggregate as build_x86_16_tail_validation_aggregate,
)
lazy from inertia.validation.tail_validation import (
    build_x86_16_tail_validation_cached_result as build_x86_16_tail_validation_cached_result,
)
lazy from inertia.validation.tail_validation import (
    build_x86_16_tail_validation_surface as build_x86_16_tail_validation_surface,
)
lazy from inertia.validation.tail_validation import (
    build_x86_16_tail_validation_verdict as build_x86_16_tail_validation_verdict,
)
lazy from inertia.validation.tail_validation import (
    build_x86_16_validation_cache_descriptor as build_x86_16_validation_cache_descriptor,
)
lazy from inertia.validation.tail_validation import (
    check_x86_16_tail_validation_surface_consistency as check_x86_16_tail_validation_surface_consistency,
)
lazy from inertia.validation.tail_validation import (
    collect_x86_16_tail_validation_summary as collect_x86_16_tail_validation_summary,
)
lazy from inertia.validation.tail_validation import (
    compare_x86_16_tail_validation_summaries as compare_x86_16_tail_validation_summaries,
)
lazy from inertia.validation.tail_validation import (
    describe_x86_16_tail_validation_scope as describe_x86_16_tail_validation_scope,
)
lazy from inertia.validation.tail_validation import (
    extract_x86_16_tail_validation_snapshot as extract_x86_16_tail_validation_snapshot,
)
lazy from inertia.validation.tail_validation import (
    fingerprint_x86_16_tail_validation_boundary as fingerprint_x86_16_tail_validation_boundary,
)
lazy from inertia.validation.tail_validation import (
    format_x86_16_tail_validation_diff as format_x86_16_tail_validation_diff,
)
lazy from inertia.validation.tail_validation import (
    persist_x86_16_tail_validation_snapshot as persist_x86_16_tail_validation_snapshot,
)
lazy from inertia.validation.tail_validation import (
    resolve_x86_16_validation_cached_artifact as resolve_x86_16_validation_cached_artifact,
)
lazy from inertia.validation.tail_validation import (
    summarize_x86_16_tail_validation_records as summarize_x86_16_tail_validation_records,
)
lazy from inertia.validation.tail_validation import (
    x86_16_tail_validation_snapshot_passed as x86_16_tail_validation_snapshot_passed,
)
lazy from inertia.validation.validation_manifest import (
    describe_x86_16_validation_triage as describe_x86_16_validation_triage,
)
lazy from inertia.widening import register_widening as widening_alias
lazy from inertia.widening import widening_model as widening_model
lazy from inertia.widening.stack_widening import describe_x86_16_widening_pipeline as describe_x86_16_widening_pipeline

try:
    _bootstrap = apply_x86_16_bootstrap
    if callable(_bootstrap):
        _bootstrap()
except Exception:
    pass

# Do not wrap Clinic._make_callsites with SIGALRM-based timeouts here.
# Raising out of Clinic causes angr resilience to drop decompilation results
# and return an empty codegen, which is worse than a slow but honest decompile.
