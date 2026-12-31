# cython: language_level=3, infer_types=True
"""Layer: Tail Validation.

Responsibility: compare recovered behavior against observed effects and report honest deltas.
Forbidden: semantic recovery from source, COD, assembly, or rendered C text.
Dynamic boundary: this module reads third-party angr/codegen C AST attributes
through getattr/setattr when validating observed behavior.

Package ownership contract (canonical inertia/validation package):
Layer: Validation.
Owns canonical equivalence checking and validation diagnostics.
Do not mutate IR, rewrite emitted C, recover semantics, or accept source/COD-backed proof.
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
import time
import typing
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, MutableMapping, Sequence
from dataclasses import asdict, field, replace
from typing import TYPE_CHECKING, Any, cast

import cython
from angr.ailment.expression import VirtualVariableCategory
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CBreak,
    CConstant,
    CContinue,
    CDirtyExpression,
    CDoWhileLoop,
    CForLoop,
    CFunctionCall,
    CGoto,
    CIfBreak,
    CIfElse,
    CReturn,
    CStatements,
    CSwitchCase,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CVariableField,
    CWhileLoop,
)
from angr.sim_type import SimTypeBottom
from angr.sim_variable import SimMemoryVariable, SimTemporaryVariable

from inertia.cli.telemetry import span
from inertia.ir.condition_ir import (
    _INVERTED_COMPARISON_OPS_8616,
    ConditionIR,
    _split_fingerprint_args_8616,
    _split_fingerprint_call_8616,
    canonicalize_condition_storage_fingerprint_8616,
    invert_condition_fingerprint_string_8616,
    normalize_condition_fingerprint_algebraic_8616,
    normalize_condition_fingerprint_string_8616,
)
from inertia.ir.core import SegmentOrigin
from inertia.ir.function_artifact import IRFunctionArtifact
from inertia.ir.machine_uninitialized_stack_reads import (
    MachineUninitializedStackReads8616,
    collect_machine_uninitialized_stack_reads_8616,
)
from inertia.ir.segment_state import SegmentStateArtifact, SegmentValueKind8616
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616, _iter_c_statement_nodes_8616
from inertia.lowering.call_addressed_frame_objects import CalleeWrittenFrameRange8616
from inertia.lowering.call_output_stack_objects import CallOutputStackObjectFact8616
from inertia.lowering.indexed_global_evidence import IndexedSegmentedGlobalEvidence8616
from inertia.lowering.real_mode_linear import DirectStackMoveFact8616
from inertia.lowering.return_type_evidence import function_result_is_proven_unobserved_8616
from inertia.lowering.runtime_segment_access import WRITING_UNARY_OPS_8616, offset_expression_is_pure_8616
from inertia.lowering.scoped_call_overlay import retained_scoped_call_overlay_8616
from inertia.lowering.segmented_global_loads import (
    DwordGlobalZeroTestEvidence8616,
    IndexedGlobalReadCarrierMaterializationRecord8616,
)
from inertia.lowering.stack_function_coordinates import final_c_function_machine_bp_offset_8616
from inertia.pipeline.errors import PipelineHardError
from inertia.pipeline.structured_ast_query_index import StructuredAstQueryIndex8616
from inertia.postprocess.flags_cleanup import _split_ordering_if_chain_replacement_condition_8616
from inertia.semantics.call_target_identity import (
    normalize_x86_16_call_target_addr_8616,
    normalize_x86_16_direct_call_target_8616,
)
from inertia.semantics.callee_name_normalization import normalize_callee_name_8616
from inertia.semantics.callsite_summary import (
    CallsiteSummary8616,
    callsite_summary_inventory_8616,
    structured_callsite_addr_8616,
    summarize_x86_16_callsite,
)
from inertia.semantics.compiler_helpers import is_x86_16_stack_probe_helper_at_8616
from inertia.structuring.canonical_for_loops import canonical_loop_validation_shape_8616
from inertia.structuring.indexed_stack_ranges import (
    collect_indexed_stack_read_proofs_8616,
)
from inertia.structuring.loop_break_jcc import (
    LoopHeaderDuplicateGuardRemovalFact8616,
    loop_branch_guard_facts_8616,
)
from inertia.structuring.pretest_condition_surface import block_pretest_guard_8616
from inertia.structuring.return_chains import (
    ExpressionFingerprintCallbacks8616,
    identical_assignment_arm_condition_8616,
)
from inertia.structuring.shared_loop_exit import shared_exit_fingerprint_8616
from inertia.structuring.shared_loop_exit_publication import shared_loop_exit_report_8616
from inertia.validation.declared_entry_premise import (
    EntryPremiseReceipt8616,
    EntryPremiseStatus8616,
    collect_entry_premise_8616,
    entry_premise_cache_identity_8616,
    valid_entry_premise_projection_8616,
)

from .entry_stack_ranges import entry_stack_ranges_from_codegen_8616
from .status_flag_preservation import packed_status_flag_preservation_evidence_8616
from .tail_validation_condition_context import build_x86_16_contextual_condition_fingerprints
from .tail_validation_fingerprint import (
    TAIL_VALIDATION_FINGERPRINT_VERSION,
    _c_constant_int_value,
    _call_target_name,
    _collect_direct_capstone_callsite_addrs_8616,
    _expr_fingerprint,
    _function_for_call_context_8616,
    _indexed_global_write_location_fingerprints_8616,
    _is_runtime_segment_helper_call_8616,
    _is_structured_c_intrinsic_call_8616,
    _location_fingerprint,
    _resolve_call_symbol_addr_8616,
    _target_abi_type_size_bytes_8616,
    _wrap_not_fingerprint,
    build_x86_16_contextual_call_fingerprints,
    stack_word_byte_locations_8616,
)
from .tail_validation_generation import (
    TailValidationSummaryInputGeneration8616,
    tail_validation_summary_input_generation_8616,
)
from .tail_validation_routing import build_tail_validation_family_routing
from .tail_validation_selector_returns import (
    collect_selector_return_fingerprints_8616,
    compact_selector_return_fingerprint_8616,
)
from .tail_validation_stack_policy import StackObservedLocations8616, include_x86_16_tail_validation_stack_write
from .validation_branch_conditions import _typed_conditions_8616, validate_materialized_branch_conditions_8616
from .validation_call_multiplicity import (
    CallsiteMultiplicityValidationReport8616,
    validate_required_callsite_multiplicity_8616,
)
from .validation_call_stack_inputs import (
    CallContextRefusal8616,
    CallStackInputIssue8616,
    CallStackInputValidation8616,
    validate_call_stack_inputs_8616,
)
from .validation_calls import (
    CallArgumentClassValidationReport8616,
    CallInterfaceValidationReport8616,
    FunctionParameterValidationReport8616,
    FunctionReturnClassValidationReport8616,
    RequiredCallsiteValidationReport8616,
    build_required_call_validation_surface_8616,
    validate_call_argument_classes_8616,
    validate_call_interfaces_8616,
    validate_function_parameters_8616,
    validate_function_return_class_8616,
    validate_required_callsites_8616,
)
from .validation_condition_identity import condition_ir_semantic_fingerprint_8616
from .validation_condition_storage_views import condition_storage_views_match_8616
from .validation_control_flow import (
    ControlFlowValidationReport8616,
    validate_structured_control_flow_8616,
)
from .validation_control_flow_obligations import (
    switch_exit_obligations_from_codegen_8616,
    validate_switch_exit_obligations_8616,
)
from .validation_dataflow import (
    DefUseCallOutputDefinition8616,
    DefUseValidationReport8616,
    validate_structured_def_use_8616,
)
from .validation_goto_target_identity import (
    goto_target_boundary_identity_8616,
    goto_target_effect_token_8616,
)
from .validation_interrupt_calls import (
    SoftwareInterruptValidationReport8616,
    validate_software_interrupt_inputs_8616,
)
from .validation_observable_compaction import (
    compact_normalized_validation_observable_8616,
)
from .validation_pointer_parameter_output_contracts import (
    PointerParameterOutputValidationReport8616,
)
from .validation_pointer_parameter_outputs import (
    validate_pointer_parameter_outputs_8616,
)
from .validation_required_memory_effects import (
    RequiredMemoryEffectValidationReport8616,
    validate_required_memory_effects_8616,
)
from .validation_semantic_failures import (
    TailSemanticFailureScope8616,
    collect_tail_semantic_failures_8616,
    format_tail_semantic_failures_8616,
    normalize_tail_semantic_failures_8616,
)
from .validation_storage import (
    StorageIdentityValidationReport8616,
    validate_storage_identities_8616,
)

if TYPE_CHECKING:
    from inertia.structuring.indexed_stack_ranges import IndexedStackReadProof8616

T = typing.TypeVar("T")

StructuredAstValue = typing.TypeAliasType("StructuredAstValue", Any)  # noqa: UP040 - Cython cannot parse PEP 695 type statements.
TailValidationValue = typing.TypeAliasType("TailValidationValue", Any)  # noqa: UP040 - Cython cannot parse PEP 695 type statements.

_TAIL_VALIDATION_EXPRESSION_CALLBACKS_8616 = ExpressionFingerprintCallbacks8616(
    expr_fingerprint=_expr_fingerprint,
    iter_c_nodes_deep=_iter_c_nodes_deep_8616,
)


@cython.ccall
def _boundary_tuple_8616(value: StructuredAstValue) -> tuple[StructuredAstValue, ...]:
    """Convert a dynamic angr/codegen iterable to a tuple without changing semantics."""
    return tuple(cast(Iterable[StructuredAstValue], value))


@cython.ccall
def _boundary_list_8616(value: StructuredAstValue) -> list[StructuredAstValue]:
    """Convert a dynamic angr/codegen iterable to a list without changing semantics."""
    return list(cast(Iterable[StructuredAstValue], value))


@cython.ccall
def _boundary_set_8616(value: StructuredAstValue) -> set[StructuredAstValue]:
    """Convert a dynamic angr/codegen iterable to a set without changing semantics."""
    return set(cast(Iterable[StructuredAstValue], value))


__all__ = [
    "X86_16TailValidationSummary",
    "X86_16ValidationCacheDescriptor",
    "accepted_tail_stage_status_8616",
    "annotate_x86_16_tail_validation_surface_with_baseline",
    "build_x86_16_tail_validation_aggregate",
    "build_x86_16_tail_validation_baseline",
    "build_x86_16_tail_validation_cached_result",
    "build_x86_16_tail_validation_surface",
    "build_x86_16_tail_validation_verdict",
    "build_x86_16_validation_cache_descriptor",
    "callsite_consumed_stack_store_prune_delta_8616",
    "callsite_far_pointer_remnant_prune_delta_8616",
    "callsite_helper_control_target_delta_8616",
    "callsite_mixed_helper_stack_control_delta_8616",
    "callsite_resolved_indirect_helper_control_delta_8616",
    "callsite_resolved_indirect_helper_stack_delta_8616",
    "callsite_stack_arg_slot_alias_condition_delta_8616",
    "callsite_stack_precision_control_delta_8616",
    "canonicalize_tail_validation_summary_field_values_8616",
    "check_x86_16_tail_validation_surface_consistency",
    "collect_x86_16_tail_validation_summary",
    "compare_x86_16_tail_validation_baseline",
    "compare_x86_16_tail_validation_summaries",
    "conditional_continue_guard_repair_delta_8616",
    "describe_x86_16_tail_validation_scope",
    "direct_stack_move_function_pointer_prune_delta_8616",
    "direct_stack_move_idiv_remainder_aux_delta_8616",
    "dword_global_zero_test_precision_delta_8616",
    "exit_goto_repair_delta_8616",
    "extract_x86_16_tail_validation_snapshot",
    "fingerprint_x86_16_tail_validation_boundary",
    "format_x86_16_tail_validation_diff",
    "indexed_global_read_carrier_precision_delta_8616",
    "indexed_segmented_global_precision_delta_8616",
    "loop_exit_return_guard_repair_delta_8616",
    "loop_header_duplicate_guard_removal_delta_8616",
    "name_only_helper_annotation_delta_8616",
    "persist_x86_16_tail_validation_snapshot",
    "refresh_x86_16_final_semantic_validation_8616",
    "resolve_x86_16_validation_cached_artifact",
    "segmented_stack_slot_size_precision_delta_8616",
    "summarize_x86_16_tail_validation_records",
    "switch_loop_exit_return_repair_delta_8616",
    "validation_delta_removes_stack_or_control_effects_8616",
    "validation_delta_touched_fields_8616",
    "validation_stack_offsets_in_token_8616",
    "validation_stack_write_delta_offsets_are_evidenced_8616",
    "validation_without_delta_fields_8616",
    "void_tail_call_guard_materialization_delta_8616",
    "x86_16_tail_validation_snapshot_passed",
]

_TAIL_VALIDATION_MODES = {"coarse", "live_out"}
_TAIL_VALIDATION_AGGREGATE_CACHE: dict[str, dict[str, TailValidationValue]] = {}
_TAIL_VALIDATION_OBSERVABLE_FIELDS = (
    "helper_calls",
    "register_writes",
    "stack_writes",
    "exposed_stack_values",
    "global_writes",
    "segmented_writes",
    "returns",
    "conditions",
    "control_flow_effects",
)
_TAIL_VALIDATION_SEMANTIC_FAILURE_FIELDS = (
    "def_use_issues",
    "missing_required_calls",
    "callsite_multiplicity_issues",
    "call_interface_issues",
    "call_argument_class_issues",
    "function_parameter_issues",
    "function_return_class_issues",
    "control_flow_issues",
    "storage_identity_issues",
    "unproven_goto_target_identities",
    "unavailable_call_captures",
)
#: Snapshot-entry field carrying the count of undefined local reads the machine program
#: makes too (the def-use walk's ``machine_reads`` of the validated AST). Consumers use it
#: as evidence; it is neither an observable nor a failure family.
_MACHINE_READ_COUNT_FIELD_8616 = "machine_uninitialized_read_count"
_MISSING_CALLSITE_FINGERPRINT_PREFIX_8616 = "missing-callsite:"
_COMPACT_OBSERVABLE_FIELDS_8616 = {"conditions", "control_flow_effects"}
_TAIL_VALIDATION_COMPARISON_VERSION_8616 = 17
_STACK_ARG_ALIAS_TOKEN_RE_8616 = re.compile(
    r"stack_arg:(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?::size(?P<size>\d+))?(?::bp[+-]0x[0-9a-fA-F]+)?"
)
_SEGMENTED_STACK_SLOT_SIZE_TOKEN_RE_8616 = re.compile(r"stack_slot:SS:BP(?P<offset>[+-]0x[0-9a-fA-F]+):size[0-9]+")
_LEGACY_STACK_LOCATION_TOKEN_RE_8616 = re.compile(r"(?P<prefix>^|[:,])stack:(?P<offset>[+-]0x[0-9a-fA-F]+)")
_STACK_OFFSET_TOKEN_RE_8616 = re.compile(r"BP(?P<sign>[+-])0x(?P<value>[0-9a-fA-F]+)")
_LOOP_BODY_WRITE_EFFECT_PREFIXES_8616 = (
    "while-body-writes:",
    "dowhile-body-writes:",
    "for-body-writes:",
)
_CONTROL_FLOW_WRITE_LOCATION_MARKERS_8616 = (
    "stack_slot:",
    "stack:",
    "ds_global:",
    "global:",
    "deref:",
    "reg:",
)


def _conditional_continue_removed_gate_8616(
    delta: Mapping[str, TailValidationValue],
    touched_fields: set[str],
) -> cython.bint:
    """Return whether all touched removals are ifbreak/Cmp evidence."""
    field_delta: object
    field_name: object

    saw_removed_ifbreak = False
    for field_name in touched_fields:
        field_delta = delta.get(field_name)
        if not isinstance(field_delta, Mapping):
            return False
        if _boundary_tuple_8616(field_delta.get("added", ()) or ()):
            return False
        removed = _boundary_tuple_8616(field_delta.get("removed", ()) or ())
        if not removed:
            return False
        if field_name == "control_flow_effects":
            if any(not isinstance(item, str) or not item.startswith("ifbreak:") for item in iter(removed)):
                return False
            saw_removed_ifbreak = True
        elif field_name == "conditions":
            if any(not isinstance(item, str) or not item.startswith("Cmp") for item in iter(removed)):
                return False
    return saw_removed_ifbreak


@cython.ccall
def _evidenced_duplicate_guards_8616(
    facts: Sequence[LoopHeaderDuplicateGuardRemovalFact8616],
) -> set[str] | None:
    """Return normalized removed guards proven by loop-header JCC facts."""
    inverted_guard: object
    fact: object

    evidenced_guards: set[str] = set()
    for fact in facts:
        removed_guard = normalize_condition_fingerprint_algebraic_8616(
            normalize_condition_fingerprint_string_8616(
                fact.removed_guard_fingerprint
            )
        )
        retained_loop = normalize_condition_fingerprint_algebraic_8616(
            normalize_condition_fingerprint_string_8616(
                fact.retained_loop_fingerprint
            )
        )
        inverted_guard = invert_condition_fingerprint_string_8616(
            removed_guard
        )
        if inverted_guard is None:
            return None
        normalized_inverted_guard = normalize_condition_fingerprint_algebraic_8616(
            normalize_condition_fingerprint_string_8616(inverted_guard)
        )
        if normalized_inverted_guard != retained_loop:
            return None
        evidenced_guards.add(removed_guard)
    return evidenced_guards


@cython.ccall
def _removed_ifbreak_guards_8616(
    removed_controls: tuple[TailValidationValue, ...],
) -> set[str] | None:
    """Return normalized guards from ifbreak control effects."""
    control: object

    removed_guards: set[str] = set()
    for control in removed_controls:
        if not isinstance(control, str) or not control.startswith("ifbreak:"):
            return None
        removed_guards.add(
            normalize_condition_fingerprint_algebraic_8616(
                normalize_condition_fingerprint_string_8616(
                    control[len("ifbreak:") :]
                )
            )
        )
    return removed_guards


@cython.ccall
def conditional_continue_guard_repair_delta_8616(
    materialized_count: cython.longlong,
    validation: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Accept only validation deltas introduced by proven conditional-continue guard repair."""
    delta: object
    if materialized_count <= 0:
        return False
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if not touched_fields or touched_fields - {"conditions", "control_flow_effects"}:
        return False
    return _conditional_continue_removed_gate_8616(delta, touched_fields)


@cython.ccall
def loop_header_duplicate_guard_removal_delta_8616(
    facts: Sequence[LoopHeaderDuplicateGuardRemovalFact8616],
    validation: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Accept only exact redundant break removals proven by loop-header JCC facts."""
    control_delta: object
    delta: object
    evidenced_guards: object
    removed_guards: object
    if not facts:
        return False
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if touched_fields != {"control_flow_effects"}:
        return False
    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, Mapping):
        return False
    if _boundary_tuple_8616(control_delta.get("added", ()) or ()):
        return False
    removed_controls = _boundary_tuple_8616(
        control_delta.get("removed", ()) or ()
    )
    if not removed_controls:
        return False

    evidenced_guards = _evidenced_duplicate_guards_8616(facts)
    if evidenced_guards is None:
        return False
    removed_guards = _removed_ifbreak_guards_8616(removed_controls)
    if removed_guards is None:
        return False
    return bool(removed_guards) and removed_guards <= evidenced_guards


def loop_exit_return_guard_repair_delta_8616(
    materialized_count: cython.longlong,
    validation: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Accept a proven loop ``if (cond) return;`` to ``if (cond) break;`` rewrite.

    The Structuring pass preserves the condition and changes only the control
    shape and the empty return statement.  Requiring a one-to-one condition
    fingerprint match prevents this validator from accepting arbitrary return
    deletion or branch changes merely because a loop-repair pass ran.
    """
    control_delta: object
    delta: object
    returns_delta: object
    if materialized_count <= 0:
        return False
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if touched_fields != {"returns", "control_flow_effects"}:
        return False

    returns_delta = delta.get("returns")
    if not isinstance(returns_delta, Mapping):
        return False
    if _boundary_tuple_8616(returns_delta.get("added", ()) or ()):
        return False
    removed_returns = _boundary_tuple_8616(returns_delta.get("removed", ()) or ())
    # Empty CReturn nodes are represented as ``none`` by the compact fixture
    # boundary and as ``return`` by the live angr tail fingerprint.
    if not removed_returns or any(item not in {"none", "return"} for item in iter(removed_returns)):
        return False

    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, Mapping):
        return False
    added = _boundary_tuple_8616(control_delta.get("added", ()) or ())
    removed = _boundary_tuple_8616(control_delta.get("removed", ()) or ())
    if not added:
        return False
    added_conditions = {
        item[len("ifbreak:") :]
        for item in iter(added)
        if isinstance(item, str) and item.startswith("ifbreak:")
    }
    removed_conditions = {
        item[len("if:") :]
        for item in iter(removed)
        if isinstance(item, str) and item.startswith("if:")
    }
    removed_non_guards = tuple(
        item for item in iter(removed) if not (isinstance(item, str) and item.startswith("if:"))
    )
    return (
        operator.eq(len(added_conditions), len(added))
        and operator.eq(len(removed_conditions), len(removed) - len(removed_non_guards))
        and added_conditions == removed_conditions
        and all(item == "return" for item in iter(removed_non_guards))
        and len(removed_non_guards) <= 1
    )


@cython.ccall
def _switch_loop_exit_returns_gate_8616(
    returns_delta: TailValidationValue,
    touched_fields: set[str],
) -> cython.bint:
    """Return whether the returns delta matches a switch-loop exit repair."""

    if isinstance(returns_delta, Mapping):
        added_returns = _boundary_tuple_8616(returns_delta.get("added", ()) or ())
        removed_returns = _boundary_tuple_8616(returns_delta.get("removed", ()) or ())
        if removed_returns:
            return _switch_loop_exit_return_replacement_delta_8616(
                added_returns,
                removed_returns,
                touched_fields,
            )
        return added_returns in ((), ("none",))
    return "returns" not in touched_fields


def switch_loop_exit_return_repair_delta_8616(
    materialized_count: cython.longlong,
    validation: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Accept only validation deltas introduced by proven switch-loop exit-return repair."""
    control_delta: object
    delta: object
    if materialized_count <= 0:
        return False
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if not touched_fields or touched_fields - {"returns", "control_flow_effects"}:
        return False
    if not _switch_loop_exit_returns_gate_8616(delta.get("returns"), touched_fields):
        return False
    if touched_fields == {"returns"}:
        return True
    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, Mapping):
        return False
    added_control = _boundary_tuple_8616(control_delta.get("added", ()) or ())
    removed_control = _boundary_tuple_8616(control_delta.get("removed", ()) or ())
    if removed_control:
        return False
    return bool(added_control) and all(
        isinstance(token, str) and token.startswith("case:const:") for token in iter(added_control)
    )


def _switch_loop_exit_return_replacement_delta_8616(
    added_returns: tuple[TailValidationValue, ...],
    removed_returns: tuple[TailValidationValue, ...],
    touched_fields: set[str],
) -> cython.bint:
    """Return whether a return delta is an allowed switch-loop void-tail replacement."""
    if not touched_fields or touched_fields - {"returns", "control_flow_effects"}:
        return False
    if added_returns != ("none",):
        return False
    if not removed_returns:
        return False
    return all(isinstance(token, str) and re.fullmatch(r"Add\(reg:ax,const:-\d+\)", token) for token in iter(removed_returns))


@cython.ccall
def exit_goto_repair_delta_8616(validation: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept only the validation delta produced by replacing one exit goto with return."""
    control_flow_delta: object
    delta: object
    returns_delta: object
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    control_flow_delta = delta.get("control_flow_effects")
    returns_delta = delta.get("returns")
    control_flow_added = (
        _boundary_tuple_8616(control_flow_delta.get("added", ()) or ())
        if isinstance(control_flow_delta, Mapping)
        else ()
    )
    control_flow_removed = (
        _boundary_tuple_8616(control_flow_delta.get("removed", ()) or ())
        if isinstance(control_flow_delta, Mapping)
        else ()
    )
    returns_added = (
        _boundary_tuple_8616(returns_delta.get("added", ()) or ()) if isinstance(returns_delta, Mapping) else ()
    )
    returns_removed = (
        _boundary_tuple_8616(returns_delta.get("removed", ()) or ()) if isinstance(returns_delta, Mapping) else ()
    )

    return (
        isinstance(control_flow_delta, Mapping)
        and isinstance(returns_delta, Mapping)
        and returns_added == ("none",)
        and returns_removed == ()
        and len(control_flow_added) == 1
        and len(control_flow_removed) == 1
        and control_flow_added == ("return",)
        and isinstance(control_flow_removed[0], str)
        and control_flow_removed[0].startswith("goto:")
    )


def segmented_stack_slot_size_precision_delta_8616(validation: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept only segmented-write deltas that change proven stack-slot size spelling."""
    delta: object
    segmented_delta: object
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if touched_fields != {"segmented_writes"}:
        return False
    segmented_delta = delta.get("segmented_writes")
    if not isinstance(segmented_delta, Mapping):
        return False
    raw_added = _boundary_tuple_8616(segmented_delta.get("added", ()) or ())
    raw_removed = _boundary_tuple_8616(segmented_delta.get("removed", ()) or ())
    added = tuple(item for item in iter(raw_added) if isinstance(item, str))
    removed = tuple(item for item in iter(raw_removed) if isinstance(item, str))
    if not added or not removed:
        return False
    if operator.ne(len(added), len(raw_added)) or operator.ne(len(removed), len(raw_removed)):
        return False
    if not all(item.startswith("deref:") and "stack_slot:SS:BP" in item for item in iter(added + removed)):
        return False
    normalized_added = {_normalize_segmented_stack_slot_size_token_8616(item) for item in iter(added)}
    normalized_removed = {_normalize_segmented_stack_slot_size_token_8616(item) for item in iter(removed)}
    return normalized_added == normalized_removed


def name_only_helper_annotation_delta_8616(validation: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept only helper-call removals that replace address helpers with equivalent names."""
    delta: object
    helper_delta: object
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if touched_fields != {"helper_calls"}:
        return False
    helper_delta = delta.get("helper_calls")
    if not isinstance(helper_delta, Mapping):
        return False
    added = _boundary_tuple_8616(helper_delta.get("added", ()) or ())
    removed = _boundary_tuple_8616(helper_delta.get("removed", ()) or ())
    return (
        not added
        and bool(removed)
        and all(isinstance(token, str) and token.startswith("name:addr:") for token in iter(removed))
    )


def direct_stack_move_idiv_remainder_aux_delta_8616(validation: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept only helper/register churn from signed-idiv remainder stack-move materialization."""
    delta: object
    helper_delta: object
    register_delta: object
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if not touched_fields or touched_fields - {"helper_calls", "register_writes"}:
        return False
    helper_delta = delta.get("helper_calls")
    if isinstance(helper_delta, Mapping):
        helper_tokens = _boundary_tuple_8616(helper_delta.get("added", ()) or ()) + _boundary_tuple_8616(
            helper_delta.get("removed", ()) or ()
        )
        if not helper_tokens or any(not _helper_token_is_insert_artifact_8616(token) for token in iter(helper_tokens)):
            return False
    elif "helper_calls" in touched_fields:
        return False
    register_delta = delta.get("register_writes")
    if isinstance(register_delta, Mapping):
        reg_tokens = _boundary_tuple_8616(register_delta.get("added", ()) or ()) + _boundary_tuple_8616(
            register_delta.get("removed", ()) or ()
        )
        if not reg_tokens or any(token != "reg:ax" for token in iter(reg_tokens)):
            return False
    elif "register_writes" in touched_fields:
        return False
    return True


@cython.ccall
def direct_stack_move_function_pointer_prune_delta_8616(
    validation: Mapping[str, TailValidationValue],
    evidence_offsets: Collection[cython.longlong],
    *,
    has_prune_evidence: cython.bint,
) -> cython.bint:
    """Accept direct-stack move deltas that only prune evidenced function-pointer stores."""
    delta: object
    stack_delta: object
    if not has_prune_evidence:
        return False
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if touched_fields != {"stack_writes"}:
        return False
    evidence_offset_set = set(evidence_offsets)
    if not evidence_offset_set:
        return False
    stack_delta = delta.get("stack_writes")
    if not isinstance(stack_delta, Mapping):
        return False
    if _boundary_tuple_8616(stack_delta.get("added") or ()):
        return False
    removed_stack = _boundary_tuple_8616(stack_delta.get("removed") or ())
    if not removed_stack:
        return False
    return _stack_write_delta_offsets_are_evidenced_8616(stack_delta, evidence_offset_set)


@cython.ccall
def validation_stack_offsets_in_token_8616(token: str) -> frozenset[cython.longlong]:
    """Return BP-relative stack offsets mentioned in a validation token."""
    match: object
    offsets: set[cython.longlong] = set()
    for match in _STACK_OFFSET_TOKEN_RE_8616.finditer(token):
        value = int(match.group("value"), 16)
        offsets.add(-value if match.group("sign") == "-" else value)
    return frozenset(offsets)


@cython.ccall
def validation_stack_write_delta_offsets_are_evidenced_8616(
    validation: Mapping[str, TailValidationValue],
    evidence_offsets: Collection[cython.longlong],
) -> cython.bint:
    """Return whether a validation stack-write delta is covered by evidence offsets."""
    delta: object
    stack_delta: object
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    stack_delta = delta.get("stack_writes")
    if not isinstance(stack_delta, Mapping):
        return True
    return _stack_write_delta_offsets_are_evidenced_8616(stack_delta, evidence_offsets)


@cython.ccall
def validation_without_delta_fields_8616(
    validation: Mapping[str, TailValidationValue],
    fields: Collection[str],
) -> dict[str, TailValidationValue]:
    """Return validation payload copy with selected delta fields removed."""
    delta: object
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return dict(validation)
    stripped = dict(validation)
    stripped["delta"] = {key: value for key, value in builtins.iter(delta.items()) if key not in set(fields)}
    return stripped


@cython.ccall
def validation_delta_removes_stack_or_control_effects_8616(validation: Mapping[str, TailValidationValue]) -> cython.bint:
    """Return whether a validation delta removes stack writes or control effects."""
    delta: object
    field_delta: object
    field_name: object
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    for field_name in ("stack_writes", "control_flow_effects"):
        field_delta = delta.get(field_name)
        if isinstance(field_delta, Mapping) and _boundary_tuple_8616(field_delta.get("removed") or ()):
            return True
    return False


@cython.ccall
def _stack_write_delta_offsets_are_evidenced_8616(
    stack_delta: Mapping[str, TailValidationValue],
    evidence_offsets: Collection[cython.longlong],
) -> cython.bint:
    """Return whether stack-write delta offsets are covered by evidence."""
    token: object
    touched_offsets: set[cython.longlong] = set()
    for token in _boundary_tuple_8616(stack_delta.get("added") or ()) + _boundary_tuple_8616(
        stack_delta.get("removed") or ()
    ):
        if not isinstance(token, str):
            return False
        touched_offsets.update(validation_stack_offsets_in_token_8616(token))
    return not touched_offsets or touched_offsets <= set(evidence_offsets)


@cython.ccall
def _helper_token_is_insert_artifact_8616(token: TailValidationValue) -> cython.bint:
    """Return whether a helper-call token names the compiler insert artifact."""
    if not isinstance(token, str):
        return False
    return token in {"name:_INSERT", "name:__INSERT", "_INSERT", "__INSERT"} or token.endswith("._INSERT")


@cython.ccall
def callsite_stack_precision_control_delta_8616(control_delta: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept only callsite control-flow deltas from stack-write precision token expansion."""
    added_token: object
    removed_token: object
    added_control = _boundary_tuple_8616(control_delta.get("added", ()) or ())
    removed_control = _boundary_tuple_8616(control_delta.get("removed", ()) or ())
    if operator.ne(len(added_control), len(removed_control)):
        return False
    for added_token, removed_token in zip(added_control, removed_control, strict=False):
        added_is_hash = isinstance(added_token, str) and added_token.startswith("control_flow_effects:sha256:")
        removed_is_hash = isinstance(removed_token, str) and removed_token.startswith("control_flow_effects:sha256:")
        if added_is_hash and removed_is_hash:
            continue
        if removed_is_hash and _is_stack_only_control_flow_write_precision_token_8616(added_token):
            continue
        return False
    return True


def callsite_resolved_indirect_helper_control_delta_8616(control_delta: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept only callsite control-flow deltas that replace indirect helper names with resolved names."""
    added_control = _boundary_tuple_8616(control_delta.get("added", ()) or ())
    removed_control = _boundary_tuple_8616(control_delta.get("removed", ()) or ())
    if not added_control or not removed_control:
        return False
    if any(isinstance(token, str) and token.startswith("control_flow_effects:sha256:") for token in iter(added_control)):
        return False
    removed_nonhash = tuple(
        token
        for token in iter(removed_control)
        if not (isinstance(token, str) and token.startswith("control_flow_effects:sha256:"))
    )
    if operator.ne(len(added_control), len(removed_nonhash)):
        return False

    def _normalize(token: TailValidationValue) -> str | None:
        if not isinstance(token, str):
            return None
        normalized = re.sub(r"name:addr:0x[0-9a-fA-F]+", "name:<resolved>", token)
        return normalized.replace("name:<indirect>", "name:<resolved>")

    added = Counter(normalized for normalized in iter(_normalize(token) for token in iter(added_control)) if normalized)
    removed = Counter(normalized for normalized in iter(_normalize(token) for token in iter(removed_nonhash)) if normalized)
    if not added or added != removed:
        return False
    return all(isinstance(token, str) and "name:addr:0x" in token for token in iter(added_control)) and all(
        isinstance(token, str) and "name:<indirect>" in token for token in iter(removed_nonhash)
    )


@cython.ccall
def _is_stack_only_control_flow_write_precision_token_8616(token: TailValidationValue) -> cython.bint:
    """Return whether a control-flow token only expands stack-based SS writes."""
    reg_match: object
    if not isinstance(token, str):
        return False
    if not token.startswith(("while-body-writes:", "for-body-writes:", "do-while-body-writes:", "if-body-writes:")):
        return False
    if "global:" in token:
        return False
    for reg_match in re.finditer(r"reg:([a-z0-9]+)", token):
        if reg_match.group(1) not in {"sp", "ss"}:
            return False
    deref_count = token.count("deref:")
    return deref_count > 0 and operator.eq(deref_count, token.count("deref:Add(Mul(reg:ss,const:16)"))


def callsite_helper_control_target_delta_8616(
    delta: Mapping[str, TailValidationValue], target_evidence: Collection[cython.longlong]
) -> cython.bint:
    """Accept callsite helper/control deltas that only correct resolved target addresses."""
    control_delta: object
    helper_delta: object
    touched_fields = {
        field_name
        for field_name, field_delta in builtins.iter(delta.items())
        if isinstance(field_delta, Mapping)
        and (
            _boundary_tuple_8616(field_delta.get("added") or ())
            or _boundary_tuple_8616(field_delta.get("removed") or ())
        )
    }
    if touched_fields != {"helper_calls", "control_flow_effects"}:
        return False

    helper_delta = delta.get("helper_calls")
    if not isinstance(helper_delta, Mapping):
        return False
    helper_added = _boundary_tuple_8616(helper_delta.get("added") or ())
    helper_removed = _boundary_tuple_8616(helper_delta.get("removed") or ())
    if not helper_added or operator.ne(len(helper_added), len(helper_removed)):
        return False
    added_targets = {_helper_call_addr_token_8616(token) for token in iter(helper_added)}
    if any(not isinstance(target, int) for target in iter(added_targets)):
        return False
    if any(_helper_call_addr_token_8616(token) is None for token in iter(helper_removed)):
        return False
    added_targets_int = {target for target in iter(added_targets) if isinstance(target, int)}
    target_set = set(target_evidence)
    if not target_set or not added_targets_int or not added_targets_int.issubset(target_set):
        return False

    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, Mapping):
        return False
    added_control = _boundary_tuple_8616(control_delta.get("added") or ())
    removed_control = _boundary_tuple_8616(control_delta.get("removed") or ())
    if not added_control or not removed_control:
        return False
    normalized_added = Counter(
        normalized
        for token in iter(added_control)
        for normalized in iter((_canonicalize_control_call_targets_for_compare_8616(token),))
        if normalized is not None
    )
    normalized_removed = Counter(
        normalized
        for token in iter(removed_control)
        for normalized in iter((_canonicalize_control_call_targets_for_compare_8616(token),))
        if normalized is not None
    )
    return normalized_added == normalized_removed


def callsite_consumed_stack_store_prune_delta_8616(pruned_count: cython.longlong, delta: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept only consumed call-argument stack-store prune validation deltas."""
    control_delta: object
    stack_delta: object
    if pruned_count <= 0:
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if touched_fields not in ({"stack_writes"}, {"stack_writes", "control_flow_effects"}):
        return False
    stack_delta = delta.get("stack_writes")
    if not isinstance(stack_delta, Mapping) or _boundary_tuple_8616(stack_delta.get("added") or ()):
        return False
    removed_stack = _boundary_tuple_8616(stack_delta.get("removed") or ())
    if not removed_stack or len(removed_stack) > pruned_count:
        return False
    if not all(_is_local_stack_slot_write_token_8616(token) for token in iter(removed_stack)):
        return False
    if "control_flow_effects" not in touched_fields:
        return True
    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, Mapping) or _boundary_tuple_8616(control_delta.get("added") or ()):
        return False
    return _control_delta_removes_stack_body_write_8616(control_delta, set(removed_stack))


def callsite_far_pointer_remnant_prune_delta_8616(pruned_count: cython.longlong, delta: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept only far-pointer high-byte remnant prune validation deltas."""
    control_delta: object
    stack_delta: object
    if pruned_count <= 0:
        return False
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if not touched_fields or touched_fields - {"stack_writes", "control_flow_effects"}:
        return False
    stack_delta = delta.get("stack_writes")
    if isinstance(stack_delta, Mapping):
        added_stack = _boundary_tuple_8616(stack_delta.get("added") or ())
        removed_stack = _boundary_tuple_8616(stack_delta.get("removed") or ())
        if added_stack:
            return False
        if removed_stack and not all(_is_stack_slot_write_token_8616(token) for token in iter(removed_stack)):
            return False
    control_delta = delta.get("control_flow_effects")
    if isinstance(control_delta, Mapping):
        added_control = _boundary_tuple_8616(control_delta.get("added") or ())
        removed_control = _boundary_tuple_8616(control_delta.get("removed") or ())
        normalized_added = Counter(
            normalized
            for normalized in iter(_strip_stack_slot_write_fragments_8616(token) for token in iter(added_control))
            if isinstance(normalized, str)
        )
        normalized_removed = Counter(
            normalized
            for normalized in iter(_strip_stack_slot_write_fragments_8616(token) for token in iter(removed_control))
            if isinstance(normalized, str)
        )
        if normalized_added != normalized_removed:
            return False
    return True


def _resolved_indirect_helper_delta_gate_8616(helper_delta: TailValidationValue) -> cython.bint:
    """Return whether helper deltas replace only ``name:<indirect>`` tokens."""

    if not isinstance(helper_delta, Mapping):
        return False
    helper_added = _boundary_tuple_8616(helper_delta.get("added") or ())
    helper_removed = _boundary_tuple_8616(helper_delta.get("removed") or ())
    if not helper_added or operator.ne(len(helper_added), len(helper_removed)):
        return False
    if not all(isinstance(token, str) and token == "name:<indirect>" for token in iter(helper_removed)):
        return False
    return all(_helper_call_addr_token_8616(token) is not None for token in iter(helper_added))


def _resolved_indirect_stack_delta_gate_8616(stack_delta: TailValidationValue) -> cython.bint:
    """Return whether stack adds are local slots and nothing was removed."""

    if not isinstance(stack_delta, Mapping):
        return True
    added_stack = _boundary_tuple_8616(stack_delta.get("added") or ())
    removed_stack = _boundary_tuple_8616(stack_delta.get("removed") or ())
    if removed_stack:
        return False
    return not added_stack or all(_is_local_stack_slot_write_token_8616(token) for token in iter(added_stack))


def _resolved_indirect_segmented_delta_gate_8616(segmented_delta: TailValidationValue) -> cython.bint:
    """Return whether segmented removals are outgoing SS:SP writes only."""

    if not isinstance(segmented_delta, Mapping):
        return True
    added_segmented = _boundary_tuple_8616(segmented_delta.get("added") or ())
    removed_segmented = _boundary_tuple_8616(segmented_delta.get("removed") or ())
    if added_segmented:
        return False
    return not removed_segmented or all(
        _is_outgoing_ss_sp_segmented_write_token_8616(token) for token in iter(removed_segmented)
    )


@cython.ccall
def callsite_resolved_indirect_helper_stack_delta_8616(delta: Mapping[str, TailValidationValue]) -> cython.bint:
    """Accept deltas from replacing indirect helpers with resolved call targets."""
    control_delta: object
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if not touched_fields or touched_fields - {
        "helper_calls",
        "stack_writes",
        "segmented_writes",
        "control_flow_effects",
    }:
        return False
    if not _resolved_indirect_helper_delta_gate_8616(delta.get("helper_calls")):
        return False
    if not _resolved_indirect_stack_delta_gate_8616(delta.get("stack_writes")):
        return False
    if not _resolved_indirect_segmented_delta_gate_8616(delta.get("segmented_writes")):
        return False

    control_delta = delta.get("control_flow_effects")
    if isinstance(control_delta, Mapping):
        return callsite_stack_precision_control_delta_8616(
            control_delta
        ) or callsite_resolved_indirect_helper_control_delta_8616(control_delta)
    return True

def _mixed_helper_delta_gate_8616(
    helper_delta: TailValidationValue,
    target_evidence: Collection[cython.longlong],
) -> bool | None:
    """Validate helper addr tokens and return the indirect-removed flag."""

    if not isinstance(helper_delta, Mapping):
        return None
    helper_added = _boundary_tuple_8616(helper_delta.get("added") or ())
    helper_removed = _boundary_tuple_8616(helper_delta.get("removed") or ())
    if not helper_added or not helper_removed:
        return None
    if not all(_helper_call_addr_token_8616(token) is not None for token in iter(helper_added)):
        return None
    if not all(
        isinstance(token, str) and (token == "name:<indirect>" or _helper_call_addr_token_8616(token) is not None)
        for token in iter(helper_removed)
    ):
        return None
    added_targets = {_helper_call_addr_token_8616(token) for token in iter(helper_added)}
    if any(not isinstance(target, int) for target in iter(added_targets)):
        return None
    added_targets_int = {target for target in iter(added_targets) if isinstance(target, int)}
    target_set = set(target_evidence)
    has_indirect_removed = any(token == "name:<indirect>" for token in iter(helper_removed))
    if not has_indirect_removed and (
        not target_set or not added_targets_int or not added_targets_int.issubset(target_set)
    ):
        return None
    return has_indirect_removed


def _mixed_stack_delta_removed_8616(
    stack_delta: TailValidationValue,
    pruned_stack_tokens: Collection[str],
) -> tuple[TailValidationValue, ...] | None:
    """Return the removed stack tokens when the stack delta is a pure prune."""

    if not isinstance(stack_delta, Mapping):
        return None
    if _boundary_tuple_8616(stack_delta.get("added") or ()):
        return None
    removed_stack = _boundary_tuple_8616(stack_delta.get("removed") or ())
    if not removed_stack or not all(_is_local_stack_slot_write_token_8616(token) for token in iter(removed_stack)):
        return None
    pruned_stack_set = set(pruned_stack_tokens)
    if not pruned_stack_set or not set(removed_stack).issubset(pruned_stack_set):
        return None
    return removed_stack


def _mixed_control_delta_gate_8616(
    control_delta: TailValidationValue,
    removed_stack: tuple[TailValidationValue, ...],
    has_indirect_removed: cython.bint,
    target_set: set[int],
) -> cython.bint:
    """Validate control effects as helper/stack body-only changes."""

    if not isinstance(control_delta, Mapping):
        return False
    if _control_delta_removes_stack_body_write_8616(control_delta, set(removed_stack)):
        return False
    added_control = _boundary_tuple_8616(control_delta.get("added") or ())
    removed_control = _boundary_tuple_8616(control_delta.get("removed") or ())
    if not added_control or not removed_control:
        return False
    allowed_prefixes = (
        "if-body-calls:",
        "if-else-body-calls:",
        "while-body-calls:",
        "dowhile-body-calls:",
        "do-while-body-calls:",
        "if-body-writes:",
        "while-body-writes:",
        "dowhile-body-writes:",
        "do-while-body-writes:",
    )
    if not all(isinstance(token, str) and token.startswith(allowed_prefixes) for token in iter(added_control)):
        return False
    if not all(isinstance(token, str) and token.startswith(allowed_prefixes) for token in iter(removed_control)):
        return False
    if not any("name:addr:" in token for token in iter(added_control)):
        return False
    return any("name:<indirect>" in token for token in iter(removed_control)) or (
        not has_indirect_removed and bool(target_set) and any("name:addr:" in token for token in iter(removed_control))
    )


@cython.ccall
def callsite_mixed_helper_stack_control_delta_8616(
    delta: Mapping[str, TailValidationValue],
    target_evidence: Collection[cython.longlong],
    pruned_stack_tokens: Collection[str],
) -> cython.bint:
    """Accept mixed helper/stack/control deltas backed by callsite evidence."""
    helper_gate: object
    removed_stack: object
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if touched_fields != {"helper_calls", "stack_writes", "control_flow_effects"}:
        return False

    helper_gate = _mixed_helper_delta_gate_8616(delta.get("helper_calls"), target_evidence)
    if helper_gate is None:
        return False
    has_indirect_removed = helper_gate

    removed_stack = _mixed_stack_delta_removed_8616(delta.get("stack_writes"), pruned_stack_tokens)
    if removed_stack is None:
        return False

    return _mixed_control_delta_gate_8616(
        delta.get("control_flow_effects"),
        removed_stack,
        has_indirect_removed,
        set(target_evidence),
    )

def callsite_stack_arg_slot_alias_condition_delta_8616(
    delta: Mapping[str, TailValidationValue], aliases: Mapping[tuple[str, int | None], str]
) -> cython.bint:
    """Accept condition/control deltas that only rename stack args to slots."""
    field_delta: object
    field_name: object
    touched_fields = _validation_delta_touched_fields_from_mapping_8616(delta)
    if not touched_fields or touched_fields - {"conditions", "control_flow_effects"}:
        return False
    if not aliases:
        return False
    for field_name in ("conditions", "control_flow_effects"):
        field_delta = delta.get(field_name)
        if not isinstance(field_delta, Mapping):
            continue
        added = _boundary_tuple_8616(field_delta.get("added") or ())
        removed = _boundary_tuple_8616(field_delta.get("removed") or ())
        normalized_added = Counter(
            token
            for token in iter(_canonicalize_stack_arg_alias_token_8616(value, aliases) for value in iter(added))
            if isinstance(token, str)
        )
        normalized_removed = Counter(
            token
            for token in iter(_canonicalize_stack_arg_alias_token_8616(value, aliases) for value in iter(removed))
            if isinstance(token, str)
        )
        if normalized_added != normalized_removed:
            return False
    return True


def _canonicalize_stack_arg_alias_token_8616(
    token: TailValidationValue, aliases: Mapping[tuple[str, int | None], str]
) -> str | None:
    """Replace stack-argument names with evidenced stack-slot fingerprints."""
    if not isinstance(token, str) or not aliases:
        return token if isinstance(token, str) else None

    def _replace(match: re.Match[str]) -> str:
        name = match.group("name")
        raw_size = match.group("size")
        size = int(raw_size) if isinstance(raw_size, str) and raw_size else None
        replacement = aliases.get((name, size)) or aliases.get((name, None))
        return replacement if isinstance(replacement, str) else match.group(0)

    return _STACK_ARG_ALIAS_TOKEN_RE_8616.sub(_replace, token)


@cython.ccall
def validation_delta_touched_fields_8616(delta: Mapping[str, TailValidationValue]) -> set[str]:
    """Return validation fields that contain added or removed token deltas."""
    return {
        field_name
        for field_name, field_delta in builtins.iter(delta.items())
        if isinstance(field_delta, Mapping)
        and (
            _boundary_tuple_8616(field_delta.get("added") or ())
            or _boundary_tuple_8616(field_delta.get("removed") or ())
        )
    }


@cython.ccall
def _validation_delta_touched_fields_from_mapping_8616(delta: Mapping[str, TailValidationValue]) -> set[str]:
    """Compatibility helper for internal validation delta-field checks."""
    return validation_delta_touched_fields_8616(delta)


_STACK_SLOT_WRITE_TOKEN_RE_8616 = re.compile(r"stack_slot:SS:BP[+-]0x[0-9a-fA-F]+:size\d+")
_CONTROL_BODY_WRITE_PREFIXES_8616 = (
    "while-body-writes:",
    "do-while-body-writes:",
    "dowhile-body-writes:",
    "for-body-writes:",
)


@cython.ccall
def _is_local_stack_slot_write_token_8616(token: TailValidationValue) -> cython.bint:
    """Return whether a token describes a local SS:BP stack-slot write."""
    return (
        isinstance(token, str)
        and token.startswith("stack_slot:SS:BP-")
        and _STACK_SLOT_WRITE_TOKEN_RE_8616.fullmatch(token) is not None
    )


@cython.ccall
def _is_stack_slot_write_token_8616(token: TailValidationValue) -> cython.bint:
    """Return whether a token describes any SS:BP stack-slot write."""
    return isinstance(token, str) and _STACK_SLOT_WRITE_TOKEN_RE_8616.fullmatch(token) is not None


@cython.ccall
def _is_outgoing_ss_sp_segmented_write_token_8616(token: TailValidationValue) -> cython.bint:
    """Return whether a token describes an outgoing SS:SP segmented write."""
    return (
        isinstance(token, str)
        and token.startswith("deref:Add(Mul(reg:ss,const:16),")
        and "reg:sp" in token
        and "global:" not in token
        and "reg:bp" not in token
    )


@cython.ccall
def _strip_stack_slot_write_fragments_8616(token: TailValidationValue) -> str | None:
    """Remove stack-slot write fragments from a control-flow token."""
    if not isinstance(token, str):
        return None
    stripped = _STACK_SLOT_WRITE_TOKEN_RE_8616.sub("", token)
    stripped = re.sub(r",+", ",", stripped).strip(",")
    return stripped


def _control_delta_removes_stack_body_write_8616(
    control_delta: Mapping[str, TailValidationValue], removed_stack_tokens: Collection[str]
) -> cython.bint:
    """Return whether a control-flow delta removes a body-write for a stack token."""
    token: object
    if not removed_stack_tokens:
        return False
    removed_control = _boundary_tuple_8616(control_delta.get("removed") or ())
    for token in removed_control:
        if not isinstance(token, str) or not token.startswith(_CONTROL_BODY_WRITE_PREFIXES_8616):
            continue
        if any(stack_token in token for stack_token in iter(removed_stack_tokens)):
            return True
    return False


_CALL_TARGET_TOKEN_RE_8616 = re.compile(r"\b(?:name:)?addr:0x[0-9a-fA-F]+\b")


@cython.ccall
def _canonicalize_control_call_targets_for_compare_8616(token: TailValidationValue) -> str | None:
    """Normalize resolved control-flow call target tokens for validation comparison."""
    if not isinstance(token, str) or not token:
        return None
    return _CALL_TARGET_TOKEN_RE_8616.sub("addr:*", token)


@cython.ccall
def _helper_call_addr_token_8616(token: TailValidationValue) -> int | None:
    """Return the resolved helper-call address encoded in a validation token."""
    prefix: object
    if not isinstance(token, str):
        return None
    prefix = "name:addr:" if token.startswith("name:addr:") else "addr:" if token.startswith("addr:") else None
    if prefix is None:
        return None
    value = token[len(prefix) :]
    with contextlib.suppress(ValueError):
        return int(value, 0)
    return None


@cython.ccall
def _helper_call_fingerprint_targets_stack_probe_8616(project: TailValidationValue, fingerprint: str | None) -> cython.bint:
    """Return whether a helper-call fingerprint resolves to a compiler stack probe."""
    addr = _helper_call_addr_token_8616(fingerprint)
    return _target_addr_is_stack_probe_helper_8616(project, addr)


def _normalize_segmented_stack_slot_size_token_8616(token: str) -> str:
    """Erase only stack-slot size suffixes when comparing segmented-write tokens."""
    return _SEGMENTED_STACK_SLOT_SIZE_TOKEN_RE_8616.sub(
        lambda match: f"stack_slot:SS:BP{match.group('offset')}:size*",
        token,
    )


def void_tail_call_guard_materialization_delta_8616(
    materialized_count: cython.longlong,
    validation: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Accept only validation deltas introduced by proven void-tail-call guard materialization."""
    control_delta: object
    delta: object
    field_delta: object
    field_name: object
    if materialized_count <= 0:
        return False
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    for field_name in (
        "helper_calls",
        "register_writes",
        "stack_writes",
        "global_writes",
        "segmented_writes",
        "returns",
        "conditions",
    ):
        field_delta = delta.get(field_name)
        if not isinstance(field_delta, Mapping):
            continue
        if _boundary_tuple_8616(field_delta.get("added", ()) or ()) or _boundary_tuple_8616(
            field_delta.get("removed", ()) or ()
        ):
            return False
    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, Mapping):
        return False
    added = _boundary_tuple_8616(control_delta.get("added", ()) or ())
    removed = _boundary_tuple_8616(control_delta.get("removed", ()) or ())
    return bool(added) and not removed and all(str(item).startswith("if-body-calls:") for item in iter(added))


_LOCAL_STACK_ABI_INT_WIDTH_TOKEN_RE_8616 = re.compile(
    r"stack_slot:SS:BP(?P<offset>-(?:0x[0-9a-fA-F]+|\d+)):size(?:2|4)"
)
_EMBEDDED_NAME_ADDR_HELPER_CALL_TOKEN_RE_8616 = re.compile(r"(?P<prefix>^|[:,])name:(?P<addr>addr:0x[0-9a-fA-F]+)")


@dataclasses.dataclass(frozen=True, )
class X86_16TailValidationSummary:
    """Immutable observable effects collected for one tail-validation stage."""

    helper_calls: tuple[str, ...]
    register_writes: tuple[str, ...]
    stack_writes: tuple[str, ...]
    global_writes: tuple[str, ...]
    segmented_writes: tuple[str, ...]
    returns: tuple[str, ...]
    conditions: tuple[str, ...]
    control_flow_effects: tuple[str, ...]
    def_use_issues: tuple[str, ...] = ()
    missing_required_calls: tuple[str, ...] = ()
    control_flow_issues: tuple[str, ...] = ()
    call_interface_issues: tuple[str, ...] = ()
    call_argument_class_issues: tuple[str, ...] = ()
    function_parameter_issues: tuple[str, ...] = ()
    function_return_class_issues: tuple[str, ...] = ()
    storage_identity_issues: tuple[str, ...] = ()
    callsite_multiplicity_issues: tuple[str, ...] = ()
    exposed_stack_values: tuple[str, ...] = ()
    unproven_goto_target_identities: tuple[str, ...] = ()
    #: Undefined local reads the machine program makes too (IR-proven). They
    #: are evidence, never a failure family, so comparison ignores them.
    def_use_machine_reads: tuple[str, ...] = ()

    entry_premise: EntryPremiseReceipt8616 | None = None

    #: A rejected capture cannot prove the arguments even when rollback
    #: restores identical wrappers. Marker addresses are diagnostic only.
    unavailable_call_captures: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, TailValidationValue]:
        """Return observable fingerprints and a detached conditional receipt."""
        result = asdict(self)
        result["entry_premise"] = self.entry_premise.to_dict() if self.entry_premise else None
        return result


@dataclasses.dataclass(frozen=True, )
class X86_16FinalSemanticValidationReport8616:
    """Final-AST semantic guards evaluated after every output mutation."""

    def_use: DefUseValidationReport8616
    required_calls: RequiredCallsiteValidationReport8616
    callsite_multiplicity: CallsiteMultiplicityValidationReport8616
    call_interfaces: CallInterfaceValidationReport8616
    call_argument_classes: CallArgumentClassValidationReport8616
    function_parameters: FunctionParameterValidationReport8616
    function_return_class: FunctionReturnClassValidationReport8616
    control_flow: ControlFlowValidationReport8616
    storage_identities: StorageIdentityValidationReport8616
    required_memory_effects: RequiredMemoryEffectValidationReport8616
    pointer_parameter_outputs: PointerParameterOutputValidationReport8616
    software_interrupt_inputs: SoftwareInterruptValidationReport8616

    @property
    def passed(self) -> cython.bint:
        """Return whether all absolute final semantic guards passed."""
        return bool(
            self.def_use.passed
            and self.required_calls.passed
            and self.callsite_multiplicity.passed
            and self.call_interfaces.passed
            and self.call_argument_classes.passed
            and self.function_parameters.passed
            and self.function_return_class.passed
            and self.control_flow.passed
            and self.storage_identities.passed
            and self.required_memory_effects.passed
            and self.pointer_parameter_outputs.passed
            and self.software_interrupt_inputs.passed
        )

    def semantic_failures(self) -> dict[str, tuple[str, ...]]:
        """Return typed failure families for the canonical tail snapshot."""
        issues: object
        key: object
        tokens_fn: object
        failures: dict[str, tuple[str, ...]] = {}
        reports: tuple[tuple[str, TailValidationValue, TailValidationValue], ...] = (
            ("def_use", self.def_use.issues, self.def_use.issue_tokens),
            ("required_calls", self.required_calls.missing_calls, lambda: self.required_calls.missing_calls),
            ("callsite_multiplicity", self.callsite_multiplicity.issues, self.callsite_multiplicity.issue_tokens),
            ("call_interfaces", self.call_interfaces.issues, self.call_interfaces.issue_tokens),
            ("call_argument_classes", self.call_argument_classes.issues, self.call_argument_classes.issue_tokens),
            ("function_parameters", self.function_parameters.issues, self.function_parameters.issue_tokens),
            ("function_return_class", self.function_return_class.issues, self.function_return_class.issue_tokens),
            ("control_flow", self.control_flow.issues, self.control_flow.issue_tokens),
            ("storage_identities", self.storage_identities.issues, self.storage_identities.issue_tokens),
            ("required_memory_effects", self.required_memory_effects.issues, self.required_memory_effects.issue_tokens),
            (
                "pointer_parameter_outputs",
                self.pointer_parameter_outputs.issues,
                self.pointer_parameter_outputs.issue_tokens,
            ),
            (
                "software_interrupt_inputs",
                self.software_interrupt_inputs.issues,
                self.software_interrupt_inputs.issue_tokens,
            ),
        )
        for key, issues, tokens_fn in reports:
            if issues:
                failures[key] = tokens_fn()
        return failures

    def evidence_counts(self) -> dict[str, dict[str, cython.longlong]]:
        """Return closed-loop evidence counters for each final guard."""
        return {
            "def_use": {
                "raw_fact_count": self.def_use.raw_fact_count,
                "normalized_fact_count": self.def_use.normalized_fact_count,
                "classified_fact_count": self.def_use.classified_fact_count,
                "materialized_count": self.def_use.materialized_count,
                "failure_count": self.def_use.failure_count,
            },
            "required_calls": {
                "raw_fact_count": self.required_calls.raw_fact_count,
                "normalized_fact_count": self.required_calls.normalized_fact_count,
                "classified_fact_count": self.required_calls.classified_fact_count,
                "materialized_count": self.required_calls.materialized_count,
                "failure_count": self.required_calls.failure_count,
            },
            "callsite_multiplicity": {
                "raw_fact_count": self.callsite_multiplicity.raw_fact_count,
                "normalized_fact_count": self.callsite_multiplicity.normalized_fact_count,
                "classified_fact_count": self.callsite_multiplicity.classified_fact_count,
                "materialized_count": self.callsite_multiplicity.materialized_count,
                "failure_count": self.callsite_multiplicity.failure_count,
            },
            "call_interfaces": {
                "raw_fact_count": self.call_interfaces.raw_fact_count,
                "normalized_fact_count": self.call_interfaces.normalized_fact_count,
                "classified_fact_count": self.call_interfaces.classified_fact_count,
                "materialized_count": self.call_interfaces.materialized_count,
                "failure_count": self.call_interfaces.failure_count,
            },
            "call_argument_classes": {
                "raw_fact_count": self.call_argument_classes.raw_fact_count,
                "normalized_fact_count": self.call_argument_classes.normalized_fact_count,
                "classified_fact_count": self.call_argument_classes.classified_fact_count,
                "materialized_count": self.call_argument_classes.materialized_count,
                "failure_count": self.call_argument_classes.failure_count,
            },
            "function_parameters": {
                "raw_fact_count": self.function_parameters.raw_fact_count,
                "normalized_fact_count": self.function_parameters.normalized_fact_count,
                "classified_fact_count": self.function_parameters.classified_fact_count,
                "materialized_count": self.function_parameters.materialized_count,
                "failure_count": self.function_parameters.failure_count,
            },
            "function_return_class": {
                "raw_fact_count": self.function_return_class.raw_fact_count,
                "normalized_fact_count": self.function_return_class.normalized_fact_count,
                "classified_fact_count": self.function_return_class.classified_fact_count,
                "materialized_count": self.function_return_class.materialized_count,
                "failure_count": self.function_return_class.failure_count,
            },
            "control_flow": {
                "raw_fact_count": self.control_flow.raw_fact_count,
                "normalized_fact_count": self.control_flow.normalized_fact_count,
                "classified_fact_count": self.control_flow.classified_fact_count,
                "materialized_count": self.control_flow.materialized_count,
                "failure_count": self.control_flow.failure_count,
            },
            "storage_identities": {
                "raw_fact_count": self.storage_identities.raw_fact_count,
                "normalized_fact_count": self.storage_identities.normalized_fact_count,
                "classified_fact_count": self.storage_identities.classified_fact_count,
                "materialized_count": self.storage_identities.materialized_count,
                "failure_count": self.storage_identities.failure_count,
            },
            "required_memory_effects": {
                "raw_fact_count": self.required_memory_effects.raw_fact_count,
                "normalized_fact_count": self.required_memory_effects.normalized_fact_count,
                "classified_fact_count": self.required_memory_effects.classified_fact_count,
                "materialized_count": self.required_memory_effects.materialized_count,
                "failure_count": self.required_memory_effects.failure_count,
            },
            "pointer_parameter_outputs": {
                "raw_fact_count": self.pointer_parameter_outputs.raw_fact_count,
                "normalized_fact_count": self.pointer_parameter_outputs.normalized_fact_count,
                "classified_fact_count": self.pointer_parameter_outputs.classified_fact_count,
                "materialized_count": self.pointer_parameter_outputs.materialized_count,
                "failure_count": self.pointer_parameter_outputs.failure_count,
            },
            "software_interrupt_inputs": {
                "raw_fact_count": self.software_interrupt_inputs.raw_fact_count,
                "normalized_fact_count": self.software_interrupt_inputs.normalized_fact_count,
                "classified_fact_count": self.software_interrupt_inputs.classified_fact_count,
                "materialized_count": self.software_interrupt_inputs.materialized_count,
                "failure_count": self.software_interrupt_inputs.failure_count,
            },
        }


@dataclasses.dataclass(frozen=True, )
class X86_16ValidationCacheDescriptor:
    """Stable identity for a validation cache namespace and payload."""

    namespace: str
    fingerprint: str
    cache_key: str


@dataclasses.dataclass(frozen=True, )
class _TailValidationBoundaryContext8616:
    """One-shot facts shared from boundary fingerprinting into summary collection."""

    mode: str
    root_id: cython.longlong
    boundary_fingerprint: str
    summary_input_generation: TailValidationSummaryInputGeneration8616 | None
    contextual_call_fingerprints: dict[int, str]
    contextual_call_summaries: dict[int, TailValidationValue]
    contextual_condition_fingerprints: dict[int, str]

    def summary_cache_key(
        self, premise: EntryPremiseReceipt8616 | None,
    ) -> tuple[object, ...] | None:
        """Permit fast summary reuse only with an exact generation snapshot."""
        if self.summary_input_generation is None:
            return None
        return self.mode, self.boundary_fingerprint, self.summary_input_generation, premise


@cython.ccall
def build_x86_16_validation_cache_descriptor(
    namespace: str, payload: TailValidationValue
) -> X86_16ValidationCacheDescriptor:
    """Build a deterministic cache descriptor for validation payload data."""
    fingerprint = _json_fingerprint({"namespace": namespace, "payload": payload})
    return X86_16ValidationCacheDescriptor(
        namespace=namespace,
        fingerprint=fingerprint,
        cache_key=f"{namespace}:{fingerprint}",
    )


@cython.ccall
def resolve_x86_16_validation_cached_artifact(  # noqa: UP047 - Cython cannot parse PEP 695 type parameters.
    *,
    cache: MutableMapping[str, TailValidationValue] | None,
    descriptor: X86_16ValidationCacheDescriptor,
    build: Callable[[], T],
    clone_on_hit: Callable[[T], T] | None = None,
    store_value: Callable[[T], TailValidationValue] | None = None,
) -> dict[str, TailValidationValue]:
    """Return a cached validation artifact or build and persist a fresh value."""
    cached: object
    if cache is not None:
        cached = cache.get(descriptor.cache_key)
        if cached is not None:
            value = clone_on_hit(cached) if clone_on_hit is not None else cached
            return {
                "cache_key": descriptor.cache_key,
                "cache_hit": True,
                "fingerprint": descriptor.fingerprint,
                "value": value,
            }

    value = build()
    if cache is not None:
        cache[descriptor.cache_key] = store_value(value) if store_value is not None else value
    return {
        "cache_key": descriptor.cache_key,
        "cache_hit": False,
        "fingerprint": descriptor.fingerprint,
        "value": value,
    }


@cython.ccall
def _codegen_root(codegen: TailValidationValue) -> TailValidationValue | None:
    """Return the canonical lowered C AST before legacy angr root aliases."""
    cfunc: object
    value: object
    attr: object
    cfunc = getattr(codegen, "cfunc", None)
    # Structuring and Lowering replace ``statements`` while angr may retain the
    # pre-lowering tree in ``body``. Validation must observe the tree that will
    # be rendered and consumed by subsequent pipeline stages.
    for attr in ("statements", "body", "stmt"):
        value = getattr(cfunc, attr, None)
        if value is not None:
            return value
    return cfunc


@cython.ccall
def _sorted_unique(values: set[str]) -> tuple[str, ...]:
    return tuple(sorted(values))


@cython.ccall
def _compact_tail_validation_observable_8616(field_name: str, value: str) -> str:
    """Bound validation diagnostics for huge exact fingerprints.

    Large raw flag expressions can be thousands of characters long. Validation
    only needs stable equality/inequality for those exact forms, so use a digest
    token for oversized condition/control-flow fingerprints. This is
    conservative: equal long expressions stay equal; changed long expressions
    still differ; no semantic rewrite is inferred from the digest.
    """
    compact_selector: object
    write_split: object
    prefix: object
    if field_name not in _COMPACT_OBSERVABLE_FIELDS_8616 or not isinstance(value, str):
        return value
    if field_name == "control_flow_effects":
        compact_selector = compact_selector_return_fingerprint_8616(
            value,
            canonicalize_condition=_canonicalize_condition_fingerprint_for_compare_8616,
            compact_observable=compact_normalized_validation_observable_8616,
        )
        if compact_selector is not None:
            return compact_selector
        value = _canonical_control_flow_effect_for_compare_8616(value)
    else:
        value = _canonicalize_condition_fingerprint_for_compare_8616(value)
    compacted = compact_normalized_validation_observable_8616(field_name, value)
    if compacted == value:
        return value
    if field_name == "control_flow_effects":
        for prefix in ("if:", "ifbreak:", "while:", "dowhile:", "for:"):
            if not value.startswith(prefix):
                continue
            condition = value[len(prefix) :]
            compact_condition = compact_normalized_validation_observable_8616(
                "conditions",
                condition,
            )
            if compact_condition != condition:
                return f"{prefix}{compact_condition}"
        write_split = _split_control_flow_loop_body_write_effect_8616(value)
        if write_split is not None:
            prefix, locations = write_split
            prefix_digest = hashlib.sha256(prefix.encode("utf-8", errors="surrogatepass")).hexdigest()[:16]
            return (
                f"{field_name}:sha256:{prefix_digest}:len:{len(prefix)}:"
                f"loop-body-writes:{','.join(locations)}"
            )
    return compacted


@cython.ccall
def _compact_tail_validation_observables_8616(field_name: str, values: set[str]) -> set[str]:
    if field_name not in _COMPACT_OBSERVABLE_FIELDS_8616:
        return values
    return {_compact_tail_validation_observable_8616(field_name, value) for value in iter(values)}


def _json_fingerprint(payload: TailValidationValue) -> str:
    def _json_default(value: TailValidationValue) -> str:
        # Validation cache fingerprinting must never crash on rich AST objects.
        # Keep fallback deterministic and side-effect free.
        return f"<{type(value).__name__}>"

    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=_json_default)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


@cython.ccall
def _clear_tail_validation_expr_fingerprint_cache_8616(project: TailValidationValue) -> None:
    """Clear fingerprint values and their retained AST identity guards."""
    with contextlib.suppress(Exception):
        project._inertia_tail_validation_expr_fingerprint_cache_8616 = {}
        project._inertia_tail_validation_expr_fingerprint_cache_nodes_8616 = {}


@cython.ccall
def canonicalize_tail_validation_summary_field_values_8616(
    field_name: str,
    values: set[str],
) -> set[str]:
    """Canonicalize condition/control-flow fingerprint strings for comparison.

    Delegates condition semantics to the IR-layer owners:
    1. ``normalize_condition_fingerprint_string_8616`` inverts ``Not(CmpEQ(...))`` → ``CmpNE(...)``
    2. ``normalize_condition_fingerprint_algebraic_8616`` canonicalizes
       ``CmpEQ(Sub(x,const:c),const:0)`` → ``CmpEQ(x,const:c)``
    3. ``canonicalize_condition_storage_fingerprint_8616`` supplies canonical
       typed storage identities such as ``ds_global`` and ``stack_slot``.

    These are validation-only; they do not mutate IR or feed results back into recovery.
    """
    value: object
    if field_name == "helper_calls":
        return {
            _canonicalize_stack_arg_storage_fingerprint_8616(
                _canonicalize_helper_call_fingerprint_for_compare_8616(value)
            )
            for value in iter(values)
        }
    if field_name == "segmented_writes":
        return {
            _canonicalize_stack_arg_storage_fingerprint_8616(
                _canonicalize_segmented_write_fingerprint_for_compare_8616(value)
            )
            for value in iter(values)
        }
    if field_name == "control_flow_effects":
        return {_canonical_control_flow_effect_for_compare_8616(str(value)) for value in iter(values)}
    if field_name == "returns":
        return {
            _canonicalize_stack_arg_storage_fingerprint_8616(
                normalize_condition_fingerprint_algebraic_8616(value)
            )
            for value in iter(values)
        }
    if field_name != "conditions":
        return {_canonicalize_stack_arg_storage_fingerprint_8616(value) for value in iter(values)}
    normalized: set[str] = set()
    for value in values:
        value = _compact_tail_validation_observable_8616(field_name, value)
        if value.startswith(f"{field_name}:sha256:"):
            normalized.add(value)
            continue
        normalized.add(_canonicalize_condition_fingerprint_for_compare_8616(value))
    return normalized


def _canonicalize_stack_arg_storage_fingerprint_8616(value: str) -> str:
    def _replace_legacy_stack(match: re.Match[str]) -> str:
        return f"{match.group('prefix')}stack_slot:SS:BP{match.group('offset')}:size2"

    value = canonicalize_condition_storage_fingerprint_8616(value)
    return _LEGACY_STACK_LOCATION_TOKEN_RE_8616.sub(_replace_legacy_stack, value)


def _canonicalize_embedded_helper_call_tokens_for_compare_8616(value: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        return f"{match.group('prefix')}{match.group('addr').lower()}"

    return _EMBEDDED_NAME_ADDR_HELPER_CALL_TOKEN_RE_8616.sub(_replace, value)


@cython.ccall
def _fp_ds_global_offset_8616(fingerprint: str) -> int | None:
    match: object
    match = re.fullmatch(r"ds_global:(0x[0-9a-fA-F]+|\d+)", fingerprint)
    if match is None:
        return None
    return int(match.group(1), 0)


@cython.ccall
def _fp_const_value_8616(fingerprint: str) -> int | None:
    match: object
    match = re.fullmatch(r"const:(0x[0-9a-fA-F]+|\d+)", fingerprint)
    if match is None:
        return None
    return int(match.group(1), 0)


@cython.ccall
def _fp_scaled_ds_global_byte_offset_8616(fingerprint: str) -> int | None:
    call: object
    call = _split_fingerprint_call_8616(fingerprint)
    if call is None:
        return None
    op, args_str = call
    args = _split_fingerprint_args_8616(args_str)
    if len(args) != 2:
        return None
    if op == "Shl" and _fp_const_value_8616(args[1]) == 8:
        return _fp_ds_global_offset_8616(args[0])
    if op == "Mul":
        if _fp_const_value_8616(args[0]) == 0x100:
            return _fp_ds_global_offset_8616(args[1])
        if _fp_const_value_8616(args[1]) == 0x100:
            return _fp_ds_global_offset_8616(args[0])
    return None


@cython.ccall
def _fp_flatten_or_args_8616(fingerprint: str) -> list[str]:
    call: object
    arg: object
    call = _split_fingerprint_call_8616(fingerprint)
    if call is None:
        return [fingerprint]
    op, args_str = call
    args = _split_fingerprint_args_8616(args_str)
    if op != "Or":
        return [fingerprint]
    flattened: list[str] = []
    for arg in args:
        flattened.extend(_fp_flatten_or_args_8616(arg))
    return flattened


def _fp_adjacent_word_pair_base_8616(fingerprint: str) -> str | None:
    parts = _fp_flatten_or_args_8616(fingerprint)
    if len(parts) != 2:
        return None
    offsets = sorted(
        offset
        for part in iter(parts)
        if isinstance((offset := _fp_ds_global_offset_8616(part)), int)
    )
    if len(offsets) == 2 and operator.eq(offsets[1], offsets[0] + 2):
        return f"ds_global:{offsets[0]:#x}"
    return None


@cython.ccall
def _fp_normalize_and_pair_8616(op: str, normalized_args: list[str]) -> str | None:
    """Fold And masks and adjacent-word compares into canonical ds globals."""
    pair_base: object
    candidate: object
    zero: object

    if op == "And" and len(normalized_args) == 2:
        left_const = _fp_const_value_8616(normalized_args[0])
        right_const = _fp_const_value_8616(normalized_args[1])
        left_offset = _fp_ds_global_offset_8616(normalized_args[0])
        right_offset = _fp_ds_global_offset_8616(normalized_args[1])
        if isinstance(left_offset, int) and right_const == 0xFFFF:
            return f"ds_global:{left_offset:#x}"
        if isinstance(right_offset, int) and left_const == 0xFFFF:
            return f"ds_global:{right_offset:#x}"
    if op in {"CmpEQ", "CmpNE"} and len(normalized_args) == 2:
        for candidate, zero in (
            (normalized_args[0], normalized_args[1]),
            (normalized_args[1], normalized_args[0]),
        ):
            pair_base = _fp_adjacent_word_pair_base_8616(candidate)
            if pair_base is not None and _fp_const_value_8616(zero) == 0:
                return f"{op}({pair_base},const:0)"
    return None


def _fp_normalize_or_8616(op: str, normalized_args: list[str]) -> str | None:
    """Flatten Or chains and fold adjacent byte pairs into ds globals."""

    if op != "Or":
        return None
    deduped_args = tuple(dict.fromkeys(arg for item in iter(normalized_args) for arg in builtins.iter(_fp_flatten_or_args_8616(item))))
    if len(deduped_args) == 1:
        return deduped_args[0]
    if operator.ne(deduped_args, tuple(normalized_args)):
        return f"Or({','.join(deduped_args)})"
    if len(normalized_args) == 2:
        low_offset = _fp_ds_global_offset_8616(normalized_args[0])
        high_offset = _fp_scaled_ds_global_byte_offset_8616(normalized_args[1])
        if not isinstance(low_offset, int) or not isinstance(high_offset, int):
            low_offset = _fp_ds_global_offset_8616(normalized_args[1])
            high_offset = _fp_scaled_ds_global_byte_offset_8616(normalized_args[0])
        if isinstance(low_offset, int) and operator.eq(high_offset, low_offset + 1):
            return f"ds_global:{low_offset:#x}"
    return None


@cython.ccall
def _fp_normalize_expr_8616(fingerprint: str) -> str:
    call: object
    or_result: object
    pair_result: object
    call = _split_fingerprint_call_8616(fingerprint)
    if call is None:
        return fingerprint
    op, args_str = call
    args = _split_fingerprint_args_8616(args_str)
    normalized_args = [_fp_normalize_expr_8616(arg) for arg in iter(args)]
    pair_result = _fp_normalize_and_pair_8616(op, normalized_args)
    if pair_result is not None:
        return pair_result
    or_result = _fp_normalize_or_8616(op, normalized_args)
    if or_result is not None:
        return or_result
    if op == "Shr" and len(normalized_args) == 2:
        base_offset = _fp_ds_global_offset_8616(normalized_args[0])
        if isinstance(base_offset, int) and _fp_const_value_8616(normalized_args[1]) == 16:
            return f"ds_global:{base_offset + 2:#x}"
    return f"{op}({','.join(normalized_args)})"

@cython.ccall
def _canonicalize_global_word_pair_condition_fingerprint_8616(value: str) -> str:
    """Fold adjacent byte views after Condition IR has canonicalized DS storage."""

    return _fp_normalize_expr_8616(value)

@cython.ccall
def _canonicalize_condition_fingerprint_for_compare_8616(value: str) -> str:
    """Normalize one condition through the Condition IR storage owner."""
    normalized = normalize_condition_fingerprint_string_8616(value)
    normalized = normalize_condition_fingerprint_algebraic_8616(normalized)
    normalized = canonicalize_condition_storage_fingerprint_8616(normalized)
    normalized = _canonicalize_global_word_pair_condition_fingerprint_8616(normalized)
    return _canonicalize_stack_arg_storage_fingerprint_8616(normalized)


@cython.ccall
def _canonicalize_final_branch_condition_fingerprint_8616(value: str) -> str:
    """Normalize exact storage-view equivalences for final branch validation."""
    return _canonicalize_condition_fingerprint_for_compare_8616(value)


@cython.ccall
def _canonicalize_helper_call_fingerprint_for_compare_8616(value: str) -> str:
    match: object
    if not isinstance(value, str):
        return value
    match = re.fullmatch(r"name:(addr:0x[0-9a-fA-F]+)", value)
    if match is None:
        return value
    return match.group(1).lower()


@cython.ccall
def _const_fingerprint_value_8616(value: str) -> int | None:
    if not isinstance(value, str) or not value.startswith("const:"):
        return None
    try:
        return int(value[len("const:") :], 0)
    except ValueError:
        return None


@cython.ccall
def _flatten_additive_terms_8616(term: str, sign: cython.longlong, terms: list[tuple[int, str]]) -> None:
    """Append the signed additive terms for one expression."""
    inner: object
    inner_arg: object

    inner = _split_fingerprint_call_8616(term)
    if inner is None:
        terms.append((sign, term))
        return
    inner_op, inner_args_text = inner
    inner_args = _split_fingerprint_args_8616(inner_args_text)
    if inner_op == "Add":
        for inner_arg in inner_args:
            _flatten_additive_terms_8616(inner_arg, sign, terms)
        return
    if inner_op == "Sub" and len(inner_args) == 2:
        _flatten_additive_terms_8616(inner_args[0], sign, terms)
        _flatten_additive_terms_8616(inner_args[1], -sign, terms)
        return
    terms.append((sign, _canonicalize_additive_expr_8616(term)))


def _canonicalize_additive_expr_8616(expr: str) -> str:
    """Canonicalize one expression under the additive compare surface."""
    call: object
    arg: object
    idx: object
    sign: object
    term: object

    call = _split_fingerprint_call_8616(expr)
    if call is None:
        return expr
    op, args_text = call
    args = _split_fingerprint_args_8616(args_text)
    if op == "Shl" and len(args) == 2:
        shift = _const_fingerprint_value_8616(args[1])
        if isinstance(shift, int) and 0 <= shift <= 31:
            return f"Mul({_canonicalize_additive_expr_8616(args[0])},const:{1 << shift})"
    if op == "Reference" and len(args) == 1 and args[0].startswith("stack_slot:"):
        return _canonicalize_additive_expr_8616(args[0])
    if op in {"Add", "Sub"}:
        terms: list[tuple[cython.longlong, str]] = []
        for idx, arg in enumerate(args):
            _flatten_additive_terms_8616(arg, -1 if op == "Sub" and idx > 0 else 1, terms)

        const_total = 0
        parts: list[str] = []
        for sign, term in terms:
            const_value = _const_fingerprint_value_8616(term)
            if isinstance(const_value, int):
                const_total += sign * const_value
                continue
            parts.append(term if sign > 0 else f"Neg({term})")
        if const_total or not parts:
            parts.append(f"const:{const_total}")
        return f"Add({','.join(parts)})"
    return f"{op}({','.join(_canonicalize_additive_expr_8616(arg) for arg in iter(args))})"


@cython.ccall
def _canonicalize_additive_fingerprint_for_compare_8616(value: str) -> str:
    return _canonicalize_additive_expr_8616(value)

@cython.ccall
def _canonicalize_linear_ds_deref_condition_fingerprint_8616(value: str) -> str:
    """Compatibility wrapper for the Condition IR storage owner."""
    return canonicalize_condition_storage_fingerprint_8616(value)


@cython.ccall
def _canonicalize_segmented_write_fingerprint_for_compare_8616(value: str) -> str:
    if not isinstance(value, str) or not value.startswith("deref:"):
        return value
    return "deref:" + _canonicalize_additive_fingerprint_for_compare_8616(value[len("deref:") :])


@cython.ccall
def _canonicalize_summary_field_counter_8616(field_name: str, values: Sequence[str]) -> Counter[str]:
    value: object
    counter: Counter[str] = Counter()
    for value in values:
        if field_name == "helper_calls":
            value = _canonicalize_helper_call_fingerprint_for_compare_8616(value)
        elif field_name == "segmented_writes":
            value = _canonicalize_segmented_write_fingerprint_for_compare_8616(value)
        elif field_name == "returns":
            value = normalize_condition_fingerprint_algebraic_8616(value)
        value = _canonicalize_stack_arg_storage_fingerprint_8616(str(value))
        counter[str(value)] += 1
    return counter


@cython.ccall
def _counter_delta_items_8616(left: Counter[str], right: Counter[str]) -> tuple[str, ...]:
    value: object
    items: list[str] = []
    for value in sorted(left):
        count = int(left[value] or 0) - int(right.get(value, 0) or 0)
        if count > 0:
            items.extend([value] * count)
    return tuple(items)


def _missing_callsite_fingerprints_8616(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(
        str(value)
        for value in iter(values)
        if isinstance(value, str) and value.startswith(_MISSING_CALLSITE_FINGERPRINT_PREFIX_8616)
    )


@cython.ccall
def _summary_is_stack_probe_helper_8616(
    summary: Mapping[str, TailValidationValue] | CallsiteSummary8616 | None,
) -> cython.bint:
    """Return whether a callsite summary represents a compiler stack probe."""
    return bool(_summary_attr_8616(summary, "stack_probe_helper"))


@cython.ccall
def _is_stack_probe_helper_name_8616(name: str | None) -> cython.bint:
    normalized = normalize_callee_name_8616(name)
    if not isinstance(normalized, str):
        return False
    return normalized.lower().lstrip("_") in {"anchkstk", "analloca_probe"}


@cython.ccall
def _project_function_name_for_addr_8616(project: TailValidationValue, addr: cython.longlong) -> str | None:
    candidate_project: object
    code_labels: object
    functions: object
    label: object
    lookup: object
    metadata: object
    name: object
    # Dynamic angr/codegen compatibility boundary.
    for candidate_project in (project, getattr(project, "_inertia_original_project", None)):
        if candidate_project is None:
            continue
        # Dynamic angr/codegen compatibility boundary.
        functions = getattr(getattr(candidate_project, "kb", None), "functions", None)
        # Dynamic angr/codegen compatibility boundary.
        lookup = getattr(functions, "function", None)
        if callable(lookup):
            with contextlib.suppress(Exception):
                function = lookup(addr=addr, create=False)
                # Dynamic angr/codegen compatibility boundary.
                name = getattr(function, "name", None)
                if isinstance(name, str) and name:
                    return name
        # Dynamic angr/codegen compatibility boundary.
        label = getattr(getattr(candidate_project, "kb", None), "labels", {}).get(addr)
        if isinstance(label, str) and label:
            return label
        # Dynamic angr/codegen compatibility boundary.
        metadata = getattr(candidate_project, "_inertia_lst_metadata", None)
        # Dynamic angr/codegen compatibility boundary.
        code_labels = getattr(metadata, "code_labels", None)
        if isinstance(code_labels, Mapping):
            label = code_labels.get(addr)
            if isinstance(label, str) and label:
                return label
    return None


def _target_addr_is_stack_probe_helper_8616(project: TailValidationValue, target_addr: int | None) -> cython.bint:
    candidate_project: object
    linked_base: object
    main_object: object
    addr: object
    if not isinstance(target_addr, int):
        return False
    normalized = _normalized_call_target_addr_8616(project, target_addr)
    candidates = [target_addr]
    if isinstance(normalized, int) and normalized != target_addr:
        candidates.append(normalized)
    main_object = getattr(getattr(project, "loader", None), "main_object", None)
    linked_base = getattr(main_object, "linked_base", None)
    if isinstance(linked_base, int):
        rebased_low = linked_base + (int(target_addr) & 0xFFFF)
        if rebased_low not in candidates:
            candidates.append(rebased_low)
    for candidate_project in (project, getattr(project, "_inertia_original_project", None)):
        if candidate_project is None:
            continue
        for addr in candidates:
            if is_x86_16_stack_probe_helper_at_8616(candidate_project, addr):
                return True
    return any(
        _is_stack_probe_helper_name_8616(_project_function_name_for_addr_8616(project, addr)) for addr in iter(candidates)
    )


@cython.ccall
def _call_node_is_stack_probe_helper_8616(
    project: TailValidationValue, node: TailValidationValue, summary: TailValidationValue
) -> cython.bint:
    if _summary_is_stack_probe_helper_8616(summary):
        return True
    target_addr = _call_summary_target_addr_8616(project, summary)
    if _target_addr_is_stack_probe_helper_8616(project, target_addr):
        return True
    call_name = _call_target_name(node, project)
    if _is_stack_probe_helper_name_8616(call_name):
        return True
    if isinstance(call_name, str) and call_name.startswith("addr:"):
        with contextlib.suppress(ValueError):
            return _target_addr_is_stack_probe_helper_8616(project, int(call_name[5:], 0))
    return False


@cython.ccall
def _callsite_expected_fingerprint_8616(
    function: TailValidationValue,
    project: TailValidationValue,
    callsite_addr: cython.longlong,
    summary_inventory: Mapping[int, CallsiteSummary8616] | None = None,
) -> str | None:
    summary = (
        summary_inventory.get(callsite_addr)
        if summary_inventory is not None
        else summarize_x86_16_callsite(function, callsite_addr)
    )
    if _summary_is_stack_probe_helper_8616(summary):
        return None
    target_addr = _call_summary_target_addr_8616(project, summary)
    if _target_addr_is_stack_probe_helper_8616(project, target_addr):
        return None
    if isinstance(target_addr, int):
        return f"addr:{target_addr:#x}"
    return f"callsite:{callsite_addr:#x}"


def _function_callsite_addrs_for_validation_8616(function: TailValidationValue) -> tuple[int, ...]:
    """Return callsite addresses from dynamic angr function metadata."""
    # Dynamic boundary: angr Function may expose get_call_sites as a method.
    callsite_addrs = _boundary_tuple_8616(sorted(getattr(function, "get_call_sites", list)() or ()))
    if callsite_addrs:
        return callsite_addrs
    return tuple(
        addr
        for addr in builtins.iter(_collect_direct_capstone_callsite_addrs_8616(function))
        if isinstance(addr, int)
    )


@cython.ccall
def _append_missing_contextual_callsite_fingerprints_8616(
    root: TailValidationValue,
    project: TailValidationValue,
    helper_calls: list[str],
    summary_inventory: Mapping[int, CallsiteSummary8616] | None = None,
) -> None:
    """Append missing contextual callsite fingerprints to helper-call tokens."""
    fingerprint: object
    function: object
    callsite_addr: object
    function = _function_for_call_context_8616(root, project)
    if function is None:
        return
    expected: list[str] = []
    for callsite_addr in _function_callsite_addrs_for_validation_8616(function):
        fingerprint = _callsite_expected_fingerprint_8616(
            function,
            project,
            callsite_addr,
            summary_inventory,
        )
        if fingerprint is not None:
            expected.append(_normalize_helper_call_fingerprint_8616(project, fingerprint) or fingerprint)
    if not expected:
        return
    observed: Counter[str] = Counter()
    for fingerprint in helper_calls:
        normalized_fingerprint = _normalize_helper_call_fingerprint_8616(project, fingerprint) or fingerprint
        observed[_canonicalize_helper_call_fingerprint_for_compare_8616(normalized_fingerprint)] += 1
    for fingerprint in expected:
        normalized = _canonicalize_helper_call_fingerprint_for_compare_8616(fingerprint)
        if observed.get(normalized, 0) > 0:
            observed[normalized] -= 1
            continue
        helper_calls.append(f"{_MISSING_CALLSITE_FINGERPRINT_PREFIX_8616}{fingerprint}")


@cython.ccall
def _invert_condition_fingerprint_8616(
    node: TailValidationValue, project: TailValidationValue, contextual_condition_fingerprints: Mapping[cython.longlong, str]
) -> str | None:
    contextual: object
    inverted_contextual: object
    inverted_op: object
    contextual = contextual_condition_fingerprints.get(id(node))
    if contextual is not None:
        inverted_contextual = invert_condition_fingerprint_string_8616(contextual)
        if inverted_contextual is not None:
            return str(inverted_contextual)
    if isinstance(node, CBinaryOp):
        inverted_op = _INVERTED_COMPARISON_OPS_8616.get(node.op)
        if inverted_op is not None:
            lhs = _expr_fingerprint(node.lhs, project)
            rhs = _expr_fingerprint(node.rhs, project)
            return f"{inverted_op}({lhs},{rhs})"
    if isinstance(node, CUnaryOp) and node.op == "Not":
            return str(contextual_condition_fingerprints.get(id(node.operand), _expr_fingerprint(node.operand, project)))
    fingerprint = contextual or _expr_fingerprint(node, project)
    return str(_wrap_not_fingerprint(fingerprint))


@cython.ccall
def _is_void_loop_exit_stmt_8616(stmt: TailValidationValue) -> cython.bint:
    """Return whether a statement exits the loop without a value."""

    if isinstance(stmt, CBreak):
        return True
    return bool(isinstance(stmt, CReturn) and getattr(stmt, "retval", None) is None)


@cython.ccall
def _loop_break_guard_stmt_parts_8616(
    guard_stmt: TailValidationValue,
) -> tuple[TailValidationValue, set[int]] | None:
    """Classify the loop guard statement into break cond + suppressed ids."""
    else_node: object
    _branch_cond: object
    branch_node: object

    suppressed_node_ids = {id(guard_stmt)}
    if isinstance(guard_stmt, CIfBreak):
        return guard_stmt.condition, suppressed_node_ids
    if not isinstance(guard_stmt, CIfElse):
        return None
    branches = _boundary_tuple_8616(guard_stmt.condition_and_nodes or ())
    else_node = guard_stmt.else_node
    else_statements = (
        _boundary_tuple_8616(getattr(else_node, "statements", ()) or ()) if else_node is not None else ()
    )
    if len(branches) < 1 or else_statements:
        return None
    break_cond = branches[0][0]
    for _branch_cond, branch_node in branches:
        branch_statements = _boundary_tuple_8616(getattr(branch_node, "statements", ()) or ())
        if len(branch_statements) != 1 or not _is_void_loop_exit_stmt_8616(branch_statements[0]):
            return None
        suppressed_node_ids.add(id(branch_statements[0]))
    return break_cond, suppressed_node_ids


def _loop_break_prefix_call_gate_8616(
    statements: tuple[TailValidationValue, ...],
    guard_index: cython.longlong,
    break_cond: TailValidationValue,
    contextual_condition_fingerprints: Mapping[cython.longlong, str],
) -> cython.bint:
    """Return whether call-bearing prefix assignments retain call evidence."""
    contextual_fingerprint: object

    if guard_index <= 0:
        return True
    contextual_fingerprint = contextual_condition_fingerprints.get(id(break_cond))
    if contextual_fingerprint is None:
        return False
    prefix_assignments = statements[:guard_index]
    prefix_has_call = any(
        isinstance(child, CFunctionCall)
        for stmt in iter(prefix_assignments)
        for child in builtins.iter(_iter_c_nodes_deep_8616(getattr(stmt, "rhs", None)))
    )
    return not prefix_has_call or "call:" in contextual_fingerprint


@cython.ccall
@cython.ccall
def _producer_effect_pretest_guard_8616(loop: TailValidationValue, codegen: object) -> object:
    """Return the pretest guard when only its producer's own effects precede it.

    The typed fact of the guard's JCC names the instruction that produced the
    condition. Structuring's pretest rule then proves that every assignment
    ahead of the guard is an effect of that instruction inside the guard's
    block: the guard is the loop's pretest although it does not lead the body.
    """
    statement: object
    fact: object
    guard: object
    tags: object
    ins_addr: object
    pending: list[object] = []
    guard = None
    # Statement-list wrappers are transparent; the first other statement is
    # the candidate guard.
    pending.extend(reversed(_boundary_tuple_8616(getattr(getattr(loop, "body", None), "statements", ()) or ())))
    while pending:
        statement = pending.pop()
        if isinstance(statement, CStatements):
            pending.extend(reversed(_boundary_tuple_8616(getattr(statement, "statements", ()) or ())))
            continue
        if isinstance(statement, CAssignment):
            continue
        guard = statement
        break
    if not isinstance(guard, (CIfBreak, CIfElse)):
        return None
    tags = getattr(guard, "tags", None)
    ins_addr = tags.get("ins_addr") if isinstance(tags, dict) else None
    if not isinstance(ins_addr, int):
        return None
    for fact in _typed_conditions_8616(codegen):
        if (
            isinstance(fact, ConditionIR)
            and operator.eq(fact.src_insn, ins_addr)
            and isinstance(fact.block_addr, int)
            and isinstance(fact.producer_insn, int)
        ):
            found = block_pretest_guard_8616(loop, (fact.src_insn, fact.block_addr), fact.producer_insn)
            return found if found is guard else None
    return None


def _extract_loop_break_guard_normalization_8616(
    loop: TailValidationValue, project: TailValidationValue, contextual_condition_fingerprints: Mapping[cython.longlong, str]
) -> tuple[str, set[int]] | None:
    body: object
    break_cond: object
    condition: object
    guard_parts: object
    normalized: object
    condition = getattr(loop, "condition", None)
    if _c_constant_int_value(condition) != 1:
        return None

    body = getattr(loop, "body", None)
    statements = _boundary_tuple_8616(getattr(body, "statements", ()) or ())
    if not statements:
        return None

    guard_index = 0
    while guard_index < len(statements) and isinstance(statements[guard_index], CAssignment):
        guard_index += 1
    if guard_index >= len(statements):
        return None

    guard_parts = _loop_break_guard_stmt_parts_8616(statements[guard_index])
    if guard_parts is None:
        return None
    break_cond, suppressed_node_ids = guard_parts
    if break_cond is None:
        return None
    normalized = _invert_condition_fingerprint_8616(break_cond, project, contextual_condition_fingerprints)
    if normalized is None:
        return None
    if not _loop_break_prefix_call_gate_8616(
        statements, guard_index, break_cond, contextual_condition_fingerprints
    ):
        return None
    return normalized, suppressed_node_ids

@cython.ccall
def _do_while_iterator_shape_8616(iterator: TailValidationValue) -> cython.bint:
    """Return whether the statement is an Add/Sub self-update of a variable."""

    return (
        isinstance(iterator, CAssignment)
        and isinstance(iterator.lhs, CVariable)
        and isinstance(iterator.rhs, CBinaryOp)
        and iterator.rhs.op in {"Add", "Sub"}
        and isinstance(iterator.rhs.lhs, CVariable)
        and isinstance(iterator.rhs.rhs, CConstant)
    )


@cython.ccall
def _read_carrier_record_gate_8616(record: TailValidationValue) -> cython.bint:
    """Return whether the materialization record closed with no failures."""

    return (
        record.raw_fact_count > 0
        and record.normalized_fact_count > 0
        and record.classified_fact_count > 0
        and record.materialized_count > 0
        and record.failure_count == 0
        and bool(record.evidence)
    )


def _do_while_post_body_condition_fingerprint_8616(
    loop: TailValidationValue,
    project: TailValidationValue,
) -> str | None:
    """Fingerprint a proven affine do-while guard in its post-body state."""
    if not isinstance(loop, CDoWhileLoop) or not isinstance(loop.condition, CBinaryOp):
        return None
    statements = _boundary_tuple_8616(getattr(loop.body, "statements", ()) or ())
    if not statements:
        return None
    iterator = statements[-1]
    if not _do_while_iterator_shape_8616(iterator):
        return None
    target = _expr_fingerprint(iterator.lhs, project)
    if operator.ne(_expr_fingerprint(iterator.rhs.lhs, project), target):
        return None
    replacement = _expr_fingerprint(iterator.rhs, project)
    occurrence_count = 0

    def _fingerprint(node: TailValidationValue) -> str:
        """Substitute the proven iterator update at its unique guard use."""
        nonlocal occurrence_count
        if isinstance(node, CVariable) and operator.eq(_expr_fingerprint(node, project), target):
            occurrence_count += 1
            return replacement
        if isinstance(node, CBinaryOp):
            return f"{node.op}({_fingerprint(node.lhs)},{_fingerprint(node.rhs)})"
        return _expr_fingerprint(node, project)

    fingerprint = _fingerprint(loop.condition)
    return fingerprint if occurrence_count == 1 else None


@cython.ccall
def _normalized_if_chain_condition_8616(
    pairs: Sequence[tuple[TailValidationValue, TailValidationValue]], idx: cython.longlong, codegen: TailValidationValue
) -> TailValidationValue | None:
    if idx <= 0 or idx >= len(pairs):
        return None
    prev_cond, _prev_body = pairs[idx - 1]
    curr_cond, _curr_body = pairs[idx]
    return _split_ordering_if_chain_replacement_condition_8616(prev_cond, curr_cond, codegen)


@cython.ccall
def _normalized_call_target_addr_8616(project: TailValidationValue, target_addr: int | None) -> int | None:
    """Return canonical call identity through the shared traits owner."""
    normalized = normalize_x86_16_call_target_addr_8616(project, target_addr)
    return normalized if isinstance(normalized, int) else None


@cython.ccall
def _call_summary_target_addr_8616(
    project: TailValidationValue,
    summary: Mapping[str, TailValidationValue] | CallsiteSummary8616 | None,
) -> int | None:
    """Return the normalized target address from a direct or wrapped callsite summary."""
    return _normalized_call_target_addr_8616(project, _summary_attr_8616(summary, "target_addr"))


@cython.ccall
def _active_validation_function_8616(project: TailValidationValue) -> TailValidationValue | None:
    candidate: object
    codegen: object
    # Dynamic angr/codegen compatibility boundary.
    codegen = getattr(project, "_inertia_tail_validation_active_codegen", None)
    if codegen is None:
        return None
    for candidate in (
        # Dynamic angr/codegen compatibility boundary.
        getattr(codegen, "_inertia_current_function_8616", None),
        # Dynamic angr/codegen compatibility boundary.
        getattr(codegen, "_func", None),
        # Dynamic angr/codegen compatibility boundary.
        getattr(codegen, "cfunc", None),
    ):
        if candidate is not None:
            return candidate
    return None


@cython.ccall
def _active_callsite_target_fingerprint_8616(project: TailValidationValue, callsite_addr: cython.longlong) -> str | None:
    function: object
    function = _active_validation_function_8616(project)
    if function is None:
        return None
    if callsite_addr not in _function_callsite_addrs_for_validation_8616(function):
        return None
    try:
        summary = summarize_x86_16_callsite(function, callsite_addr)
    except Exception:
        return None
    if _summary_is_stack_probe_helper_8616(summary):
        return None
    target_addr = _call_summary_target_addr_8616(project, summary)
    if _target_addr_is_stack_probe_helper_8616(project, target_addr):
        return None
    if isinstance(target_addr, int):
        return f"addr:{target_addr:#x}"
    return None


@cython.ccall
def _call_summary_callsite_addr_8616(
    summary: Mapping[str, TailValidationValue] | CallsiteSummary8616 | None,
) -> int | None:
    callsite_addr: object
    if isinstance(summary, Mapping):
        callsite_addr = summary.get("callsite_addr")
    elif isinstance(summary, CallsiteSummary8616):
        callsite_addr = summary.callsite_addr
    else:
        callsite_addr = None
    return callsite_addr if isinstance(callsite_addr, int) else None


@cython.ccall
def _known_function_entry_addr_8616(project: TailValidationValue, addr: cython.longlong) -> cython.bint:
    """Return whether an address is a known function entry, not a callsite token."""
    functions: object
    lookup: object
    candidate: object
    functions = getattr(getattr(project, "kb", None), "functions", None)
    lookup = getattr(functions, "function", None)
    if not callable(lookup):
        return False
    candidates = [addr]
    normalized = _normalized_call_target_addr_8616(project, addr)
    if isinstance(normalized, int) and normalized not in candidates:
        candidates.append(normalized)
    for candidate in candidates:
        with contextlib.suppress(Exception):
            function = lookup(addr=candidate, create=False)
            if operator.eq(getattr(function, "addr", None), candidate):
                return True
    return False


@cython.ccall
def _token_int_addr_8616(raw: str) -> int | None:
    """Parse a hex-prefixed or decimal address token."""

    try:
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw, 0)
    except ValueError:
        return None


@cython.ccall
def _normalized_helper_addr_fingerprint_8616(
    project: TailValidationValue,
    resolved_addr: cython.longlong,
    fallback: str,
) -> str:
    """Normalize a resolved call address, keeping the fallback on failure."""

    normalized = _normalized_call_target_addr_8616(project, resolved_addr)
    return f"addr:{normalized:#x}" if isinstance(normalized, int) else fallback


@cython.ccall
def _normalize_addr_helper_token_8616(project: TailValidationValue, token: str) -> str:
    """Normalize an ``addr:`` helper token through entry/callsite evidence."""
    value: object

    value = _token_int_addr_8616(token[5:])
    if value is None:
        return token
    if _known_function_entry_addr_8616(project, value):
        return _normalized_helper_addr_fingerprint_8616(project, value, token)
    callsite_target = _active_callsite_target_fingerprint_8616(project, value)
    if isinstance(callsite_target, str) and callsite_target:
        return callsite_target
    return _normalized_helper_addr_fingerprint_8616(project, value, token)


@cython.ccall
def _normalize_name_addr_helper_token_8616(project: TailValidationValue, token: str) -> str:
    """Normalize a ``name:addr:`` helper token."""
    value: object

    value = _token_int_addr_8616(token[10:])
    if value is None:
        return token
    normalized = _normalized_call_target_addr_8616(project, value)
    return f"name:addr:{normalized:#x}" if isinstance(normalized, int) else token


@cython.ccall
def _normalize_symbol_helper_token_8616(project: TailValidationValue, token: str, prefix: str) -> str:
    """Resolve a symbol-name helper token to a normalized addr fingerprint."""

    raw_name = token[len(prefix):]
    resolved_addr = _resolve_call_symbol_addr_8616(project, raw_name)
    if isinstance(resolved_addr, int):
        normalized = _normalized_call_target_addr_8616(project, resolved_addr)
        return f"addr:{normalized:#x}" if isinstance(normalized, int) else f"addr:{resolved_addr:#x}"
    return token


@cython.ccall
def _normalize_helper_call_fingerprint_8616(project: TailValidationValue, token: str | None) -> str | None:
    if not isinstance(token, str) or not token:
        return token
    if token.startswith("addr:"):
        return _normalize_addr_helper_token_8616(project, token)
    if token.startswith("name:addr:"):
        return _normalize_name_addr_helper_token_8616(project, token)
    if token.startswith("name:"):
        return _normalize_symbol_helper_token_8616(project, token, "name:")
    if token.startswith("codcall:"):
        return _normalize_symbol_helper_token_8616(project, token, "codcall:")
    return token

@cython.ccall
def _is_void_return_type_8616(return_type: TailValidationValue) -> cython.bint:
    return isinstance(return_type, SimTypeBottom) and getattr(return_type, "label", None) == "void"


@cython.ccall
def _active_codegen_return_value_is_unobserved_8616(project: TailValidationValue) -> cython.bint:
    """Return whether the active function's result is outside the live-out surface."""
    cfunc: object
    cfunc_addr: object
    codegen: object
    functions: object
    candidate: object
    candidate_function: object
    codegen = getattr(project, "_inertia_tail_validation_active_codegen", None)
    if codegen is None:
        return False
    cfunc = getattr(codegen, "cfunc", None)
    for candidate in (
        getattr(cfunc, "prototype", None),
        getattr(cfunc, "functy", None),
        getattr(getattr(codegen, "_func", None), "prototype", None),
        getattr(getattr(codegen, "_inertia_current_function_8616", None), "prototype", None),
    ):
        if _is_void_return_type_8616(getattr(candidate, "returnty", None)):
            return True
    candidate_functions = [
        getattr(codegen, "_inertia_current_function_8616", None),
        getattr(codegen, "_func", None),
    ]
    cfunc_addr = getattr(cfunc, "addr", None)
    functions = getattr(getattr(project, "kb", None), "functions", None)
    if isinstance(cfunc_addr, int) and functions is not None:
        with contextlib.suppress(Exception):
            candidate_functions.append(functions.function(addr=cfunc_addr, create=False))
    if isinstance(cfunc_addr, int) and function_result_is_proven_unobserved_8616(project, cfunc_addr):
        return True
    for candidate_function in candidate_functions:
        if _function_has_void_return_evidence_8616(candidate_function):
            return True
    return False


@cython.ccall
def _function_has_void_return_evidence_8616(function: TailValidationValue) -> cython.bint:
    prototype: object
    if function is None:
        return False
    if getattr(function, "returning", None) is False:
        return True
    prototype = getattr(function, "prototype", None)
    # Dynamic angr/codegen compatibility boundary.
    return _is_void_return_type_8616(getattr(prototype, "returnty", None))


@cython.ccall
def _call_effect_fingerprint_8616(
    node: TailValidationValue,
    project: TailValidationValue,
    *,
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue],
    contextual_call_fingerprints: Mapping[cython.longlong, str],
) -> str:
    call_fingerprint: object
    summary: object
    summary = contextual_call_summaries.get(id(node))
    target_addr = _call_summary_target_addr_8616(project, summary)
    call_fingerprint = (
        f"addr:{target_addr:#x}" if isinstance(target_addr, int) else contextual_call_fingerprints.get(id(node))
    )
    if call_fingerprint is None:
        call_name = _call_target_name(node, project)
        if isinstance(call_name, str) and call_name:
            call_fingerprint = f"name:{call_name}"
    return _normalize_helper_call_fingerprint_8616(project, call_fingerprint) or "<unknown-call>"


@cython.ccall
def _expected_helper_call_counts_for_validation_8616(
    root: TailValidationValue,
    project: TailValidationValue,
    summary_inventory: Mapping[int, CallsiteSummary8616] | None = None,
) -> Counter[str]:
    function: object
    callsite_addr: object
    function = _function_for_call_context_8616(root, project)
    if function is None:
        return Counter()
    counts: Counter[str] = Counter()
    for callsite_addr in _function_callsite_addrs_for_validation_8616(function):
        fingerprint = _callsite_expected_fingerprint_8616(
            function,
            project,
            callsite_addr,
            summary_inventory,
        )
        normalized = _normalize_helper_call_fingerprint_8616(project, fingerprint)
        if isinstance(normalized, str) and normalized:
            counts[_canonicalize_helper_call_fingerprint_for_compare_8616(normalized)] += 1
    return counts


@cython.ccall
def _cap_helper_call_fingerprints_to_expected_8616(
    project: TailValidationValue,
    fingerprints: Sequence[str],
    expected_counts: Counter[str],
) -> tuple[str, ...]:
    expected_count: object
    fingerprint: object
    if not expected_counts:
        return tuple(fingerprints)
    observed: Counter[str] = Counter()
    capped: list[str] = []
    for fingerprint in fingerprints:
        normalized = _normalize_helper_call_fingerprint_8616(project, fingerprint)
        key = _canonicalize_helper_call_fingerprint_for_compare_8616(str(normalized or fingerprint))
        expected_count = expected_counts.get(key)
        if expected_count:
            if observed[key] >= expected_count:
                continue
            observed[key] += 1
        capped.append(fingerprint)
    return tuple(capped)


def _helper_call_fingerprints_satisfy_expected_8616(
    project: TailValidationValue,
    fingerprints: Sequence[str],
    expected_counts: Counter[str],
) -> cython.bint:
    fingerprint: object
    if not expected_counts:
        return False
    observed: Counter[str] = Counter()
    for fingerprint in fingerprints:
        normalized = _normalize_helper_call_fingerprint_8616(project, fingerprint)
        key = _canonicalize_helper_call_fingerprint_for_compare_8616(str(normalized or fingerprint))
        observed[key] += 1
    return all(observed.get(key, 0) >= count for key, count in builtins.iter(expected_counts.items()))


def _collapse_mixed_addr_name_addr_duplicates_8616(fingerprints: Sequence[str]) -> tuple[str, ...]:
    previous: object
    fingerprint: object
    by_key: dict[str, str] = {}
    order: list[str] = []
    for fingerprint in fingerprints:
        key = _canonicalize_helper_call_fingerprint_for_compare_8616(str(fingerprint))
        previous = by_key.get(key)
        if previous is None:
            by_key[key] = fingerprint
            order.append(key)
            continue
        if str(previous).startswith("name:addr:") and not str(fingerprint).startswith("name:addr:"):
            by_key[key] = fingerprint
    return tuple(by_key[key] for key in iter(order))


@cython.ccall
def _node_callsite_addr_8616(node: TailValidationValue) -> int | None:
    """Return a callsite address from dynamic angr C AST node metadata."""
    tags: object
    value: object
    key: object
    # Dynamic boundary: angr C AST nodes expose optional tag/address attributes.
    tags = getattr(node, "tags", None)
    if isinstance(tags, dict):
        for key in ("ins_addr", "insn_addr", "stmt_addr", "addr"):
            value = tags.get(key)
            if isinstance(value, int):
                return value
    # Dynamic boundary: not every third-party C AST node has a tags dict.
    value = getattr(node, "addr", None)
    return value if isinstance(value, int) else None


@cython.ccall
def _call_identity_callsite_addr_8616(node: TailValidationValue, summary: TailValidationValue) -> int | None:
    summary_callsite_addr = _call_summary_callsite_addr_8616(summary)
    if isinstance(summary_callsite_addr, int):
        return summary_callsite_addr
    return _node_callsite_addr_8616(node)


@cython.ccall
def _candidate_target_addrs_from_call_8616(project: TailValidationValue, node: TailValidationValue) -> tuple[cython.longlong, ...]:
    """Return candidate target addresses from dynamic angr call node metadata."""
    callee_addr: object
    callee_func: object
    match: object
    addr: object
    target: object
    addrs: list[cython.longlong] = []
    # Dynamic boundary: angr C AST call nodes expose optional callee metadata.
    callee_func = getattr(node, "callee_func", None)
    callee_addr = getattr(callee_func, "addr", None)
    if isinstance(callee_addr, int):
        addrs.append(callee_addr)
    for target in (
        getattr(node, "callee_target", None),
        getattr(callee_func, "name", None),
    ):
        if not isinstance(target, str):
            continue
        resolved_addr = _resolve_call_symbol_addr_8616(project, target)
        if isinstance(resolved_addr, int):
            addrs.append(resolved_addr)
        match = re.search(r"0x([0-9a-fA-F]+)", target)
        if match is None:
            continue
        try:
            addrs.append(int(match.group(1), 16))
        except ValueError:
            continue
    ordered: list[cython.longlong] = []
    for addr in addrs:
        if addr not in ordered:
            ordered.append(addr)
    return tuple(ordered)


@cython.ccall
def _call_node_matches_summary_8616(
    project: TailValidationValue, node: TailValidationValue, summary: TailValidationValue
) -> cython.bint:
    if node is None or summary is None:
        return False
    target_addr = _call_summary_target_addr_8616(project, summary)
    if not isinstance(target_addr, int):
        return False
    if _target_addr_is_stack_probe_helper_8616(project, target_addr) and _call_node_has_nonprobe_target_evidence_8616(
        project, node
    ):
        return False
    return target_addr in {
        _normalized_call_target_addr_8616(project, candidate_addr)
        for candidate_addr in builtins.iter(_candidate_target_addrs_from_call_8616(project, node))
        if isinstance(candidate_addr, int)
    }


@cython.ccall
def _call_node_has_nonprobe_target_evidence_8616(project: TailValidationValue, node: TailValidationValue) -> cython.bint:
    """Return whether a C call node already points at a concrete non-stack-probe target."""
    candidate_addr: object
    for candidate_addr in _candidate_target_addrs_from_call_8616(project, node):
        normalized = _normalized_call_target_addr_8616(project, candidate_addr)
        addr = normalized if isinstance(normalized, int) else candidate_addr
        if not _target_addr_is_stack_probe_helper_8616(project, addr):
            return True
    return False


@cython.ccall
def _index_call_nodes_by_callsite_8616(
    call_nodes: Sequence[CFunctionCall],
) -> tuple[dict[cython.longlong, list[CFunctionCall]], list[CFunctionCall]]:
    """Partition call nodes by exact callsite address evidence."""
    node: object

    nodes_by_callsite: dict[cython.longlong, list[CFunctionCall]] = {}
    remaining_nodes: list[CFunctionCall] = []
    for node in call_nodes:
        callsite_addr = _node_callsite_addr_8616(node)
        if isinstance(callsite_addr, int):
            nodes_by_callsite.setdefault(callsite_addr, []).append(node)
        else:
            remaining_nodes.append(node)
    return nodes_by_callsite, remaining_nodes


@cython.ccall
def _exact_callsite_pairs_8616(
    nodes_by_callsite: dict[int, list[CFunctionCall]],
    callsite_addrs: tuple[int, ...],
) -> tuple[list[tuple[CFunctionCall, cython.longlong]], set[cython.longlong], list[cython.longlong]]:
    """Pair callsites that have direct node evidence; list the rest."""
    matched_nodes: object
    node: object
    callsite_addr: object

    ordered_pairs: list[tuple[CFunctionCall, cython.longlong]] = []
    used_node_ids: set[cython.longlong] = set()
    unmatched_callsites: list[cython.longlong] = []
    for callsite_addr in callsite_addrs:
        matched_nodes = nodes_by_callsite.get(callsite_addr)
        if matched_nodes:
            node = matched_nodes.pop(0)
            ordered_pairs.append((node, callsite_addr))
            used_node_ids.add(id(node))
        else:
            unmatched_callsites.append(callsite_addr)
    return ordered_pairs, used_node_ids, unmatched_callsites


@cython.ccall
def _evidence_call_pairs_8616(
    project: TailValidationValue,
    function: TailValidationValue,
    unmatched_callsites: Sequence[cython.longlong],
    available_nodes: list[CFunctionCall],
    summary_inventory: Mapping[int, CallsiteSummary8616] | None,
    ordered_pairs: list[tuple[CFunctionCall, int]],
) -> None:
    """Pair unmatched callsites to remaining nodes by summary evidence."""
    matched_index: object
    node: object
    summary: object
    callsite_addr: object
    idx: object

    for callsite_addr in unmatched_callsites:
        summary = (
            summary_inventory.get(callsite_addr)
            if summary_inventory is not None
            else summarize_x86_16_callsite(function, callsite_addr)
        )
        matched_index = None
        if summary is not None:
            for idx, node in enumerate(available_nodes):
                if _call_node_matches_summary_8616(project, node, summary):
                    matched_index = idx
                    break
        if matched_index is None:
            continue
        node = available_nodes.pop(matched_index)
        ordered_pairs.append((node, callsite_addr))


def _ordered_contextual_call_pairs_impl_8616(
    root: TailValidationValue,
    project: TailValidationValue,
    summary_inventory: Mapping[int, CallsiteSummary8616] | None,
) -> list[tuple[CFunctionCall, int]]:
    """Build ordered call-node/callsite pairs from direct then summary evidence."""
    function: object

    function = _function_for_call_context_8616(root, project)
    if function is None:
        return []
    callsite_addrs = _boundary_tuple_8616(sorted(getattr(function, "get_call_sites", list)() or ()))
    if not callsite_addrs:
        callsite_addrs = _collect_direct_capstone_callsite_addrs_8616(function)
    call_nodes = list(_iter_observable_call_nodes_for_validation_8616(root))
    if not callsite_addrs or not call_nodes:
        return []

    nodes_by_callsite, remaining_nodes = _index_call_nodes_by_callsite_8616(call_nodes)
    ordered_pairs, used_node_ids, unmatched_callsites = _exact_callsite_pairs_8616(
        nodes_by_callsite, callsite_addrs
    )
    remaining_nodes.extend(
        node for node in iter(call_nodes) if id(node) not in used_node_ids and node not in remaining_nodes
    )
    _evidence_call_pairs_8616(
        project,
        function,
        unmatched_callsites,
        remaining_nodes,
        summary_inventory,
        ordered_pairs,
    )
    return ordered_pairs


@cython.ccall
def _ordered_contextual_call_pairs_8616(
    root: TailValidationValue,
    project: TailValidationValue,
    summary_inventory: Mapping[int, CallsiteSummary8616] | None = None,
) -> list[tuple[CFunctionCall, int]]:
    return _ordered_contextual_call_pairs_impl_8616(root, project, summary_inventory)

@cython.ccall
def _node_boundary_expr_fingerprint_8616(
    node: TailValidationValue,
    project: TailValidationValue,
    contextual_call_fingerprints: Mapping[int, str] | None,
    contextual_call_summaries: Mapping[int, TailValidationValue] | None,
) -> TailValidationValue:
    """Fingerprint expression-kind nodes; return None for non-expression kinds."""

    if isinstance(node, CConstant):
        return ("const", node.value)
    if isinstance(node, CVariable):
        return ("var", _location_fingerprint(node, project))
    if isinstance(node, CTypeCast):
        return (
            "cast",
            _node_boundary_fingerprint(
                node.expr,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            ),
        )
    if isinstance(node, CUnaryOp):
        return (
            "unary",
            node.op,
            _node_boundary_fingerprint(
                node.operand,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            ),
        )
    if isinstance(node, CBinaryOp):
        return (
            "binary",
            node.op,
            _node_boundary_fingerprint(
                node.lhs,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            ),
            _node_boundary_fingerprint(
                node.rhs,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            ),
        )
    if isinstance(node, CFunctionCall):
        return _call_node_boundary_fingerprint_8616(
            node,
            project,
            contextual_call_fingerprints=contextual_call_fingerprints,
            contextual_call_summaries=contextual_call_summaries,
        )
    if isinstance(node, CAssignment):
        return (
            "assign",
            _node_boundary_fingerprint(
                node.lhs,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            ),
            _node_boundary_fingerprint(
                node.rhs,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            ),
        )
    if isinstance(node, CReturn):
        return (
            "return",
            _node_boundary_fingerprint(
                node.retval,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            ),
        )
    return None


def _node_boundary_stmt_fingerprint_8616(
    node: TailValidationValue,
    project: TailValidationValue,
    contextual_call_fingerprints: Mapping[int, str] | None,
    contextual_call_summaries: Mapping[int, TailValidationValue] | None,
) -> TailValidationValue:
    """Fingerprint statement-kind nodes, falling back to generic field tuples."""
    structured_fp: object

    structured_fp = _structured_node_boundary_fingerprint_8616(
        node,
        project,
        contextual_call_fingerprints=contextual_call_fingerprints,
        contextual_call_summaries=contextual_call_summaries,
    )
    if structured_fp is not None:
        return structured_fp
    if isinstance(node, CGoto):
        return goto_target_boundary_identity_8616(node)
    if isinstance(node, CBreak):
        return ("break",)
    if isinstance(node, CContinue):
        return ("continue",)
    if type(node).__name__ == "CStatements":
        return (
            "statements",
            _boundary_tuple_8616(
                _node_boundary_fingerprint(
                    stmt,
                    project,
                    contextual_call_fingerprints,
                    contextual_call_summaries,
                )
                for stmt in iter(getattr(node, "statements", ()) or ())
            ),
        )
    return None


@cython.ccall
def _node_boundary_generic_fields_fingerprint_8616(
    node: TailValidationValue,
    project: TailValidationValue,
) -> TailValidationValue:
    """Fingerprint a node from its generic child-field tuple."""
    attr: object

    fields = []
    for attr in (
        "condition",
        "cond",
        "body",
        "else_node",
        "iftrue",
        "iffalse",
        "lhs",
        "rhs",
        "expr",
        "operand",
        "retval",
    ):
        if hasattr(node, attr):
            fields.append((attr, _node_boundary_fingerprint(getattr(node, attr, None), project)))
    return (type(node).__name__, tuple(fields))


@cython.ccall
def _node_boundary_fingerprint_impl_8616(
    node: TailValidationValue,
    project: TailValidationValue,
    contextual_call_fingerprints: Mapping[int, str] | None,
    contextual_call_summaries: Mapping[int, TailValidationValue] | None,
) -> TailValidationValue:
    """Compute the node boundary fingerprint, dispatching by node kind."""
    condition_fingerprint: object
    contextual_condition_fingerprints: object
    expr_fp: object
    stmt_fp: object

    if node is None:
        return None
    contextual_condition_fingerprints = getattr(
        project, "_inertia_tail_validation_contextual_condition_fingerprints", None
    )
    if isinstance(contextual_condition_fingerprints, Mapping):
        condition_fingerprint = contextual_condition_fingerprints.get(id(node))
        if isinstance(condition_fingerprint, str):
            return ("condition", condition_fingerprint)
    expr_fp = _node_boundary_expr_fingerprint_8616(
        node, project, contextual_call_fingerprints, contextual_call_summaries
    )
    if expr_fp is not None:
        return expr_fp
    stmt_fp = _node_boundary_stmt_fingerprint_8616(
        node, project, contextual_call_fingerprints, contextual_call_summaries
    )
    if stmt_fp is not None:
        return stmt_fp
    return _node_boundary_generic_fields_fingerprint_8616(node, project)


@cython.ccall
def _node_boundary_fingerprint(
    node: TailValidationValue,
    project: TailValidationValue,
    contextual_call_fingerprints: Mapping[int, str] | None = None,
    contextual_call_summaries: Mapping[int, TailValidationValue] | None = None,
) -> TailValidationValue:
    cache: object
    cached: object
    if node is not None:
        # Dynamic angr/codegen compatibility boundary.
        cache = getattr(project, "_inertia_tail_validation_boundary_node_cache_8616", None)
        if isinstance(cache, dict):
            cache_key = (id(node), id(contextual_call_fingerprints), id(contextual_call_summaries))
            cached = cache.get(cache_key)
            if cached is not None:
                return cached

    result = _node_boundary_fingerprint_impl_8616(
        node,
        project,
        contextual_call_fingerprints,
        contextual_call_summaries,
    )
    if node is not None:
        # Dynamic angr/codegen compatibility boundary.
        cache = getattr(project, "_inertia_tail_validation_boundary_node_cache_8616", None)
        if isinstance(cache, dict):
            cache[(id(node), id(contextual_call_fingerprints), id(contextual_call_summaries))] = result
    return result


@cython.ccall
def _condition_node_boundary_fingerprint_8616(
    node: TailValidationValue,
    project: TailValidationValue,
    contextual_call_fingerprints: Mapping[int, str] | None,
    contextual_call_summaries: Mapping[int, TailValidationValue] | None,
) -> TailValidationValue:
    """Fingerprint a control-flow condition through the canonical expression surface."""
    condition_fingerprint: object
    contextual_condition_fingerprints: object
    # Dynamic angr/codegen compatibility boundary.
    contextual_condition_fingerprints = getattr(
        project,
        "_inertia_tail_validation_contextual_condition_fingerprints",
        None,
    )
    if isinstance(contextual_condition_fingerprints, Mapping):
        condition_fingerprint = contextual_condition_fingerprints.get(id(node))
        if isinstance(condition_fingerprint, str):
            return ("condition", condition_fingerprint)
    if isinstance(node, CBinaryOp):
        return ("condition", _expr_fingerprint(node, project))
    return _node_boundary_fingerprint(node, project, contextual_call_fingerprints, contextual_call_summaries)


def _call_node_boundary_fingerprint_8616(
    node: TailValidationValue,
    project: TailValidationValue,
    *,
    contextual_call_fingerprints: Mapping[int, str] | None,
    contextual_call_summaries: Mapping[int, TailValidationValue] | None,
) -> tuple[TailValidationValue, ...]:
    call_fingerprint: object
    summary: object
    if _is_runtime_segment_helper_call_8616(node):
        return ("expr", _expr_fingerprint(node, project))
    call_fingerprint = None
    if isinstance(contextual_call_fingerprints, Mapping):
        call_fingerprint = contextual_call_fingerprints.get(id(node))
    if call_fingerprint is None and isinstance(contextual_call_summaries, Mapping):
        summary = contextual_call_summaries.get(id(node))
        target_addr = _call_summary_target_addr_8616(project, summary)
        if isinstance(target_addr, int):
            call_fingerprint = f"addr:{target_addr:#x}"
    return (
        "call",
        call_fingerprint or _call_target_name(node, project),
        _boundary_tuple_8616(
            _node_boundary_fingerprint(
                arg,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            )
            for arg in iter(getattr(node, "args", ()) or ())
        ),
    )


def _structured_node_boundary_fingerprint_8616(
    node: TailValidationValue,
    project: TailValidationValue,
    *,
    contextual_call_fingerprints: Mapping[int, str] | None,
    contextual_call_summaries: Mapping[int, TailValidationValue] | None,
) -> TailValidationValue:
    def _impl() -> TailValidationValue:
        if isinstance(node, CIfElse):
            return (
                "ifelse",
                _boundary_tuple_8616(
                    (
                        _condition_node_boundary_fingerprint_8616(
                            cond, project, contextual_call_fingerprints, contextual_call_summaries
                        ),
                        _node_boundary_fingerprint(
                            body, project, contextual_call_fingerprints, contextual_call_summaries
                        ),
                    )
                    for cond, body in iter(node.condition_and_nodes or ())
                ),
                _node_boundary_fingerprint(
                    node.else_node, project, contextual_call_fingerprints, contextual_call_summaries
                ),
            )
        if isinstance(node, CIfBreak):
            return (
                "ifbreak",
                _condition_node_boundary_fingerprint_8616(
                    node.condition, project, contextual_call_fingerprints, contextual_call_summaries
                ),
            )
        if isinstance(node, CWhileLoop):
            return (
                "while",
                _condition_node_boundary_fingerprint_8616(
                    node.condition, project, contextual_call_fingerprints, contextual_call_summaries
                ),
                _node_boundary_fingerprint(
                    node.body, project, contextual_call_fingerprints, contextual_call_summaries
                ),
            )
        if isinstance(node, CDoWhileLoop):
            return (
                "dowhile",
                _condition_node_boundary_fingerprint_8616(
                    node.condition, project, contextual_call_fingerprints, contextual_call_summaries
                ),
                _node_boundary_fingerprint(
                    node.body, project, contextual_call_fingerprints, contextual_call_summaries
                ),
            )
        if isinstance(node, CForLoop):
            return (
                "for",
                _node_boundary_fingerprint(
                    node.initializer, project, contextual_call_fingerprints, contextual_call_summaries
                ),
                _condition_node_boundary_fingerprint_8616(
                    node.condition, project, contextual_call_fingerprints, contextual_call_summaries
                ),
                _node_boundary_fingerprint(
                    node.iterator, project, contextual_call_fingerprints, contextual_call_summaries
                ),
                _node_boundary_fingerprint(
                    node.body, project, contextual_call_fingerprints, contextual_call_summaries
                ),
            )
        if isinstance(node, CSwitchCase):
            case_items = _boundary_tuple_8616(
                (
                    _switch_case_fingerprint(case_value, project),
                    _node_boundary_fingerprint(
                        case_body, project, contextual_call_fingerprints, contextual_call_summaries
                    ),
                )
                for case_value, case_body in builtins.iter(sorted(
                    # Dynamic angr/codegen compatibility boundary.
                    _switch_case_items_8616(node.cases),
                    key=lambda item: _switch_case_fingerprint(item[0], project),
                ))
            )
            return (
                "switch",
                _node_boundary_fingerprint(
                    node.switch, project, contextual_call_fingerprints, contextual_call_summaries
                ),
                case_items,
                _node_boundary_fingerprint(
                    node.default, project, contextual_call_fingerprints, contextual_call_summaries
                ),
            )
        return None

    return _impl()


@cython.ccall
def _tail_validation_summary_cache_store(codegen: TailValidationValue) -> dict[str, Any]:
    """Return the per-codegen validation cache and initialize both lookup tables."""
    cache: object
    cache = getattr(codegen, "_inertia_tail_validation_summary_cache", None)
    if not isinstance(cache, dict):
        cache = {}
        codegen._inertia_tail_validation_summary_cache = cache
    stats = cache.setdefault("stats", {"hits": 0, "misses": 0})
    if not isinstance(stats, dict):
        cache["stats"] = {"hits": 0, "misses": 0}
    cache.setdefault("entries", {})
    cache.setdefault("boundary_entries", {})
    return cache


@cython.ccall
def _consume_tail_validation_boundary_context_8616(
    codegen: TailValidationValue,
    *,
    mode: str,
    boundary_fingerprint: str,
    root: TailValidationValue,
) -> _TailValidationBoundaryContext8616 | None:
    """Return matching boundary facts once, then clear them from codegen."""
    context: object
    # Dynamic angr/codegen compatibility boundary.
    context = getattr(codegen, "_inertia_tail_validation_boundary_context_8616", None)
    if not isinstance(context, _TailValidationBoundaryContext8616):
        return None
    with contextlib.suppress(Exception):
        delattr(codegen, "_inertia_tail_validation_boundary_context_8616")
    if operator.ne(context.mode, mode) or operator.ne(context.boundary_fingerprint, boundary_fingerprint) or operator.ne(context.root_id, id(root)):
        return None
    return context


@cython.ccall
def _clone_tail_validation_aggregate_payload(
    value: Mapping[str, TailValidationValue],
) -> dict[str, TailValidationValue]:
    surface: object
    surface = value.get("surface")
    return {
        "summary": dict(value["summary"]),
        "surface": dict(surface) if isinstance(surface, Mapping) else None,
    }


@cython.ccall
def _records_with_uncollected_placeholders(
    records: Sequence[Mapping[str, TailValidationValue]],
    *,
    scanned: cython.longlong,
) -> list[Mapping[str, TailValidationValue]]:
    normalized = [record for record in iter(records) if isinstance(record, Mapping)]
    missing_records = max(0, int(scanned or 0) - len(normalized))
    if missing_records <= 0:
        return normalized
    return normalized + [{} for _ in range(missing_records)]


@cython.ccall
def _tail_validation_validation_cache_store(owner: TailValidationValue) -> MutableMapping[str, TailValidationValue]:
    if owner is None:
        return {}
    if isinstance(owner, MutableMapping):
        cache = owner.setdefault("_x86_16_tail_validation_cache", {})
        if not isinstance(cache, MutableMapping):
            cache = {}
            owner["_x86_16_tail_validation_cache"] = cache
        cache.setdefault("comparisons", {})
        return cast(MutableMapping[str, TailValidationValue], cache)
    return {}


@cython.ccall
def _tail_validation_records_fingerprint(records: Sequence[Mapping[str, TailValidationValue]], *, scanned: cython.longlong) -> str:
    payload = {
        "scanned": int(scanned or 0),
        "records": [
            {
                "cod_file": record.get("cod_file"),
                "proc_name": record.get("proc_name"),
                "proc_kind": record.get("proc_kind"),
                "structuring": record.get("structuring"),
                "postprocess": record.get("postprocess"),
                "tail_validation_uncollected": record.get("tail_validation_uncollected"),
                "exit_kind": record.get("exit_kind"),
                "exit_detail": record.get("exit_detail"),
            }
            for record in iter(records)
        ],
    }
    return build_x86_16_validation_cache_descriptor("tail_validation.aggregate.records", payload).fingerprint


def _tail_validation_changed_observable_fields(entry: Mapping[str, TailValidationValue]) -> tuple[str, ...]:
    def _impl() -> tuple[str, ...]:
        delta: object
        field_delta: object
        value: object
        field_name: object
        key: object
        delta = entry.get("delta")
        changed_fields: list[str] = []
        if isinstance(delta, Mapping):
            for field_name in _TAIL_VALIDATION_OBSERVABLE_FIELDS:
                field_delta = delta.get(field_name)
                if not isinstance(field_delta, Mapping):
                    continue
                added = field_delta.get("added", ()) or ()
                removed = field_delta.get("removed", ()) or ()
                if added or removed:
                    changed_fields.append(field_name)
            if changed_fields:
                return tuple(changed_fields)

        text_parts = []
        for key in ("summary_text", "verdict"):
            value = entry.get(key)
            if isinstance(value, str):
                text_parts.append(value)
        combined = " ".join(text_parts)
        return tuple(field_name for field_name in iter(_TAIL_VALIDATION_OBSERVABLE_FIELDS) if f"{field_name}:" in combined)

    return _impl()


@cython.ccall
def _tail_validation_changed_families(entry: Mapping[str, TailValidationValue]) -> tuple[str, ...]:
    family: object
    field_name: object
    fields = set(_tail_validation_changed_observable_fields(entry))
    families: list[str] = []
    for field_name, family in (
        ("helper_calls", "helper call delta"),
        ("register_writes", "live-out register delta"),
        ("stack_writes", "stack write delta"),
    ):
        if field_name in fields:
            families.append(family)
    if {"global_writes", "segmented_writes"} <= fields:
        families.append("segmented/global write delta")
    else:
        if "global_writes" in fields:
            families.append("global write delta")
        if "segmented_writes" in fields:
            families.append("segmented write delta")
    if "returns" in fields:
        families.append("return delta")
    if "conditions" in fields or "control_flow_effects" in fields:
        families.append("control-flow/guard delta")
    if not families:
        families.append("unclassified observable delta")
    return tuple(families)

def _tail_validation_changed_family_summary(
    changed_functions: Sequence[Mapping[str, TailValidationValue]],
) -> list[dict[str, TailValidationValue]]:
    def _impl() -> list[dict[str, TailValidationValue]]:
        families: object
        stage: object
        family: object
        item: object
        row: object
        rows: dict[str, dict[str, TailValidationValue]] = {}
        for item in changed_functions:
            if not isinstance(item, Mapping):
                continue
            stage = item.get("stage")
            function_key = (item.get("cod_file"), item.get("proc_name"), item.get("proc_kind"))
            function_label = {
                "cod_file": item.get("cod_file"),
                "proc_name": item.get("proc_name"),
                "proc_kind": item.get("proc_kind"),
            }
            families = item.get("families")
            if not isinstance(families, Sequence) or isinstance(families, (str, bytes)):
                families = ("unclassified observable delta",)
            for family in families:
                if not isinstance(family, str) or not family:
                    continue
                row = rows.setdefault(
                    family,
                    {
                        "family": family,
                        "count": 0,
                        "stages": set(),
                        "functions": set(),
                        "examples": [],
                    },
                )
                row["count"] += 1
                if isinstance(stage, str) and stage:
                    row["stages"].add(stage)
                row["functions"].add(function_key)
                if len(row["examples"]) < 5 and function_label not in row["examples"]:
                    row["examples"].append(function_label)

        summarized = []
        for row in rows.values():
            summarized.append(
                {
                    "family": row["family"],
                    "count": row["count"],
                    "function_count": len(row["functions"]),
                    "stages": tuple(sorted(row["stages"])),
                    "examples": tuple(row["examples"]),
                }
            )
        return sorted(summarized, key=lambda item: (-int(item["count"]), item["family"]))

    return _impl()


@cython.ccall
def _tail_validation_sort_value(value: TailValidationValue) -> str:
    return value if isinstance(value, str) else ""


@cython.ccall
def _tail_validation_function_sort_key(item: Mapping[str, TailValidationValue]) -> tuple[str, str, str, str]:
    return (
        "" if isinstance(item.get("cod_file"), str) else "~",
        _tail_validation_sort_value(item.get("cod_file")),
        _tail_validation_sort_value(item.get("proc_name")),
        _tail_validation_sort_value(item.get("proc_kind")),
    )


@cython.ccall
def _tail_validation_stage_status(entry: TailValidationValue) -> str:
    """Normalize one stage entry into its honest per-stage status string.

    Conditional and refused entry-premise evidence keep their explicit
    statuses — they are never unconditional ``passed`` and never collapse to
    ``uncollected``. A retained premise receipt cannot certify unconditional
    stability even beside a forged ``stable``/``passed`` status.
    """
    premise: object
    status: object
    if not isinstance(entry, Mapping):
        return "uncollected"
    status = entry.get("status")
    premise = entry.get("entry_premise")
    if operator.eq(status, EntryPremiseStatus8616.REFUSED):
        return EntryPremiseStatus8616.REFUSED.value
    if bool(entry.get("changed", False)):
        return "changed"
    if isinstance(status, str) and status:
        normalized: object = status.lower()
        if normalized in {
            EntryPremiseStatus8616.CONDITIONAL,
            EntryPremiseStatus8616.REFUSED,
        }:
            return normalized
        if normalized in {"stable", "passed"}:
            return (
                EntryPremiseStatus8616.CONDITIONAL.value
                if premise is not None
                else "passed"
            )
        return {
            "changed": "changed", "failed": "changed",
            "unknown": "unknown", "uncollected": "uncollected",
        }.get(normalized, "uncollected")
    if premise is not None:
        return EntryPremiseStatus8616.CONDITIONAL.value
    if "changed" not in entry:
        return "unknown"
    return "changed" if bool(entry.get("changed", False)) else "passed"


@cython.ccall
def _tail_validation_record_proc_name(record: Mapping[str, TailValidationValue]) -> TailValidationValue:
    proc_name: object
    proc_name = record.get("proc_name")
    if proc_name:
        return proc_name
    return record.get("function_name")


def _tail_validation_function_accounting(
    records: Sequence[Mapping[str, TailValidationValue]],
) -> dict[str, TailValidationValue]:
    """Aggregate per-function status; refused and conditional never pass."""

    def _impl() -> dict[str, TailValidationValue]:
        record: object
        rows: list[dict[str, TailValidationValue]] = []
        status_counts: Counter[str] = Counter()
        for record in records:
            proc_name = _tail_validation_record_proc_name(record)
            stage_statuses = {
                stage: _tail_validation_stage_status(record.get(stage)) for stage in iter(("structuring", "postprocess"))
            }
            if "changed" in stage_statuses.values():
                status = "changed"
            elif EntryPremiseStatus8616.REFUSED in stage_statuses.values():
                status = EntryPremiseStatus8616.REFUSED.value
            elif "unknown" in stage_statuses.values():
                status = "unknown"
            elif "uncollected" in stage_statuses.values():
                status = "uncollected"
            elif EntryPremiseStatus8616.CONDITIONAL in stage_statuses.values():
                status = EntryPremiseStatus8616.CONDITIONAL.value
            else:
                status = "passed"
            status_counts[status] += 1
            rows.append(
                {
                    "cod_file": record.get("cod_file"),
                    "proc_name": proc_name,
                    "proc_kind": record.get("proc_kind"),
                    "status": status,
                    "stage_statuses": dict(sorted(stage_statuses.items())),
                    "exit_kind": record.get("exit_kind"),
                    "exit_detail": record.get("exit_detail"),
                    "tail_validation_uncollected": bool(record.get("tail_validation_uncollected", False)),
                }
            )
        rows.sort(key=_tail_validation_function_sort_key)
        return {
            "function_status_counts": dict(sorted(status_counts.items())),
            "function_statuses": rows,
            "passed_functions": [row for row in iter(rows) if row["status"] == "passed"],
            "changed_functions": [row for row in iter(rows) if row["status"] == "changed"],
            "conditional_functions": [
                row for row in iter(rows) if operator.eq(row["status"], EntryPremiseStatus8616.CONDITIONAL)
            ],
            "refused_functions": [
                row for row in iter(rows) if operator.eq(row["status"], EntryPremiseStatus8616.REFUSED)
            ],
            "unknown_functions": [row for row in iter(rows) if row["status"] == "unknown"],
            "uncollected_functions": [row for row in iter(rows) if row["status"] == "uncollected"],
        }

    return _impl()


@cython.ccall
def _tail_validation_stage_bucket_8616(entry: TailValidationValue) -> str:
    """Classify one stage entry into its honest summary counter bucket.

    Conditional and refused premise evidence keep explicit buckets even when a
    forged projection dropped the ``changed`` flag; only premise-free stable
    entries count as stable coverage.
    """
    if not isinstance(entry, Mapping):
        return "missing"
    stage_status = _tail_validation_stage_status(entry)
    if "changed" not in entry:
        if stage_status in (EntryPremiseStatus8616.REFUSED, EntryPremiseStatus8616.CONDITIONAL):
            return stage_status
        return "unknown"
    if stage_status in (EntryPremiseStatus8616.REFUSED, EntryPremiseStatus8616.CONDITIONAL):
        return stage_status
    if stage_status == "passed":
        return "stable"
    return "changed" if stage_status == "changed" else "unknown"


def _tail_validation_stage_summary(
    records: Sequence[Mapping[str, TailValidationValue]], stage: str
) -> dict[str, TailValidationValue]:
    """Summarize one stage; conditional/refused evidence never counts stable."""

    def _impl() -> dict[str, TailValidationValue]:
        entry: object
        mode: object
        verdict: object
        record: object
        stable_count = 0
        changed_count = 0
        conditional_count = 0
        refused_count = 0
        unknown_count = 0
        missing_count = 0
        mode_counter: Counter[str] = Counter()
        verdict_counter: Counter[str] = Counter()
        changed_functions: list[dict[str, TailValidationValue]] = []

        for record in records:
            entry = record.get(stage)
            if not isinstance(entry, Mapping):
                missing_count += 1
                continue
            bucket = _tail_validation_stage_bucket_8616(entry)
            if bucket == "unknown":
                unknown_count += 1
                continue
            if operator.eq(bucket, EntryPremiseStatus8616.CONDITIONAL):
                conditional_count += 1
                continue
            if operator.eq(bucket, EntryPremiseStatus8616.REFUSED):
                refused_count += 1
                continue
            changed = bucket == "changed"
            mode = entry.get("mode")
            verdict = entry.get("verdict")
            if isinstance(mode, str) and mode:
                mode_counter[mode] += 1
            if changed:
                changed_count += 1
                if isinstance(verdict, str) and verdict:
                    verdict_counter[verdict] += 1
                families = _tail_validation_changed_families(entry)
                changed_functions.append(
                    {
                        "cod_file": record.get("cod_file"),
                        "proc_name": _tail_validation_record_proc_name(record),
                        "proc_kind": record.get("proc_kind"),
                        "stage": stage,
                        "verdict": verdict,
                        "families": families,
                    }
                )
            else:
                stable_count += 1

        changed_functions.sort(
            key=lambda item: (
                "" if isinstance(item.get("cod_file"), str) else "~",
                item.get("cod_file"),
                item.get("proc_name"),
                item.get("proc_kind"),
            )
        )
        top_verdicts = [
            {"verdict": verdict, "count": count}
            for verdict, count in builtins.iter(sorted(verdict_counter.items(), key=lambda item: (-item[1], item[0])))
        ]
        return {
            "stable_count": stable_count,
            "changed_count": changed_count,
            "conditional_count": conditional_count,
            "refused_count": refused_count,
            "unknown_count": unknown_count,
            "missing_count": missing_count,
            "coverage_count": stable_count + changed_count + unknown_count,
            "mode_counts": dict(sorted(mode_counter.items())),
            "top_verdicts": top_verdicts,
            "changed_functions": changed_functions,
            "changed_families": _tail_validation_changed_family_summary(changed_functions),
        }

    return _impl()


def _switch_case_fingerprint(case_value: TailValidationValue, project: TailValidationValue) -> str:
    if isinstance(case_value, int):
        return f"const:{case_value}"
    if isinstance(case_value, (tuple, list)):
        return "[" + ",".join(_switch_case_fingerprint(item, project) for item in iter(case_value)) + "]"
    return str(_expr_fingerprint(case_value, project))


def _switch_case_items_8616(cases: TailValidationValue) -> tuple[tuple[TailValidationValue, TailValidationValue], ...]:
    if isinstance(cases, dict):
        return tuple(cases.items())
    if isinstance(cases, (list, tuple)):
        return tuple(
            (case_value, case_body)
            for item in iter(cases)
            if isinstance(item, (list, tuple)) and len(item) == 2
            for case_value, case_body in iter((item,))
        )
    return ()


def _boundary_cache_generation_8616(
    project: TailValidationValue, codegen: TailValidationValue, fingerprint: object,
) -> TailValidationSummaryInputGeneration8616 | None:
    """Defer expensive source snapshots until the same boundary recurs.

    The previous fingerprint is only a cost hint. An absent generation
    disables both cache lookup and insertion, leaving every validator active.
    Repeated boundaries still snapshot the full current evidence each time.
    """
    try:
        artifact = codegen._inertia_segment_state_artifact
    except AttributeError:
        artifact = None
    if isinstance(artifact, SegmentStateArtifact) and artifact.source_artifact is not None:
        cache = _tail_validation_summary_cache_store(codegen)
        if cache.get("last_collected_boundary") != fingerprint:
            return None
    return tail_validation_summary_input_generation_8616(project, codegen)


def _record_boundary_timing_8616(stage: str, *, started_at: float | None = None) -> None:
    """Write opt-in wall times without consulting the clock when tracing is off."""
    path = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
    if path:
        with open(path, "a") as trace:
            wall = time.perf_counter()
            elapsed = "" if started_at is None else f" elapsed={time.perf_counter() - started_at:.2f}"
            trace.write(f"[pass] FP {stage} wall={wall:.2f}{elapsed}\n")


@cython.ccall
def fingerprint_x86_16_tail_validation_boundary(
    project: TailValidationValue, codegen: TailValidationValue, *, mode: str = "live_out"
) -> str:
    """Fingerprint the structured-codegen boundary used for validation caching."""
    func_addr: object
    previous_active_codegen: object
    previous_condition_fingerprints: object
    previous_node_cache: object
    previous_snapshot_expr_cache: object
    if mode not in _TAIL_VALIDATION_MODES:
        raise ValueError(f"Unsupported x86-16 tail validation mode: {mode}")
    # C codegen mutates AST nodes in place between validation boundaries. The
    # expression fingerprint cache is keyed by object identity, so a boundary
    # fingerprint must start from a clean cache just like summary collection.
    _clear_tail_validation_expr_fingerprint_cache_8616(project)
    with contextlib.suppress(Exception):
        codegen._inertia_jcc_register_exprs_by_ins_addr_8616 = None
    root = _codegen_root(codegen)
    _fp_elapsed_total = time.perf_counter()
    _record_boundary_timing_8616("start")
    previous_active_codegen = getattr(project, "_inertia_tail_validation_active_codegen", None)
    project._inertia_tail_validation_active_codegen = codegen
    # Dynamic angr/codegen compatibility boundary.
    func_addr = getattr(getattr(codegen, "cfunc", None), "addr", None)
    summary_inventory = callsite_summary_inventory_8616(codegen) or None
    with span("x86_16.tail_validation.boundary.contextual_calls", function=func_addr):
        contextual_call_fingerprints = build_x86_16_contextual_call_fingerprints(
            root,
            project,
            summary_inventory=summary_inventory,
        )
    _record_boundary_timing_8616("ctx-calls")
    with span("x86_16.tail_validation.boundary.call_summaries", function=func_addr):
        contextual_call_summaries = _build_contextual_call_summary_map(
            root,
            project,
            summary_inventory,
        )
    _record_boundary_timing_8616("ctx-summaries")
    with span("x86_16.tail_validation.boundary.contextual_conditions", function=func_addr):
        contextual_condition_fingerprints = build_x86_16_contextual_condition_fingerprints(root, project)
    _record_boundary_timing_8616("ctx-conditions")
    previous_condition_fingerprints = getattr(
        project,
        "_inertia_tail_validation_contextual_condition_fingerprints",
        None,
    )
    # Dynamic angr/codegen compatibility boundary.
    previous_node_cache = getattr(project, "_inertia_tail_validation_boundary_node_cache_8616", None)
    # Dynamic angr/codegen compatibility boundary.
    previous_snapshot_expr_cache = getattr(
        project,
        "_inertia_tail_validation_snapshot_expr_cache_enabled_8616",
        None,
    )
    project._inertia_tail_validation_contextual_condition_fingerprints = contextual_condition_fingerprints
    project._inertia_tail_validation_boundary_node_cache_8616 = {}
    project._inertia_tail_validation_snapshot_expr_cache_enabled_8616 = True
    try:
        with span("x86_16.tail_validation.boundary.root_fingerprint", function=func_addr):
            root_fingerprint = _node_boundary_fingerprint(
                root,
                project,
                contextual_call_fingerprints,
                contextual_call_summaries,
            )
        _record_boundary_timing_8616("root-fp")
        payload = {
            # Dynamic angr/codegen compatibility boundary.
            "arch": getattr(getattr(project, "arch", None), "name", None),
            "mode": mode,
            "fingerprint_version": TAIL_VALIDATION_FINGERPRINT_VERSION,
            "root": root_fingerprint,
            "entry_premise": entry_premise_cache_identity_8616(codegen),
        }
        descriptor = build_x86_16_validation_cache_descriptor("tail_validation.boundary", payload)
        _record_boundary_timing_8616("descriptor")
        codegen._inertia_tail_validation_boundary_context_8616 = _TailValidationBoundaryContext8616(
            mode=mode,
            root_id=id(root),
            boundary_fingerprint=descriptor.fingerprint,
            summary_input_generation=_boundary_cache_generation_8616(
                project, codegen, descriptor.fingerprint,
            ),
            contextual_call_fingerprints=contextual_call_fingerprints,
            contextual_call_summaries=contextual_call_summaries,
            contextual_condition_fingerprints=contextual_condition_fingerprints,
        )
        _record_boundary_timing_8616("end", started_at=_fp_elapsed_total)
    finally:
        if previous_condition_fingerprints is None:
            with contextlib.suppress(Exception):
                delattr(project, "_inertia_tail_validation_contextual_condition_fingerprints")
        else:
            project._inertia_tail_validation_contextual_condition_fingerprints = previous_condition_fingerprints
        if previous_node_cache is None:
            with contextlib.suppress(Exception):
                delattr(project, "_inertia_tail_validation_boundary_node_cache_8616")
        else:
            project._inertia_tail_validation_boundary_node_cache_8616 = previous_node_cache
        if previous_snapshot_expr_cache is None:
            with contextlib.suppress(Exception):
                delattr(project, "_inertia_tail_validation_snapshot_expr_cache_enabled_8616")
        else:
            project._inertia_tail_validation_snapshot_expr_cache_enabled_8616 = previous_snapshot_expr_cache
        if previous_active_codegen is None:
            with contextlib.suppress(Exception):
                delattr(project, "_inertia_tail_validation_active_codegen")
        else:
            project._inertia_tail_validation_active_codegen = previous_active_codegen
    with span("x86_16.tail_validation.boundary.descriptor", function=func_addr):
        return descriptor.fingerprint


@cython.ccall
def accepted_tail_stage_status_8616(validation: Mapping[str, TailValidationValue]) -> object:
    """Return the status of one accepted stage comparison.

    A comparison that retains an entry premise proves equality only under that
    premise and stays ``conditional``; only a premise-free comparison is
    ``stable``. Stage owners derive an accepted status from here so every
    published projection of a stage agrees with its receipt.
    """
    if valid_entry_premise_projection_8616(validation.get("entry_premise")):
        return EntryPremiseStatus8616.CONDITIONAL.value
    return "stable"


@cython.ccall
def _transport_entry_premise_8616(
    source: Mapping[str, TailValidationValue], target: dict[str, TailValidationValue],
) -> None:
    """Retain conditional identity; damaged or dropped receipts cannot become stable."""
    premise: object
    premise = source.get("entry_premise")
    if premise is None and operator.ne(source.get("status"), EntryPremiseStatus8616.CONDITIONAL):
        return
    if not valid_entry_premise_projection_8616(premise):
        target["status"] = EntryPremiseStatus8616.REFUSED.value
        target["changed"] = True
        target["premise_failure"] = "entry_premise_missing_or_invalid"
        return
    target["entry_premise"] = json.loads(json.dumps(premise))
    if target["status"] in {"stable", "passed"}:
        target["status"] = accepted_tail_stage_status_8616(source)


@cython.ccall
def _transport_machine_read_count_8616(
    source: Mapping[str, TailValidationValue], target: dict[str, TailValidationValue],
) -> None:
    """Retain a positive validated machine-read count; anything else carries no evidence."""
    machine_read_count = source.get(_MACHINE_READ_COUNT_FIELD_8616)
    if type(machine_read_count) is int and machine_read_count > 0:
        target[_MACHINE_READ_COUNT_FIELD_8616] = machine_read_count


@cython.ccall
def _tail_validation_stage_snapshot_entry_8616(
    stage: str,
    entry: Mapping[str, TailValidationValue],
) -> dict[str, TailValidationValue]:
    """Build one persisted stage snapshot from its stored entry."""
    delta: object
    status: object

    status = entry.get("status")
    if not (isinstance(status, str) and status):
        if "changed" in entry:
            status = "changed" if bool(entry.get("changed", False)) else "stable"
        else:
            # No "changed" field and no explicit status means the entry
            # was persisted without classification metadata and should be
            # treated as unknown rather than silently forcing uncollected.
            status = "unknown"
    changed_value = bool(entry.get("changed", False))
    if not isinstance(entry.get("changed"), bool) and "changed" not in entry:
        changed_value = False
    stage_entry: dict[str, TailValidationValue] = {
        "changed": changed_value,
        "status": status,
        "mode": entry.get("mode"),
        "verdict": entry.get("verdict"),
        "summary_text": entry.get("summary_text"),
    }
    _transport_entry_premise_8616(entry, stage_entry)
    _transport_machine_read_count_8616(entry, stage_entry)
    delta = entry.get("delta")
    if isinstance(delta, Mapping):
        stage_entry["delta"] = dict(delta)
    semantic_failures = normalize_tail_semantic_failures_8616(entry.get("semantic_failures"))
    if semantic_failures:
        stage_entry["semantic_failures"] = semantic_failures
    return stage_entry


def extract_x86_16_tail_validation_snapshot(
    function_info: Mapping[str, TailValidationValue] | None,
) -> dict[str, TailValidationValue]:
    """Extract persisted structuring/postprocess validation stage snapshots."""

    def _impl() -> dict[str, TailValidationValue]:
        entry: object
        validation_info: object
        stage: object
        stages: dict[str, TailValidationValue] = {}
        if not isinstance(function_info, Mapping):
            return stages
        validation_info = function_info.get("x86_16_tail_validation")
        if not isinstance(validation_info, Mapping):
            return stages
        for stage in ("structuring", "postprocess"):
            entry = validation_info.get(stage)
            if not isinstance(entry, Mapping):
                continue
            stages[stage] = _tail_validation_stage_snapshot_entry_8616(stage, entry)
        return stages

    return _impl()


@cython.ccall
def x86_16_tail_validation_result_passed(validation: Mapping[str, TailValidationValue] | None) -> cython.bint:
    """Accept a stable stage only when no semantic failure evidence remains."""
    status: object
    if not isinstance(validation, Mapping):
        return False
    if validation.get("semantic_failures") or validation.get("entry_premise") is not None:
        return False
    status = validation.get("status")
    if isinstance(status, str) and status:
        return status.lower() in {"stable", "passed"}
    if "changed" in validation:
        return not bool(validation.get("changed", False))
    return False


@cython.ccall
def x86_16_tail_validation_result_preserves_behavior(
    validation: Mapping[str, TailValidationValue] | None,
) -> cython.bint:
    """Accept local equality under retained premises, without final acceptance.

    The tail collector authenticates the live scope before comparison. This
    consumer only checks its result and receipt integrity; serialized receipts
    cannot create proof authority. Final acceptance still uses result_passed.
    """
    if not isinstance(validation, Mapping):
        return False
    if validation.get("semantic_failures") or validation.get("premise_failure"):
        return False
    if validation.get("changed") is True:
        return False
    if x86_16_tail_validation_result_passed(validation):
        return True
    return (
        operator.eq(validation.get("status"), EntryPremiseStatus8616.CONDITIONAL)
        and validation.get("changed") is False
        and valid_entry_premise_projection_8616(validation.get("entry_premise"))
    )


def x86_16_tail_validation_snapshot_passed(
    snapshot: Mapping[str, TailValidationValue] | None,
    *,
    expected_stages: Sequence[str] = ("structuring", "postprocess"),
) -> cython.bint:
    """Accept expected stages only without retained semantic failure evidence."""

    def _impl() -> cython.bint:
        entry: object
        status: object
        stage: object
        if not isinstance(snapshot, Mapping):
            return False
        required_stages = tuple(stage for stage in iter(expected_stages) if isinstance(stage, str) and stage)
        if not required_stages:
            return False
        for stage in required_stages:
            entry = snapshot.get(stage)
            if not isinstance(entry, Mapping):
                return False
            if entry.get("semantic_failures") or entry.get("entry_premise") is not None:
                return False
            status = entry.get("status")
            if isinstance(status, str) and status:
                if status != "stable":
                    return False
                continue
            if bool(entry.get("changed", False)):
                return False
        return True

    return _impl()


@cython.ccall
def persist_x86_16_tail_validation_snapshot(
    *,
    function_info: MutableMapping[str, TailValidationValue] | None,
    codegen: TailValidationValue,
    stage: str,
    validation: Mapping[str, TailValidationValue],
) -> dict[str, TailValidationValue]:
    """Persist one validation stage snapshot onto function info and codegen."""
    delta: object
    snapshot: object
    status: object
    status = validation.get("status")
    if not isinstance(status, str) or not status:
        status = "changed" if bool(validation.get("changed", False)) else "stable"
    snapshot_entry = {
        "changed": bool(validation.get("changed", False)),
        "status": status,
        "mode": validation.get("mode"),
        "verdict": validation.get("verdict"),
        "summary_text": validation.get("summary_text"),
    }
    _transport_entry_premise_8616(validation, snapshot_entry)
    _transport_machine_read_count_8616(validation, snapshot_entry)
    delta = validation.get("delta")
    if isinstance(delta, Mapping):
        snapshot_entry["delta"] = dict(delta)
    semantic_failures = normalize_tail_semantic_failures_8616(validation.get("semantic_failures"))
    if semantic_failures:
        snapshot_entry["semantic_failures"] = semantic_failures
    if isinstance(function_info, MutableMapping):
        validation_info = function_info.setdefault("x86_16_tail_validation", {})
        if isinstance(validation_info, MutableMapping):
            validation_info[stage] = dict(snapshot_entry)
    if codegen is not None:
        snapshot = getattr(codegen, "_inertia_tail_validation_snapshot", None)
        if not isinstance(snapshot, dict):
            snapshot = {}
            codegen._inertia_tail_validation_snapshot = snapshot
        snapshot[stage] = snapshot_entry
    return snapshot_entry


@cython.ccall
def _surface_stage_summaries_8616(summary: Mapping[str, TailValidationValue]) -> dict[str, Mapping[str, TailValidationValue]]:
    """Return the per-stage summary mappings."""

    structuring = dict(summary.get("structuring", {}) or {})
    postprocess = dict(summary.get("postprocess", {}) or {})
    return {"structuring": structuring, "postprocess": postprocess}


@cython.ccall
def _surface_stage_rows_8616(surface: Mapping[str, TailValidationValue]) -> dict[str, Mapping[str, TailValidationValue]]:
    """Index the surface stage rows by stage name."""
    stage_name: object
    row: object

    rows: dict[str, Mapping[str, TailValidationValue]] = {}
    for row in surface.get("stage_rows", ()) or ():
        if not isinstance(row, Mapping):
            continue
        stage_name = row.get("stage")
        if isinstance(stage_name, str):
            rows[stage_name] = row
    return rows


def _surface_summary_total_8616(stage_summaries: dict[str, Mapping[str, TailValidationValue]], key: str) -> cython.longlong:
    """Sum one counter across per-stage summaries."""

    return sum(int(stage.get(key, 0) or 0) for stage in builtins.iter(stage_summaries.values()))


@cython.ccall
def _surface_scalar_checks_8616(
    summary: Mapping[str, TailValidationValue],
    stage_summaries: dict[str, Mapping[str, TailValidationValue]],
) -> tuple[tuple[str, cython.longlong], ...]:
    """Return the scalar surface-vs-summary consistency expectations."""

    return (
        ("changed_stage_total", _surface_summary_total_8616(stage_summaries, "changed_count")),
        ("conditional_stage_total", _surface_summary_total_8616(stage_summaries, "conditional_count")),
        ("refused_stage_total", _surface_summary_total_8616(stage_summaries, "refused_count")),
        ("missing_stage_total", _surface_summary_total_8616(stage_summaries, "missing_count")),
        ("unknown_stage_total", _surface_summary_total_8616(stage_summaries, "unknown_count")),
        ("coverage_count", _surface_summary_total_8616(stage_summaries, "coverage_count")),
        ("changed_function_count", int(summary.get("changed_function_count", 0) or 0)),
        ("passed_function_count", int(summary.get("passed_function_count", 0) or 0)),
        ("conditional_function_count", int(summary.get("conditional_function_count", 0) or 0)),
        ("refused_function_count", int(summary.get("refused_function_count", 0) or 0)),
        ("unknown_function_count", int(summary.get("unknown_function_count", 0) or 0)),
        ("uncollected_function_count", int(summary.get("uncollected_function_count", 0) or 0)),
    )


@cython.ccall
def _record_surface_scalar_issues_8616(
    issues: list[str],
    surface: Mapping[str, TailValidationValue],
    checks: Sequence[tuple[str, cython.longlong]],
) -> None:
    """Append issues for scalar counters that disagree with the summary."""
    expected: object
    key: object

    for key, expected in checks:
        actual = int(surface.get(key, 0) or 0)
        if actual != expected:
            issues.append(f"{key}: surface={actual} summary={expected}")


@cython.ccall
def _record_surface_stage_row_issues_8616(
    issues: list[str],
    stage_summaries: dict[str, Mapping[str, TailValidationValue]],
    stage_rows: dict[str, Mapping[str, TailValidationValue]],
) -> None:
    """Append issues for per-stage rows that disagree with the summary."""
    row: object
    key: object
    stage_name: object
    stage_summary: object

    for stage_name, stage_summary in stage_summaries.items():
        row = stage_rows.get(stage_name)
        if not isinstance(row, Mapping):
            issues.append(f"{stage_name}: missing stage row")
            continue
        for key in ("changed_count", "stable_count", "conditional_count", "refused_count", "unknown_count", "missing_count", "coverage_count"):
            actual = int(row.get(key, 0) or 0)
            expected = int(stage_summary.get(key, 0) or 0)
            if actual != expected:
                issues.append(f"{stage_name}.{key}: surface={actual} summary={expected}")


@cython.ccall
def check_x86_16_tail_validation_surface_consistency(
    summary: Mapping[str, TailValidationValue],
    surface: Mapping[str, TailValidationValue],
    *,
    scanned: cython.longlong,
) -> tuple[str, ...]:
    """Return consistency issues between aggregate summary and UI surface."""

    issues: list[str] = []
    scanned_count = max(int(scanned or 0), 0)
    stage_summaries = _surface_stage_summaries_8616(summary)
    stage_rows = _surface_stage_rows_8616(surface)
    _record_surface_scalar_issues_8616(issues, surface, _surface_scalar_checks_8616(summary, stage_summaries))
    if operator.ne(dict(surface.get("function_status_counts", {}) or {}), dict(summary.get("function_status_counts", {}) or {})):
        issues.append("function_status_counts mismatch")
    if operator.ne(len(surface.get("function_statuses", ()) or ()), scanned_count):
        issues.append(
            f"function_statuses: surface={len(surface.get('function_statuses', ()) or ())} scanned={scanned_count}"
        )
    _record_surface_stage_row_issues_8616(issues, stage_summaries, stage_rows)
    return tuple(issues)

def build_x86_16_tail_validation_surface(
    summary: Mapping[str, TailValidationValue], *, scanned: cython.longlong
) -> dict[str, TailValidationValue]:
    """Build a human-facing aggregate tail-validation surface."""

    def _impl() -> dict[str, TailValidationValue]:
        count: object
        stage: object
        verdict: object
        item: object
        row: object
        scanned_count = max(int(scanned or 0), 0)
        severity = str(summary.get("severity", "uncollected"))
        changed_function_count = int(summary.get("changed_function_count", 0) or 0)
        structuring = dict(summary.get("structuring", {}) or {})
        postprocess = dict(summary.get("postprocess", {}) or {})
        changed_functions = _boundary_list_8616(summary.get("changed_functions", []) or [])
        function_status_counts = dict(summary.get("function_status_counts", {}) or {})
        function_statuses = _boundary_list_8616(summary.get("function_statuses", []) or [])
        uncollected_functions = _boundary_list_8616(summary.get("uncollected_functions", []) or [])
        unknown_functions = _boundary_list_8616(summary.get("unknown_functions", []) or [])
        conditional_functions = _boundary_list_8616(summary.get("conditional_functions", []) or [])
        refused_functions = _boundary_list_8616(summary.get("refused_functions", []) or [])
        stage_rows, total_changed, total_missing, total_unknown, total_coverage = (
            _build_tail_validation_stage_rows_8616(
                scanned_count=scanned_count,
                structuring=structuring,
                postprocess=postprocess,
            )
        )

        stage_hotspots = [
            {
                "stage": row["stage"],
                "changed_count": row["changed_count"],
                "changed_rate": row["changed_rate"],
                "top_verdicts": row["top_verdicts"],
            }
            for row in builtins.iter(sorted(stage_rows, key=lambda item: (-item["changed_count"], item["stage"])))
            if row["changed_count"] > 0
        ]
        top_changed_verdicts = []
        verdict_counter: Counter[str] = Counter()
        for row in stage_rows:
            for item in row["top_verdicts"]:
                verdict = item.get("verdict")
                count = item.get("count")
                if isinstance(verdict, str) and verdict and isinstance(count, int):
                    verdict_counter[verdict] += count
        top_changed_verdicts = [
            {"verdict": verdict, "count": count}
            for verdict, count in builtins.iter(sorted(verdict_counter.items(), key=lambda item: (-item[1], item[0])))
        ]
        changed_function_rows: dict[
            tuple[TailValidationValue, TailValidationValue, TailValidationValue], dict[str, TailValidationValue]
        ] = {}
        for item in changed_functions:
            if not isinstance(item, Mapping):
                continue
            key = (
                item.get("cod_file"),
                item.get("proc_name"),
                item.get("proc_kind"),
            )
            row = changed_function_rows.setdefault(
                key,
                {
                    "cod_file": item.get("cod_file"),
                    "proc_name": item.get("proc_name"),
                    "proc_kind": item.get("proc_kind"),
                    "stages": [],
                    "verdicts": [],
                    "changed_stage_count": 0,
                },
            )
            stage = item.get("stage")
            verdict = item.get("verdict")
            if isinstance(stage, str) and stage and stage not in row["stages"]:
                row["stages"].append(stage)
            if isinstance(verdict, str) and verdict and verdict not in row["verdicts"]:
                row["verdicts"].append(verdict)
            row["changed_stage_count"] = len(row["stages"])
        top_changed_functions = sorted(
            (
                {
                    **row,
                    "stages": tuple(sorted(row["stages"])),
                    "verdicts": tuple(row["verdicts"]),
                }
                for row in builtins.iter(changed_function_rows.values())
            ),
            key=lambda item: (
                -int(item.get("changed_stage_count", 0) or 0),
                "" if isinstance(item.get("cod_file"), str) else "~",
                item.get("cod_file"),
                item.get("proc_name"),
                item.get("proc_kind"),
            ),
        )
        changed_families = _tail_validation_changed_family_summary(changed_functions)
        top_uncollected_functions = sorted(
            (dict(item) for item in iter(uncollected_functions) if isinstance(item, Mapping)),
            key=_tail_validation_function_sort_key,
        )
        top_unknown_functions = sorted(
            (dict(item) for item in iter(unknown_functions) if isinstance(item, Mapping)),
            key=_tail_validation_function_sort_key,
        )
        top_conditional_functions = sorted(
            (dict(item) for item in iter(conditional_functions) if isinstance(item, Mapping)),
            key=_tail_validation_function_sort_key,
        )
        top_refused_functions = sorted(
            (dict(item) for item in iter(refused_functions) if isinstance(item, Mapping)),
            key=_tail_validation_function_sort_key,
        )

        merge_gate = severity == "clean"
        headline = _tail_validation_headline_8616(severity, scanned_count, changed_function_count)

        surface = {
            "headline": headline,
            "severity": severity,
            "merge_gate": merge_gate,
            "changed_function_count": changed_function_count,
            "changed_stage_total": total_changed,
            "conditional_stage_total": int(summary.get("conditional_count", 0) or 0),
            "refused_stage_total": int(summary.get("refused_count", 0) or 0),
            "coverage_count": total_coverage,
            "missing_stage_total": total_missing,
            "unknown_stage_total": total_unknown,
            "function_status_counts": function_status_counts,
            "function_statuses": function_statuses,
            "passed_function_count": int(summary.get("passed_function_count", 0) or 0),
            "conditional_function_count": int(summary.get("conditional_function_count", 0) or 0),
            "refused_function_count": int(summary.get("refused_function_count", 0) or 0),
            "unknown_function_count": int(summary.get("unknown_function_count", 0) or 0),
            "uncollected_function_count": int(summary.get("uncollected_function_count", 0) or 0),
            "top_conditional_functions": top_conditional_functions,
            "top_refused_functions": top_refused_functions,
            "top_unknown_functions": top_unknown_functions,
            "top_uncollected_functions": top_uncollected_functions,
            "stage_rows": stage_rows,
            "stage_hotspots": stage_hotspots,
            "top_changed_verdicts": top_changed_verdicts,
            "top_changed_functions": top_changed_functions,
            "changed_families": changed_families,
            "changed_family_routing": build_tail_validation_family_routing(changed_families),
        }
        surface["consistency_issues"] = check_x86_16_tail_validation_surface_consistency(
            summary,
            surface,
            scanned=scanned_count,
        )
        return surface

    return _impl()


def _normalized_tail_validation_baseline_entries(
    entries: Sequence[Mapping[str, TailValidationValue]] | None,
) -> list[dict[str, str]]:
    cod_file: object
    proc_kind: object
    proc_name: object
    stage: object
    verdict: object
    item: object
    normalized: set[tuple[str, str, str, str, str]] = set()
    for item in entries or ():
        if not isinstance(item, Mapping):
            continue
        cod_file = item.get("cod_file")
        proc_name = item.get("proc_name")
        proc_kind = item.get("proc_kind")
        stage = item.get("stage")
        verdict = item.get("verdict")
        if not all(isinstance(value, str) and value for value in iter((cod_file, proc_name, proc_kind, stage, verdict))):
            continue
        assert isinstance(cod_file, str)
        assert isinstance(proc_name, str)
        assert isinstance(proc_kind, str)
        assert isinstance(stage, str)
        assert isinstance(verdict, str)
        normalized.add((cod_file, proc_name, proc_kind, stage, verdict))
    return [
        {
            "cod_file": cod_file,
            "proc_name": proc_name,
            "proc_kind": proc_kind,
            "stage": stage,
            "verdict": verdict,
        }
        for cod_file, proc_name, proc_kind, stage, verdict in builtins.iter(sorted(normalized))
    ]


@cython.ccall
def build_x86_16_tail_validation_baseline(summary: Mapping[str, TailValidationValue]) -> dict[str, TailValidationValue]:
    """Build a baseline payload from currently changed validation entries."""
    normalized_entries = _normalized_tail_validation_baseline_entries(summary.get("changed_functions"))
    return {
        "version": 1,
        "entries": normalized_entries,
        "entry_count": len(normalized_entries),
    }


@cython.ccall
def compare_x86_16_tail_validation_baseline(
    summary: Mapping[str, TailValidationValue],
    baseline: Mapping[str, TailValidationValue] | None,
) -> dict[str, TailValidationValue]:
    """Compare current changed validation entries with a stored baseline."""
    if not isinstance(baseline, Mapping):
        return {"status": "unavailable", "unexpected": [], "missing": [], "matches": []}

    current_entries = _normalized_tail_validation_baseline_entries(summary.get("changed_functions"))
    baseline_entries = _normalized_tail_validation_baseline_entries(baseline.get("entries"))
    current_set = {
        (
            item["cod_file"],
            item["proc_name"],
            item["proc_kind"],
            item["stage"],
            item["verdict"],
        )
        for item in iter(current_entries)
    }
    baseline_set = {
        (
            item["cod_file"],
            item["proc_name"],
            item["proc_kind"],
            item["stage"],
            item["verdict"],
        )
        for item in iter(baseline_entries)
    }
    unexpected = [
        {
            "cod_file": cod_file,
            "proc_name": proc_name,
            "proc_kind": proc_kind,
            "stage": stage,
            "verdict": verdict,
        }
        for cod_file, proc_name, proc_kind, stage, verdict in builtins.iter(sorted(current_set - baseline_set))
    ]
    missing = [
        {
            "cod_file": cod_file,
            "proc_name": proc_name,
            "proc_kind": proc_kind,
            "stage": stage,
            "verdict": verdict,
        }
        for cod_file, proc_name, proc_kind, stage, verdict in builtins.iter(sorted(baseline_set - current_set))
    ]
    matches = [
        {
            "cod_file": cod_file,
            "proc_name": proc_name,
            "proc_kind": proc_kind,
            "stage": stage,
            "verdict": verdict,
        }
        for cod_file, proc_name, proc_kind, stage, verdict in builtins.iter(sorted(current_set & baseline_set))
    ]
    if unexpected:
        status = "regressed"
    elif missing:
        status = "improved"
    else:
        status = "matches_baseline"
    return {
        "status": status,
        "unexpected": unexpected,
        "missing": missing,
        "matches": matches,
    }


@cython.ccall
def annotate_x86_16_tail_validation_surface_with_baseline(
    surface: Mapping[str, TailValidationValue],
    comparison: Mapping[str, TailValidationValue] | None,
) -> dict[str, TailValidationValue]:
    """Attach baseline comparison fields to an existing validation surface."""
    status: object
    annotated = dict(surface)
    if not isinstance(comparison, Mapping):
        return annotated
    status = comparison.get("status")
    if not isinstance(status, str) or not status:
        return annotated
    unexpected = _boundary_list_8616(comparison.get("unexpected", []) or [])
    missing = _boundary_list_8616(comparison.get("missing", []) or [])
    annotated["baseline_status"] = status
    annotated["baseline_unexpected_count"] = len(unexpected)
    annotated["baseline_missing_count"] = len(missing)
    annotated["baseline_unexpected"] = unexpected
    annotated["baseline_missing"] = missing
    return annotated


def build_x86_16_tail_validation_aggregate(
    records: Sequence[Mapping[str, TailValidationValue]],
    *,
    scanned: cython.longlong,
) -> dict[str, TailValidationValue]:
    """Build cached aggregate tail-validation summary and surface records."""
    normalized_records = _records_with_uncollected_placeholders(records, scanned=scanned)
    descriptor = build_x86_16_validation_cache_descriptor(
        "tail_validation.aggregate",
        {
            "records_fingerprint": _tail_validation_records_fingerprint(records, scanned=scanned),
            "scanned": int(scanned or 0),
        },
    )
    cached = resolve_x86_16_validation_cached_artifact(
        cache=_TAIL_VALIDATION_AGGREGATE_CACHE,
        descriptor=descriptor,
        build=lambda: {
            "summary": summarize_x86_16_tail_validation_records(normalized_records),
            "surface": None,
        },
        clone_on_hit=_clone_tail_validation_aggregate_payload,
        store_value=_clone_tail_validation_aggregate_payload,
    )
    payload = dict(cached["value"])
    if payload.get("surface") is None:
        payload["surface"] = build_x86_16_tail_validation_surface(payload["summary"], scanned=scanned)
        _TAIL_VALIDATION_AGGREGATE_CACHE[descriptor.cache_key] = {
            "summary": dict(payload["summary"]),
            "surface": dict(payload["surface"]),
        }
    return {
        "cache_key": cached["cache_key"],
        "cache_hit": bool(cached["cache_hit"]),
        "summary": payload["summary"],
        "surface": payload["surface"],
    }


def summarize_x86_16_tail_validation_records(
    records: Sequence[Mapping[str, TailValidationValue]],
) -> dict[str, TailValidationValue]:
    """Summarize per-function tail-validation records into aggregate counts."""
    structuring = _tail_validation_stage_summary(records, "structuring")
    postprocess = _tail_validation_stage_summary(records, "postprocess")
    function_accounting = _tail_validation_function_accounting(records)
    changed_functions = sorted(
        structuring["changed_functions"] + postprocess["changed_functions"],
        key=lambda item: (
            "" if isinstance(item.get("cod_file"), str) else "~",
            item.get("cod_file"),
            item.get("proc_name"),
            item.get("proc_kind"),
            item.get("verdict"),
        ),
    )
    changed_function_count = len(changed_functions)
    changed_families = _tail_validation_changed_family_summary(changed_functions)
    coverage_count = int(structuring["coverage_count"]) + int(postprocess["coverage_count"])
    missing_count = int(structuring["missing_count"]) + int(postprocess["missing_count"])
    unknown_count = int(structuring["unknown_count"]) + int(postprocess["unknown_count"])
    conditional_count = int(structuring["conditional_count"]) + int(postprocess["conditional_count"])
    refused_count = int(structuring["refused_count"]) + int(postprocess["refused_count"])
    severity = "clean"
    if changed_function_count > 0:
        severity = "changed"
    elif refused_count > 0:
        severity = EntryPremiseStatus8616.REFUSED.value
    elif unknown_count > 0:
        severity = "unknown"
    elif coverage_count == 0 and conditional_count == 0 and missing_count > 0:
        severity = "uncollected"
    elif missing_count > 0:
        severity = "partial"
    elif conditional_count > 0:
        severity = EntryPremiseStatus8616.CONDITIONAL.value
    return {
        "severity": severity,
        "changed_function_count": changed_function_count,
        "conditional_count": conditional_count,
        "refused_count": refused_count,
        "coverage_count": coverage_count,
        "missing_count": missing_count,
        "unknown_count": unknown_count,
        "structuring": structuring,
        "postprocess": postprocess,
        "changed_functions": changed_functions,
        "changed_families": changed_families,
        "function_status_counts": function_accounting["function_status_counts"],
        "function_statuses": function_accounting["function_statuses"],
        "passed_functions": function_accounting["passed_functions"],
        "conditional_functions": function_accounting["conditional_functions"],
        "refused_functions": function_accounting["refused_functions"],
        "unknown_functions": function_accounting["unknown_functions"],
        "uncollected_functions": function_accounting["uncollected_functions"],
        "passed_function_count": len(function_accounting["passed_functions"]),
        "conditional_function_count": len(function_accounting["conditional_functions"]),
        "refused_function_count": len(function_accounting["refused_functions"]),
        "unknown_function_count": len(function_accounting["unknown_functions"]),
        "uncollected_function_count": len(function_accounting["uncollected_functions"]),
    }


@cython.ccall
def _record_variable_location_8616(
    node: TailValidationValue, project: TailValidationValue, observed_locations: StackObservedLocations8616
) -> None:
    """Record the storage that a read of a variable or of a frame-object member observes."""
    location: object
    location = _location_fingerprint(node, project)
    if isinstance(node, CVariable) or (isinstance(location, str) and location.startswith("stack_slot:")):
        observed_locations.add(location)


@cython.ccall
def _record_expr_locations(
    node: TailValidationValue, project: TailValidationValue, observed_locations: StackObservedLocations8616
) -> None:
    """Retain direct address exposure separately from ordinary value reads."""
    arg: object
    if isinstance(node, (CVariable, CVariableField)):
        # A member of a local frame object is one storage location. Its read in
        # an observed position observes that member exactly as the scalar read
        # observed the scalar before the frame-object pass, so a store to the
        # member stays an observable write. A member reached through a pointer
        # reads the pointer and names no stack slot of its own.
        _record_variable_location_8616(node, project, observed_locations)
        return
    if isinstance(node, CTypeCast):
        _record_expr_locations(node.expr, project, observed_locations)
        return
    if isinstance(node, CITE):
        # Both value arms are potentially observed; condition simplification
        # must not expose a storage read that the baseline collector omitted.
        _record_expr_locations(node.cond, project, observed_locations)
        _record_expr_locations(node.iftrue, project, observed_locations)
        _record_expr_locations(node.iffalse, project, observed_locations)
        return
    if isinstance(node, CUnaryOp):
        observed_locations.add(_location_fingerprint(node, project))
        if node.op == "Reference":
            exposed = cast(set[object], observed_locations.address_exposed_locations)
            exposed.add(_location_fingerprint(node.operand, project))
            exposed.update(stack_word_byte_locations_8616(node.operand))
        _record_expr_locations(node.operand, project, observed_locations)
        return
    if isinstance(node, CBinaryOp):
        _record_expr_locations(node.lhs, project, observed_locations)
        _record_expr_locations(node.rhs, project, observed_locations)
        return
    if isinstance(node, CFunctionCall):
        if _is_runtime_segment_helper_call_8616(node):
            return
        for arg in node.args or ():
            _record_expr_locations(arg, project, observed_locations)
        return


@cython.ccall
def _is_control_flow_node(node: TailValidationValue) -> cython.bint:
    return isinstance(
        node, (CIfElse, CIfBreak, CWhileLoop, CDoWhileLoop, CForLoop, CSwitchCase, CGoto, CBreak, CContinue, CReturn)
    )


@cython.dataclasses.dataclass
class _ObservedLocationCollector8616:
    """Run state for one observed-locations collection pass."""

    project: TailValidationValue
    contextual_conditions: Mapping[int, str] | None
    return_value_unobserved: cython.bint
    observed_locations: StackObservedLocations8616 = field(
        default_factory=StackObservedLocations8616
    )

    @cython.ccall
    def record_contextual_stack_locations(self, condition: TailValidationValue) -> None:
        """Record contextual stack-slot tokens from one condition fingerprint."""
        fingerprint: object

        if self.contextual_conditions is None:
            return
        fingerprint = self.contextual_conditions.get(id(condition))
        if fingerprint is not None:
            self.observed_locations.update(_STACK_SLOT_WRITE_TOKEN_RE_8616.findall(fingerprint))

    @cython.ccall
    def record_control_condition_locations(self, node: TailValidationValue) -> None:
        """Record expr and contextual locations from control conditions."""
        cond: object
        condition: object
        pair: object

        # Dynamic angr/codegen compatibility boundary.
        condition = getattr(node, "condition", None)
        if condition is not None:
            _record_expr_locations(condition, self.project, self.observed_locations)
            self.record_contextual_stack_locations(condition)
        # Dynamic angr/codegen compatibility boundary.
        cond = getattr(node, "cond", None)
        if cond is not None and cond is not condition:
            _record_expr_locations(cond, self.project, self.observed_locations)
            self.record_contextual_stack_locations(cond)
        # Dynamic angr/codegen compatibility boundary.
        for pair in _boundary_tuple_8616(getattr(node, "condition_and_nodes", ()) or ()):
            if not isinstance(pair, tuple) or not pair:
                continue
            _record_expr_locations(pair[0], self.project, self.observed_locations)
            self.record_contextual_stack_locations(pair[0])

    @cython.ccall
    def process_node(self, node: TailValidationValue) -> None:
        """Record observed locations from one node by kind."""
        arg: object

        if isinstance(node, (CIfElse, CIfBreak, CWhileLoop, CDoWhileLoop, CForLoop, CSwitchCase)):
            self.record_control_condition_locations(node)
        if isinstance(node, CFunctionCall):
            if not _is_runtime_segment_helper_call_8616(node):
                for arg in node.args or ():
                    _record_expr_locations(arg, self.project, self.observed_locations)
            return
        if isinstance(node, CReturn):
            retval = node.retval
            if self.return_value_unobserved:
                if isinstance(retval, CFunctionCall) and not _is_runtime_segment_helper_call_8616(retval):
                    for arg in retval.args or ():
                        _record_expr_locations(arg, self.project, self.observed_locations)
                return
            _record_expr_locations(retval, self.project, self.observed_locations)


@cython.ccall
def _collect_observed_locations(
    root: TailValidationValue,
    project: TailValidationValue,
    mode: str,
    contextual_conditions: Mapping[int, str] | None = None,
) -> StackObservedLocations8616:
    """Collect observable reads and explicit address exposure in one summary."""
    node: object
    if mode != "live_out":
        return StackObservedLocations8616()

    collector = _ObservedLocationCollector8616(
        project=project,
        contextual_conditions=contextual_conditions,
        return_value_unobserved=_active_codegen_return_value_is_unobserved_8616(project),
    )
    for node in _iter_c_nodes_deep_8616(root):
        collector.process_node(node)
    return collector.observed_locations

def _observable_call_children_8616(node: TailValidationValue) -> Iterator[TailValidationValue]:
    """Yield generic child nodes that may contain observable calls."""
    child: object
    else_node: object
    attr: object
    body: object
    cond: object

    for attr in ("retval", "condition", "cond", "expr", "lhs", "rhs", "operand"):
        child = getattr(node, attr, None)
        if child is not None:
            yield child
    for cond, body in getattr(node, "condition_and_nodes", ()) or ():
        yield cond
        yield body
    # Dynamic angr/codegen compatibility boundary.
    yield from _boundary_tuple_8616(getattr(node, "args", ()) or ())
    else_node = getattr(node, "else_node", None)
    if else_node is not None:
        yield else_node
    for attr in ("body", "initializer", "iterator"):
        child = getattr(node, attr, None)
        if child is not None:
            yield child


def _observable_function_call_nodes_8616(
    node: CFunctionCall, seen: set[int]
) -> Iterator[TailValidationValue]:
    """Yield the call itself when observable plus calls nested in its args."""
    arg: object

    if not _is_runtime_segment_helper_call_8616(node) and not _is_structured_c_intrinsic_call_8616(node):
        yield node
    for arg in _boundary_tuple_8616(node.args or ()):
        yield from _iter_observable_call_nodes_for_validation_8616(arg, seen)


def _iter_observable_call_nodes_impl_8616(
    node: TailValidationValue, seen: set[int]
) -> Iterator[TailValidationValue]:
    """Yield observable calls under ``node``, guarding on the seen set."""
    rhs: object
    child: object
    stmt: object

    if node is None:
        return
    node_id = id(node)
    if node_id in seen:
        return
    seen.add(node_id)
    if isinstance(node, CStatements):
        for stmt in node.statements or ():
            yield from _iter_observable_call_nodes_for_validation_8616(stmt, seen)
        return
    if isinstance(node, CFunctionCall):
        yield from _observable_function_call_nodes_8616(node, seen)
        return
    if isinstance(node, CAssignment):
        rhs = node.rhs
        if rhs is not None:
            yield from _iter_observable_call_nodes_for_validation_8616(rhs, seen)
        return
    for child in _observable_call_children_8616(node):
        yield from _iter_observable_call_nodes_for_validation_8616(child, seen)


def _iter_observable_call_nodes_for_validation_8616(
    node: TailValidationValue, _seen: set[int] | None = None
) -> TailValidationValue:
    """Yield every observable call, including calls nested in call arguments."""

    seen = _seen if _seen is not None else set()
    yield from _iter_observable_call_nodes_impl_8616(node, seen)



@cython.ccall
def _summary_attr_8616(summary_entry: TailValidationValue, attr: str) -> TailValidationValue:
    """Read an explicit field from a contextual callsite summary contract."""
    nested: object
    if summary_entry is None:
        return None
    if isinstance(summary_entry, Mapping):
        if attr in summary_entry:
            return summary_entry.get(attr)
        nested = summary_entry.get("summary")
        if nested is not None:
            return _summary_attr_8616(nested, attr)
        return None
    if not isinstance(summary_entry, CallsiteSummary8616):
        return None
    if attr == "return_use_kind":
        return summary_entry.return_use_kind.value if summary_entry.return_use_kind is not None else None
    direct_attrs = {
        "stack_probe_helper": summary_entry.stack_probe_helper,
        "target_addr": summary_entry.target_addr,
        "callsite_addr": summary_entry.callsite_addr,
        "return_register": summary_entry.return_register,
        "return_used": summary_entry.return_used,
    }
    return direct_attrs.get(attr)


@cython.ccall
def _summary_proves_function_return_call_8616(summary_entry: TailValidationValue) -> cython.bint:
    return (
        _summary_attr_8616(summary_entry, "return_register") == "ax"
        and _summary_attr_8616(summary_entry, "return_used") is True
        and _summary_attr_8616(summary_entry, "return_use_kind") == "function_return"
    )


@cython.ccall
def _standalone_call_from_tail_statement_8616(stmt: TailValidationValue) -> CFunctionCall | None:
    expr: object
    nested: object
    if isinstance(stmt, CFunctionCall):
        return stmt
    # Dynamic angr/codegen compatibility boundary.
    expr = getattr(stmt, "expr", None)
    if isinstance(expr, CFunctionCall):
        return expr
    # Dynamic angr/codegen compatibility boundary.
    nested = getattr(stmt, "statements", None)
    if isinstance(nested, (list, tuple)) and nested:
        return _standalone_call_from_tail_statement_8616(nested[-1])
    return None


@cython.dataclasses.dataclass
class _SplitTailReturnRun8616:
    """Run state for the split tail-return fingerprint scan."""

    project: TailValidationValue
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue]
    split_return_fingerprints: list[str] = field(default_factory=list)
    unaccounted_bare_returns: cython.longlong = 0

    @cython.ccall
    def record_bare_return(self, statement_list: list[TailValidationValue], idx: cython.longlong) -> None:
        """Account for one bare return through its preceding tail call."""
        previous_call: object

        previous_call = None
        scan_idx = idx - 1
        while scan_idx >= 0 and previous_call is None:
            previous_call = _standalone_call_from_tail_statement_8616(statement_list[scan_idx])
            if previous_call is None and statement_list[scan_idx].__class__.__name__ != "CStatements":
                break
            scan_idx -= 1
        summary = self.contextual_call_summaries.get(id(previous_call)) if previous_call is not None else None
        if previous_call is not None and _summary_proves_function_return_call_8616(summary):
            self.split_return_fingerprints.append(_expr_fingerprint(previous_call, self.project))
        else:
            self.unaccounted_bare_returns += 1

    @cython.ccall
    def record_statement_list(self, statements: TailValidationValue) -> None:
        """Record bare returns and recurse into nested statement lists."""
        child: object
        child_statements: object
        nested: object
        _cond: object
        attr: object
        idx: object
        stmt: object

        statement_list = list(statements or ())
        for idx, stmt in enumerate(statement_list):
            candidate = stmt
            # Dynamic angr/codegen compatibility boundary.
            nested = getattr(candidate, "statements", None)
            if isinstance(nested, (list, tuple)) and len(nested) == 1:
                candidate = nested[0]
            # Dynamic angr/codegen compatibility boundary.
            if isinstance(candidate, CReturn) and getattr(candidate, "retval", None) is None:
                self.record_bare_return(statement_list, idx)
            # Dynamic angr/codegen compatibility boundary.
            child_statements = getattr(stmt, "statements", None)
            if isinstance(child_statements, (list, tuple)):
                self.record_statement_list(child_statements)
            for attr in ("body", "else_node", "initializer", "iterator"):
                # Dynamic angr/codegen compatibility boundary.
                child = getattr(stmt, attr, None)
                # Dynamic angr/codegen compatibility boundary.
                child_statements = getattr(child, "statements", None)
                if isinstance(child_statements, (list, tuple)):
                    self.record_statement_list(child_statements)
            if isinstance(stmt, CIfElse):
                # Dynamic angr/codegen compatibility boundary.
                for _cond, child in _boundary_tuple_8616(stmt.condition_and_nodes or ()):
                    # Dynamic angr/codegen compatibility boundary.
                    child_statements = getattr(child, "statements", None)
                    if isinstance(child_statements, (list, tuple)):
                        self.record_statement_list(child_statements)


@cython.ccall
def _split_tail_return_call_fingerprints_8616(
    root: TailValidationValue,
    project: TailValidationValue,
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue],
) -> tuple[str, ...] | None:
    root_statements: object
    run = _SplitTailReturnRun8616(
        project=project,
        contextual_call_summaries=contextual_call_summaries,
    )
    # Dynamic angr/codegen compatibility boundary.
    root_statements = getattr(root, "statements", None)
    if isinstance(root_statements, (list, tuple)):
        run.record_statement_list(root_statements)
    else:
        run.record_statement_list((root,))
    if run.unaccounted_bare_returns:
        return None
    return tuple(dict.fromkeys(run.split_return_fingerprints))

@cython.ccall
def _seed_call_summaries_from_existing_8616(
    project: TailValidationValue,
    call_nodes: Sequence[TailValidationValue],
    existing_summaries: TailValidationValue,
) -> dict[int, TailValidationValue]:
    """Seed the summary map from exact codegen callsite mappings."""
    summary: object
    node: object

    summary_map: dict[cython.longlong, TailValidationValue] = {}
    if not isinstance(existing_summaries, Mapping):
        return summary_map
    for node in call_nodes:
        summary = existing_summaries.get(id(node))
        if summary is None:
            continue
        target_addr = _call_summary_target_addr_8616(project, summary)
        if _target_addr_is_stack_probe_helper_8616(project, target_addr) and (
            _call_node_has_nonprobe_target_evidence_8616(project, node)
        ):
            continue
        callsite_addr = _summary_attr_8616(summary, "callsite_addr")
        if isinstance(summary, Mapping):
            mapped_summary = dict(summary)
            if isinstance(target_addr, int):
                mapped_summary["target_addr"] = target_addr
            if isinstance(callsite_addr, int):
                mapped_summary["callsite_addr"] = callsite_addr
            summary_map[id(node)] = mapped_summary
        else:
            mapped_summary = {"summary": summary}
            if isinstance(target_addr, int):
                mapped_summary["target_addr"] = target_addr
            if isinstance(callsite_addr, int):
                mapped_summary["callsite_addr"] = callsite_addr
            summary_map[id(node)] = mapped_summary
    return summary_map


@cython.ccall
def _pair_call_summaries_from_ordered_pairs_8616(
    project: TailValidationValue,
    function: TailValidationValue,
    summary_map: dict[int, TailValidationValue],
    ordered_pairs: Iterable[tuple[TailValidationValue, cython.longlong]],
    summary_inventory: Mapping[int, CallsiteSummary8616] | None,
) -> None:
    """Pair unmatched call nodes to callsite summaries by ordered evidence."""
    summary: object
    target_addr: object
    callsite_addr: object
    node: object

    for node, callsite_addr in ordered_pairs:
        if id(node) in summary_map:
            continue
        summary = (
            summary_inventory.get(callsite_addr)
            if summary_inventory is not None
            else summarize_x86_16_callsite(function, callsite_addr)
        )
        target_addr = _call_summary_target_addr_8616(project, summary)
        if summary is not None and target_addr is not None:
            if isinstance(summary, Mapping):
                summary_map[id(node)] = {**summary, "target_addr": target_addr, "callsite_addr": callsite_addr}
            else:
                summary_map[id(node)] = {
                    "target_addr": target_addr,
                    "callsite_addr": callsite_addr,
                    "summary": summary,
                }


@cython.ccall
def _direct_capstone_call_summary_fallback_8616(
    project: TailValidationValue,
    function: TailValidationValue,
    call_nodes: Sequence[TailValidationValue],
) -> dict[int, TailValidationValue]:
    """Fallback pairing of call nodes to direct Capstone targets by position."""
    idx: object
    node: object
    target_addr: object

    summary_map: dict[cython.longlong, TailValidationValue] = {}
    direct_targets = _collect_direct_capstone_call_targets_for_function(function)
    callsite_addrs = _function_callsite_addrs_for_validation_8616(function)
    for idx, (node, target_addr) in enumerate(zip(call_nodes, direct_targets, strict=False)):
        normalized_target = _normalized_call_target_addr_8616(project, target_addr)
        if isinstance(normalized_target, int):
            summary_map[id(node)] = {"target_addr": normalized_target}
            if idx < len(callsite_addrs):
                summary_map[id(node)]["callsite_addr"] = callsite_addrs[idx]
    return summary_map


@cython.ccall
def _contextual_call_summary_map_impl_8616(
    root: TailValidationValue,
    project: TailValidationValue,
    summary_inventory: Mapping[int, CallsiteSummary8616] | None,
) -> dict[int, TailValidationValue]:
    """Build the observable-call summary map through the evidence chain."""
    codegen: object
    existing_summaries: object
    function: object

    if root is None:
        return {}
    call_nodes = list(_iter_observable_call_nodes_for_validation_8616(root))
    # Dynamic angr/codegen compatibility boundary.
    codegen = getattr(root, "codegen", None)
    # Dynamic angr/codegen compatibility boundary.
    existing_summaries = getattr(codegen, "_inertia_callsite_summaries", None)
    summary_map = _seed_call_summaries_from_existing_8616(project, call_nodes, existing_summaries)
    function = _function_for_call_context_8616(root, project)
    if function is None:
        return summary_map
    ordered_pairs = _ordered_contextual_call_pairs_8616(
        root,
        project,
        summary_inventory,
    )
    _pair_call_summaries_from_ordered_pairs_8616(
        project,
        function,
        summary_map,
        ordered_pairs,
        summary_inventory,
    )
    if summary_map:
        return summary_map
    if not call_nodes:
        return {}
    return _direct_capstone_call_summary_fallback_8616(project, function, call_nodes)


@cython.ccall
def _build_contextual_call_summary_map(
    root: TailValidationValue,
    project: TailValidationValue,
    summary_inventory: Mapping[int, CallsiteSummary8616] | None = None,
) -> dict[int, TailValidationValue]:
    """Map each observable call to the strongest available callsite summary.

    Exact codegen mappings are preferred, but they may be partial after an AST
    node is cloned or regenerated.  Unmatched calls must still be paired from
    callsite and target evidence; returning a partial identity map shifts the
    positional fingerprint fallback when a stack-probe call has no C node.
    """

    return _contextual_call_summary_map_impl_8616(root, project, summary_inventory)


@cython.ccall
def _call_from_statement_8616(stmt: TailValidationValue) -> CFunctionCall | None:
    """Return a direct call payload from equivalent structured statement wrappers."""
    expr: object
    nested_statements: object
    if isinstance(stmt, CFunctionCall):
        return stmt
    if isinstance(stmt, CAssignment):
        rhs = stmt.rhs
        if isinstance(rhs, CFunctionCall):
            return rhs
    expr = getattr(stmt, "expr", None)
    if isinstance(expr, CFunctionCall):
        return expr
    nested_statements = getattr(stmt, "statements", None)
    if isinstance(nested_statements, (list, tuple)) and len(nested_statements) == 1:
        return _call_from_statement_8616(nested_statements[0])
    return None


@cython.ccall
def _assignment_lhs_rhs_8616(
    node: TailValidationValue,
) -> tuple[TailValidationValue | None, TailValidationValue | None]:
    lhs: object
    rhs: object
    lhs = getattr(node, "lhs", None)
    rhs = getattr(node, "rhs", None)
    if lhs is None and hasattr(node, "dst"):
        lhs = getattr(node, "dst", None)
        rhs = getattr(node, "src", None)
    return lhs, rhs


def _iter_assignment_nodes_8616(node: TailValidationValue) -> Iterator[TailValidationValue]:
    nested_statements: object
    nested: object
    if isinstance(node, CAssignment) or node.__class__.__name__.endswith("Assignment"):
        yield node
    nested_statements = getattr(node, "statements", None)
    if isinstance(nested_statements, (list, tuple)):
        for nested in nested_statements:
            yield from _iter_assignment_nodes_8616(nested)


@cython.ccall
def _assignment_lhs_writes_memory_8616(lhs: TailValidationValue, project: TailValidationValue) -> cython.bint:
    if lhs is None:
        return False
    if _dirty_expression_is_temporary_lvalue_8616(lhs):
        return False
    location = _location_fingerprint(
        lhs,
        project,
        resolve_copy_alias=False,
    )
    location_text = str(location)
    return location_text.startswith(("stack:", "global:", "deref:"))


@cython.ccall
def _dirty_expression_is_temporary_lvalue_8616(lhs: TailValidationValue) -> cython.bint:
    """Return whether an unresolved angr lvalue has explicit temporary storage."""
    category: object
    if not isinstance(lhs, CDirtyExpression):
        return False
    # Dynamic angr/AIL boundary: CDirtyExpression wraps a VirtualVariable.
    category = getattr(lhs.dirty, "category", None)
    return category is VirtualVariableCategory.TMP


@cython.ccall
def _dirty_expression_write_width_bytes_8616(lhs: TailValidationValue) -> cython.longlong:
    """Return exact byte width carried by an unresolved angr virtual value."""
    bits: object
    size: object
    if not isinstance(lhs, CDirtyExpression):
        return 0
    dirty = lhs.dirty
    # Dynamic angr/AIL boundary: VirtualVariable exposes byte and bit widths.
    size = getattr(dirty, "size", None)
    bits = getattr(dirty, "bits", None)
    if not isinstance(size, int) or not isinstance(bits, int):
        return 0
    if size <= 0 or operator.ne(bits, size * 8):
        return 0
    return size


def _temporary_id_of_8616(node: TailValidationValue) -> int | None:
    """Return the identifier of the temporary one structured-C variable holds, else None."""
    variable: object
    tmp_id: object
    if not isinstance(node, CVariable):
        return None
    variable = node.variable
    if not isinstance(variable, SimTemporaryVariable):
        return None
    tmp_id = variable.tmp_id
    return tmp_id if isinstance(tmp_id, int) else None


def _assignment_effects_before_store_8616(reader: TailValidationValue) -> cython.bint:
    """Return whether one assignment can act, branch or write before its own store."""
    node: object
    for node in _iter_c_nodes_deep_8616(reader):
        if node is reader:
            continue
        if isinstance(node, CFunctionCall) and not _is_runtime_segment_helper_call_8616(node):
            return True
        if isinstance(node, (CAssignment, CITE)) or (
            isinstance(node, CBinaryOp) and str(node.op) in {"LogicalAnd", "LogicalOr"}
        ):
            return True
        if isinstance(node, CUnaryOp) and str(node.op) in WRITING_UNARY_OPS_8616:
            return True
    return False


_AdjacentTemporaryIndex8616 = typing.TypeAliasType("_AdjacentTemporaryIndex8616", dict[int, dict[int, TailValidationValue]])  # noqa: UP040 - Cython cannot parse PEP 695 type statements.


def _temporary_definitions_8616(
    root: TailValidationValue,
) -> tuple[dict[int, TailValidationValue], Counter[int]]:
    """Return every temporary assignment of one tree and how often each temporary is defined."""
    definitions: dict[int, TailValidationValue] = {}
    definition_counts: Counter[int] = Counter()
    node: object
    tmp_id: int | None
    for node in _iter_c_statement_nodes_8616(root):
        if not isinstance(node, CAssignment):
            continue
        tmp_id = _temporary_id_of_8616(node.lhs)
        if tmp_id is not None:
            definition_counts[tmp_id] += 1
            definitions[tmp_id] = node
    return definitions, definition_counts


def _adjacent_temporary_definitions_8616(
    root: TailValidationValue,
) -> _AdjacentTemporaryIndex8616:
    """Index, per assignment, the temporaries that assignment may be read through.

    A temporary that one function defines exactly once, from a pure expression,
    in the statement immediately before an assignment that reads it holds that
    expression's value at that read. That reader must make no call, write
    nothing and evaluate no conditional operator, so nothing between the
    definition and the assignment's own store can change what the expression
    reads. Such a temporary is transparent for that reader only: a naming step
    may move a long store offset into it, and the location is still the one of
    the defining expression.

    Returns ``reader statement id -> {tmp_id -> defining assignment}`` for the
    proven pairs only. A second definition, a definition that reads the
    temporary itself (``tmp = tmp + …``), a reader that does not read the
    temporary or is not the next statement of the same list, a call, an
    increment or a conditional operator in the reader, or an impure
    expression leaves the temporary out, so its reads keep naming the
    temporary itself.
    """
    proven: _AdjacentTemporaryIndex8616 = {}
    definitions, definition_counts = _temporary_definitions_8616(root)
    if not definitions:
        return proven
    for node in _iter_c_statement_nodes_8616(root):
        if isinstance(node, CStatements):
            _index_adjacent_temporaries_8616(
                list(node.statements), definitions, definition_counts, proven
            )
    return proven


def _expression_reads_temporary_8616(expression: TailValidationValue, tmp_id: int) -> cython.bint:
    """Return whether one expression reads the given temporary.

    ``tmp = tmp + …`` renders as a compound assignment: its right-hand side is
    not the value a later read of the temporary sees, so it defines nothing
    that a reader may be read through.
    """
    node: object
    for node in _iter_c_nodes_deep_8616(expression):
        if isinstance(node, CVariable) and _temporary_id_of_8616(node) == tmp_id:
            return True
    return False


def _index_adjacent_temporaries_8616(
    statements: list[TailValidationValue],
    definitions: dict[int, TailValidationValue],
    definition_counts: Counter[int],
    proven: _AdjacentTemporaryIndex8616,
) -> None:
    """Add the proven definition and reader pairs of one statement list to the index."""
    index: object
    definition: object
    reader: object
    defining_value: object
    tmp_id: int | None
    for index in range(len(statements) - 1):
        definition = statements[index]
        reader = statements[index + 1]
        if not isinstance(definition, CAssignment) or not isinstance(reader, CAssignment):
            continue
        tmp_id = _temporary_id_of_8616(getattr(definition, "lhs", None))
        defining_value = getattr(definition, "rhs", None)
        if tmp_id is None or definition_counts[tmp_id] != 1 or definitions.get(tmp_id) is not definition:
            continue
        if _expression_reads_temporary_8616(defining_value, tmp_id):
            continue
        if not offset_expression_is_pure_8616(defining_value) or _assignment_effects_before_store_8616(reader):
            continue
        if any(
            isinstance(read, CVariable) and _temporary_id_of_8616(read) == tmp_id
            for read in _iter_c_nodes_deep_8616(reader)
        ):
            proven.setdefault(id(reader), {})[tmp_id] = definition


def _defining_expression_or_self_8616(
    variable: TailValidationValue,
    adjacent_temporary_definitions: Mapping[int, TailValidationValue],
) -> TailValidationValue:
    """Return the defining expression of one transparent temporary, or the variable itself."""
    tmp_id = _temporary_id_of_8616(variable)
    if tmp_id is not None and tmp_id in adjacent_temporary_definitions:
        return getattr(adjacent_temporary_definitions[tmp_id], "rhs", None)
    return variable


def _through_adjacent_temporaries_8616(
    expression: TailValidationValue,
    adjacent_temporary_definitions: Mapping[int, TailValidationValue],
) -> TailValidationValue:
    """Return one expression with each transparent temporary replaced by its defining expression.

    Only nodes on the path to a replaced temporary are copied; the tree under
    validation is not modified. The result fingerprints as the expression did
    before a naming step moved part of it into the temporary.
    """
    operand: object
    right: object
    if isinstance(expression, CVariable):
        return _defining_expression_or_self_8616(expression, adjacent_temporary_definitions)
    if isinstance(expression, CTypeCast):
        operand = _through_adjacent_temporaries_8616(expression.expr, adjacent_temporary_definitions)
        if operand is expression.expr:
            return expression
        return _copied_c_node_8616(expression, (("expr", operand),))
    if isinstance(expression, CUnaryOp):
        operand = _through_adjacent_temporaries_8616(expression.operand, adjacent_temporary_definitions)
        if operand is expression.operand:
            return expression
        return _copied_c_node_8616(expression, (("operand", operand),))
    if isinstance(expression, CBinaryOp):
        operand = _through_adjacent_temporaries_8616(expression.lhs, adjacent_temporary_definitions)
        right = _through_adjacent_temporaries_8616(expression.rhs, adjacent_temporary_definitions)
        if operand is expression.lhs and right is expression.rhs:
            return expression
        return _copied_c_node_8616(expression, (("lhs", operand), ("rhs", right)))
    if isinstance(expression, CFunctionCall):
        return _call_through_adjacent_temporaries_8616(expression, adjacent_temporary_definitions)
    return expression


def _call_through_adjacent_temporaries_8616(
    call: TailValidationValue,
    adjacent_temporary_definitions: Mapping[int, TailValidationValue],
) -> TailValidationValue:
    """Return one call with every transparent temporary in its arguments replaced."""
    arguments: object
    if not isinstance(call.args, list):
        return call
    arguments = [
        _through_adjacent_temporaries_8616(argument, adjacent_temporary_definitions)
        for argument in call.args
    ]
    if all(argument is original for argument, original in zip(arguments, call.args, strict=True)):
        return call
    return _copied_c_node_8616(call, (("args", arguments),))


def _copied_c_node_8616(
    node: TailValidationValue,
    attributes: tuple[tuple[str, TailValidationValue], ...],
) -> TailValidationValue:
    """Return a shallow copy of one angr node with the given slots replaced.

    A third-party node that cannot be copied is returned unchanged: its read
    then keeps naming the temporary, and the comparison reports the difference.
    """
    rebuilt: object = node
    try:
        rebuilt = copy.copy(node)
        for name, value in attributes:
            setattr(rebuilt, name, value)
    except (AttributeError, TypeError, ValueError):
        return node
    return rebuilt


def _assignment_write_locations_8616(
    lhs: TailValidationValue,
    project: TailValidationValue,
    adjacent_temporary_definitions: Mapping[int, TailValidationValue] | None = None,
) -> tuple[str, ...]:
    """Return byte-precise locations for a fixed-width direct memory write.

    A write read through a transparent temporary keeps the location of the
    temporary's defining expression (``_adjacent_temporary_definitions_8616``).
    """
    if adjacent_temporary_definitions:
        lhs = _through_adjacent_temporaries_8616(lhs, adjacent_temporary_definitions)
    if _dirty_expression_is_temporary_lvalue_8616(lhs):
        return ()
    indexed_locations = _indexed_global_write_location_fingerprints_8616(lhs, project)
    if indexed_locations:
        return tuple(str(location) for location in iter(indexed_locations))
    location = _location_fingerprint(lhs, project, resolve_copy_alias=False)
    if not location.startswith("global:"):
        return (location,)
    width = 0
    if isinstance(lhs, CVariable) and isinstance(lhs.variable, SimMemoryVariable):
        width = int(lhs.variable.size or 0)
    elif isinstance(lhs, CUnaryOp) and lhs.op == "Dereference":
        width = _target_abi_type_size_bytes_8616(lhs.type, project, default=0)
    elif isinstance(lhs, CTypeCast):
        width = _target_abi_type_size_bytes_8616(lhs.dst_type, project, default=0)
    elif isinstance(lhs, CDirtyExpression):
        width = _dirty_expression_write_width_bytes_8616(lhs)
    base = _tail_validation_ds_global_write_offset_8616(location)
    if not isinstance(base, int) or width <= 1 or width > 8:
        return (location,)
    return tuple(f"global:{base + byte_offset:#x}" for byte_offset in range(width))


def _contains_call_8616(node: TailValidationValue) -> cython.bint:
    expr: object
    if isinstance(node, CFunctionCall):
        return True
    expr = getattr(node, "expr", None)
    if isinstance(expr, CFunctionCall):
        return True
    return any(isinstance(child, CFunctionCall) for child in builtins.iter(_iter_c_nodes_deep_8616(node)))


def _is_stack_carrier_temp_assignment_8616(stmt: TailValidationValue) -> cython.bint:
    def _impl() -> cython.bint:
        lhs: object
        rhs: object
        variable: object
        candidates = list(_iter_assignment_nodes_8616(stmt))
        if not candidates:
            return False
        lhs, rhs = _assignment_lhs_rhs_8616(candidates[-1])
        if lhs is None or rhs is None:
            return False
        variable = getattr(lhs, "variable", None)
        name = getattr(variable, "name", None) or getattr(lhs, "name", None)
        if not isinstance(name, str) or not (
            name.startswith(("vvar_", "ir_", "tmp_"))
        ):
            return False
        rhs_node = rhs
        while isinstance(rhs_node, CTypeCast):
            rhs_node = rhs_node.expr
        if isinstance(rhs_node, CUnaryOp) and rhs_node.op in {"Reference", "Dereference"}:
            return True
        return isinstance(rhs_node, CBinaryOp) and rhs_node.op in {
            "Add",
            "Sub",
            "Mul",
            "Shl",
            "Shr",
            "And",
            "Or",
            "Xor",
        }

    return _impl()


@cython.ccall
def _is_value_only_assignment_8616(stmt: TailValidationValue, project: TailValidationValue) -> cython.bint:
    candidates = list(_iter_assignment_nodes_8616(stmt))
    if not candidates:
        return False
    lhs, _rhs = _assignment_lhs_rhs_8616(candidates[-1])
    return not _assignment_lhs_writes_memory_8616(lhs, project)


def _expr_mentions_temp_carrier_8616(expr: TailValidationValue) -> cython.bint:
    def _impl() -> cython.bint:
        dirty: object
        dirty_name: object
        variable: object
        node: object
        if expr is None:
            return False
        nodes = (expr, *_iter_c_nodes_deep_8616(expr))
        for node in nodes:
            variable = getattr(node, "variable", None)
            name = getattr(variable, "name", None) or getattr(node, "name", None)
            if isinstance(name, str) and (
                name.startswith(("vvar_", "ir_", "tmp_"))
            ):
                return True
            if node.__class__.__name__ == "CDirtyExpression":
                dirty = getattr(node, "dirty", None)
                dirty_name = getattr(dirty, "name", None)
                if isinstance(dirty_name, str) and (
                    dirty_name.startswith(("vvar_", "ir_", "tmp_"))
                ):
                    return True
        return False

    return _impl()


@cython.ccall
def _looks_like_ss_segment_store_8616(lhs: TailValidationValue, project: TailValidationValue) -> cython.bint:
    while isinstance(lhs, CTypeCast):
        lhs = lhs.expr
    if not isinstance(lhs, CUnaryOp) or lhs.op != "Dereference":
        return False
    location = _location_fingerprint(lhs, project)
    if location.startswith("deref:ss:"):
        return True
    return "reg:ss" in _expr_fingerprint(lhs.operand, project)


@cython.ccall
def _is_dynamic_dirty_ss_location_8616(location: str) -> cython.bint:
    if not isinstance(location, str) or not location.startswith("deref:"):
        return False
    if "reg:ss" in location and re.search(r"virtual:(?:vvar|tmp|ir)_\d+", location):
        return True
    if "reg:ss" in location and ("CDirtyExpression" in location or "CFakeVariable" in location):
        return True
    dynamic_frame_atom = r"(?:CDirtyExpression|CFakeVariable|virtual:unknown|Reference\(CIndexedVariable\))"
    if re.fullmatch(rf"deref:Add\(Mul\(reg:ss,const:16\),{dynamic_frame_atom},const:-?[0-9]+\)", location):
        return True
    if "CDirtyExpression" not in location and "CFakeVariable" not in location:
        return False
    # MS C helper-focused slices can leave the internal frame-store address as
    # (dirty_segment * 16) + dirty_offset - K instead of preserving literal SS.
    # In live-out mode that is still a dynamic stack-frame artifact, not an
    # observable segmented-memory write.
    return bool(
        re.fullmatch(
            r"deref:Add\(Mul\((?:CDirtyExpression|CFakeVariable),const:16\),(?:CDirtyExpression|CFakeVariable),const:-[0-9]+\)",
            location,
        )
    )


@cython.ccall
def _lhs_aliases_dynamic_stack_frame_8616(lhs: TailValidationValue, project: TailValidationValue) -> cython.bint:
    aliased_location = _location_fingerprint(lhs, project, resolve_copy_alias=True)
    if aliased_location.startswith(("stack:", "stack_slot:", "unresolved_stack_carrier:")):
        return True
    return _is_dynamic_dirty_ss_location_8616(aliased_location)


@cython.ccall
def _canonicalize_segmented_write_aliases_8616(segmented_writes: set[str], global_writes: set[str]) -> set[str]:
    direct_match: object
    linear_match: object
    location: object
    if not segmented_writes or not global_writes:
        return segmented_writes
    filtered: set[str] = set()
    for location in segmented_writes:
        global_offset: int | None = None
        direct_match = re.fullmatch(r"deref:ds:0x([0-9a-fA-F]+)", location)
        if direct_match is not None:
            global_offset = int(direct_match.group(1), 16)
        else:
            linear_match = re.fullmatch(
                r"deref:Add\(Mul\(reg:ds,const:16\),const:(-?[0-9]+)\)",
                location,
            )
            if linear_match is not None:
                global_offset = int(linear_match.group(1), 10)
        if isinstance(global_offset, int) and global_offset >= 0:
            global_location = f"global:{global_offset:#x}"
            if global_location in global_writes:
                continue
        filtered.add(location)
    return filtered


@cython.dataclasses.dataclass
class _PrunableSegmentScanRun8616:
    """Run state for the prunable live-out segment-write scan."""

    project: TailValidationValue
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue]
    prunable_ids: set[int] = field(default_factory=set)

    def wanted_prunable_count(self, call: TailValidationValue) -> cython.longlong:
        """Return how many preceding segment stores the call could absorb."""
        summary_entry: object
        typed_summary: object

        summary_entry = self.contextual_call_summaries.get(id(call))
        summary_obj = (
            summary_entry.get("summary")
            if isinstance(summary_entry, Mapping)
            else summary_entry
        )
        typed_summary = summary_obj if isinstance(summary_obj, CallsiteSummary8616) else None
        expected_arg_count = typed_summary.arg_count if typed_summary is not None else None
        push_arg_sources = typed_summary.push_arg_sources if typed_summary is not None else ()
        push_arg_source_count = (
            len(push_arg_sources) if isinstance(push_arg_sources, (tuple, list)) and push_arg_sources else 0
        )
        explicit_arg_count = len(_boundary_tuple_8616(getattr(call, "args", ()) or ()))
        carrier_backed_args = any(
            _expr_mentions_temp_carrier_8616(arg) for arg in iter(getattr(call, "args", ()) or ())
        )
        missing_arg_count = (
            expected_arg_count - explicit_arg_count if isinstance(expected_arg_count, int) else 0
        )
        wanted_prunable_count = max(missing_arg_count, 1 if carrier_backed_args else 0)
        if (
            isinstance(expected_arg_count, int)
            and expected_arg_count > 0
            and explicit_arg_count >= expected_arg_count
            and push_arg_source_count > 0
        ):
            wanted_prunable_count = max(wanted_prunable_count, push_arg_source_count)
        return wanted_prunable_count

    @cython.ccall
    def scan_call_backwards(self, stmt_list: list[TailValidationValue], idx: cython.longlong) -> None:
        """Collect prunable SS segment stores preceding the call at ``idx``."""
        call: object

        call = _call_from_statement_8616(stmt_list[idx])
        if call is None:
            return
        wanted = self.wanted_prunable_count(call)
        if wanted <= 0:
            return
        scan = idx - 1
        collected = 0
        while scan >= 0 and collected < wanted:
            candidate = stmt_list[scan]
            if _is_stack_carrier_temp_assignment_8616(candidate):
                scan -= 1
                continue
            if _is_value_only_assignment_8616(candidate, self.project):
                scan -= 1
                continue
            assignments = list(_iter_assignment_nodes_8616(candidate))
            if len(assignments) == 1 and not _contains_call_8616(candidate):
                lhs, _rhs = _assignment_lhs_rhs_8616(assignments[0])
                if _looks_like_ss_segment_store_8616(lhs, self.project):
                    self.prunable_ids.add(id(assignments[0]))
                    collected += 1
                    scan -= 1
                    continue
            break

    @cython.ccall
    def scan_stmt_children(self, stmt: TailValidationValue) -> None:
        """Recurse into the statement's nested statement lists."""
        child: object
        else_node: object
        nested_statements: object
        _cond: object
        attr: object

        nested_statements = getattr(stmt, "statements", None)
        if isinstance(nested_statements, (list, tuple)):
            self.scan_statements(nested_statements)
        else_node = getattr(stmt, "else_node", None)
        if else_node is not None:
            self.scan_statements(getattr(else_node, "statements", ()) or ())
        for attr in ("body", "initializer", "iterator"):
            child = getattr(stmt, attr, None)
            if child is not None:
                self.scan_statements(getattr(child, "statements", ()) or ())
        if isinstance(stmt, CIfElse):
            for _cond, child in _boundary_tuple_8616(stmt.condition_and_nodes or ()):
                self.scan_statements(getattr(child, "statements", ()) or ())

    @cython.ccall
    def scan_statements(self, statements: Sequence[TailValidationValue]) -> None:
        """Scan one statement list for calls and nested statement lists."""
        idx: object
        stmt: object

        stmt_list = list(statements or ())
        for idx, stmt in enumerate(stmt_list):
            self.scan_call_backwards(stmt_list, idx)
            self.scan_stmt_children(stmt)


@cython.ccall
def _prunable_live_out_segment_write_ids_8616(
    root: TailValidationValue,
    project: TailValidationValue,
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue],
) -> set[int]:
    run = _PrunableSegmentScanRun8616(
        project=project,
        contextual_call_summaries=contextual_call_summaries,
    )
    if isinstance(root, CStatements):
        run.scan_statements(root.statements or ())
    else:
        run.scan_statements((root,))
    return run.prunable_ids

@cython.ccall
def _capstone_block_call_targets_8616(
    project: TailValidationValue,
    factory: TailValidationValue,
    block_addr: cython.longlong,
    linked_base: TailValidationValue,
    image_end: TailValidationValue,
) -> list[int]:
    """Collect resolved direct call targets from one lifted block."""
    insn: object

    targets: list[cython.longlong] = []
    try:
        block = factory.block(block_addr, opt_level=0)
    except Exception:
        return targets
    for insn in getattr(getattr(block, "capstone", None), "insns", ()) or ():
        if str(getattr(insn, "mnemonic", "") or "").lower() != "call":
            continue
        target = _direct_capstone_call_target_8616(insn)
        if not isinstance(target, int):
            continue
        resolved = normalize_x86_16_direct_call_target_8616(target, linked_base, image_end)
        if isinstance(resolved, int) and not _target_addr_is_stack_probe_helper_8616(project, resolved):
            targets.append(resolved)
    return targets


@cython.ccall
def _collect_direct_capstone_call_targets_impl_8616(function: TailValidationValue) -> tuple[cython.longlong, ...]:
    """Collect resolved call targets across all function blocks."""
    factory: object
    linked_base: object
    main_object: object
    max_addr: object
    project: object
    block_addr: object

    project = getattr(function, "project", None)
    if project is None or getattr(getattr(project, "arch", None), "name", None) != "86_16":
        return ()
    main_object = getattr(getattr(project, "loader", None), "main_object", None)
    linked_base = getattr(main_object, "linked_base", None)
    max_addr = getattr(main_object, "max_addr", None)
    image_end = linked_base + max_addr + 1 if isinstance(linked_base, int) and isinstance(max_addr, int) else None
    factory = getattr(project, "factory", None)
    if factory is None:
        return ()
    targets: list[cython.longlong] = []
    for block_addr in sorted(getattr(function, "block_addrs_set", ()) or ()):
        targets.extend(
            _capstone_block_call_targets_8616(project, factory, block_addr, linked_base, image_end)
        )
    return tuple(targets)


@cython.ccall
def _collect_direct_capstone_call_targets_for_function(function: TailValidationValue) -> tuple[int, ...]:
    return _collect_direct_capstone_call_targets_impl_8616(function)



def _direct_capstone_call_target_8616(insn: TailValidationValue) -> int | None:
    def _impl() -> int | None:
        capstone_insn: object
        operands: object
        token: object
        capstone_insn = getattr(insn, "insn", None)
        operands = getattr(capstone_insn, "operands", None)
        if operands:
            operand = operands[0]
            if getattr(operand, "type", None) == 2 and isinstance(getattr(operand, "imm", None), int):
                return int(operand.imm)
        op_str = str(getattr(insn, "op_str", "") or "").strip().lower()
        if not op_str or "[" in op_str or any(ch.isalpha() for ch in iter(op_str) if ch not in "xabcdef"):
            return None
        for token in re.split(r"[\s,:]+", op_str):
            if not token:
                continue
            try:
                return int(token, 0)
            except ValueError:
                continue
        return None

    return _impl()


@cython.ccall
def _maybe_add_coarse_conditions_8616(
    node: TailValidationValue, project: TailValidationValue, conditions: set[str], mode: str
) -> None:
    value: object
    attr: object
    if mode != "coarse" or _is_control_flow_node(node):
        return
    for attr in ("condition", "cond"):
        value = getattr(node, attr, None)
        if value is not None:
            conditions.add(_expr_fingerprint(value, project))


@cython.dataclasses.dataclass
class _ControlFlowEffectRun8616:
    """Run state for recording one control-flow node's typed effects."""

    node: TailValidationValue
    project: TailValidationValue
    mode: str
    observed_locations: set[str]
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue]
    contextual_call_fingerprints: Mapping[cython.longlong, str]
    expected_helper_call_counts: Counter[str]
    contextual_condition_fingerprints: Mapping[cython.longlong, str]
    normalized_loop_conditions: Mapping[cython.longlong, str]
    canonical_loop_node_ids: Collection[cython.longlong]
    canonical_loop_body_suppressed_write_ids: Mapping[cython.longlong, frozenset[cython.longlong]]
    prunable_segment_write_ids: set[int]
    conditions: set[str]
    control_flow_effects: set[str]
    adjacent_temporary_definitions: _AdjacentTemporaryIndex8616 = field(default_factory=dict)

    @cython.ccall
    def _observable_body_write_locations(
        self,
        body: TailValidationValue,
        suppressed_write_ids: Collection[cython.longlong],
    ) -> tuple[str, ...]:
        child: object
        location: object
        locations: set[str] = set()
        for child in _iter_c_nodes_deep_8616(body):
            if (
                not isinstance(child, CAssignment)
                or id(child) in self.prunable_segment_write_ids
                or id(child) in suppressed_write_ids
            ):
                continue
            for location in _assignment_write_locations_8616(
                getattr(child, "lhs", None),
                self.project,
                self.adjacent_temporary_definitions.get(id(child), {}),
            ):
                if location.startswith("reg:"):
                    if self.mode == "coarse" or location in self.observed_locations:
                        locations.add(location)
                elif location.startswith(("stack:", "stack_slot:")):
                    if include_x86_16_tail_validation_stack_write(
                        location,
                        mode=self.mode,
                        observed_locations=self.observed_locations,
                    ):
                        locations.add(location)
                elif location.startswith(("global:", "deref:")):
                    locations.add(location)
        return _sorted_unique(locations)

    @cython.ccall
    def _record_loop_body_writes(
        self,
        kind: str,
        cond_fp: str,
        body: TailValidationValue,
        loop_id: cython.longlong,
    ) -> None:
        body_writes = self._observable_body_write_locations(
            body,
            self.canonical_loop_body_suppressed_write_ids.get(loop_id, frozenset()),
        )
        if not body_writes:
            return
        writes_fp = ",".join(body_writes)
        self.control_flow_effects.add(f"{kind}-body-writes:{cond_fp}:{writes_fp}")

    @cython.ccall
    def _observable_body_call_fingerprints(self, body: TailValidationValue) -> tuple[str, ...]:
        callsite_addr: object
        child: object
        fingerprint: object
        node_id: object
        entries: list[tuple[str, int | None, cython.longlong]] = []
        located_fingerprints: set[str] = set()
        for child in _iter_observable_call_nodes_for_validation_8616(body):
            if _is_runtime_segment_helper_call_8616(child) or _is_structured_c_intrinsic_call_8616(child):
                continue
            fingerprint = _call_effect_fingerprint_8616(
                child,
                self.project,
                contextual_call_summaries=self.contextual_call_summaries,
                contextual_call_fingerprints=self.contextual_call_fingerprints,
            )
            if _helper_call_fingerprint_targets_stack_probe_8616(self.project, fingerprint):
                continue
            callsite_addr = _call_identity_callsite_addr_8616(child, self.contextual_call_summaries.get(id(child)))
            if isinstance(callsite_addr, int):
                located_fingerprints.add(fingerprint)
            entries.append((fingerprint, callsite_addr, id(child)))

        calls: list[str] = []
        seen_callsite_keys: set[tuple[cython.longlong, str]] = set()
        seen_node_ids: set[cython.longlong] = set()
        for fingerprint, callsite_addr, node_id in entries:
            if isinstance(callsite_addr, int):
                key = (callsite_addr, fingerprint)
                if key in seen_callsite_keys:
                    continue
                seen_callsite_keys.add(key)
            else:
                if fingerprint in located_fingerprints:
                    continue
                if node_id in seen_node_ids:
                    continue
                seen_node_ids.add(node_id)
            calls.append(fingerprint)
        collapsed_calls = _collapse_mixed_addr_name_addr_duplicates_8616(calls)
        return _cap_helper_call_fingerprints_to_expected_8616(self.project, collapsed_calls, self.expected_helper_call_counts)

    @cython.ccall
    def _record_body_calls(self, kind: str, cond_fp: str, body: TailValidationValue) -> None:
        body_calls = self._observable_body_call_fingerprints(body)
        if not body_calls:
            return
        self.control_flow_effects.add(f"{kind}-body-calls:{cond_fp}:{','.join(body_calls)}")

    @cython.ccall
    def _condition_fp(self, cond: TailValidationValue) -> str:
        return self.contextual_condition_fingerprints.get(
            id(cond), _expr_fingerprint(cond, self.project)
        )

    @cython.ccall
    def _loop_condition_fp(self, node: TailValidationValue) -> str:
        cond = node.condition
        return self.normalized_loop_conditions.get(
            id(node), self._condition_fp(cond)
        )

    @cython.ccall
    def _record_loop_effect(self, node: TailValidationValue, base_kind: str) -> None:
        cond_fp = self._loop_condition_fp(node)
        loop_kind = "loop" if id(node) in self.canonical_loop_node_ids else base_kind
        self.control_flow_effects.add(f"{loop_kind}:{cond_fp}")
        # Dynamic angr/codegen compatibility boundary.
        self._record_body_calls(loop_kind, cond_fp, node.body)
        self._record_loop_body_writes(loop_kind, cond_fp, node.body, id(node))
        if self.mode == "live_out":
            self.conditions.add(cond_fp)

    @cython.ccall
    def _if_else_arm(self, node: TailValidationValue) -> cython.bint:
        cond_fp: object
        normalized_cond: object
        _child: object
        cond: object
        idx: object
        if (
            identical_assignment_arm_condition_8616(
                node,
                self.project,
                _TAIL_VALIDATION_EXPRESSION_CALLBACKS_8616,
            )
            is not None
        ):
            return False
        pairs = _boundary_tuple_8616(node.condition_and_nodes or ())
        for idx, (cond, _child) in enumerate(pairs):
            normalized_cond = _normalized_if_chain_condition_8616(pairs, idx, node.codegen)
            if normalized_cond is not None:
                cond = normalized_cond
            cond_fp = self.contextual_condition_fingerprints.get(id(cond), _expr_fingerprint(cond, self.project))
            self.control_flow_effects.add(f"if:{cond_fp}")
            self._record_body_calls("if", cond_fp, _child)
            if self.mode == "live_out":
                self.conditions.add(cond_fp)
        if node.else_node is not None:
            self.control_flow_effects.add("if:else")
            # Dynamic angr/codegen compatibility boundary.
            self._record_body_calls("if-else", "else", node.else_node)
        return True

    @cython.ccall
    def _if_break_arm(self, node: TailValidationValue) -> cython.bint:
        cond_fp = self._condition_fp(node.condition)
        self.control_flow_effects.add(f"ifbreak:{cond_fp}")
        if self.mode == "live_out":
            self.conditions.add(cond_fp)
        return True

    @cython.ccall
    def _do_while_arm(self, node: TailValidationValue) -> cython.bint:
        cond_fp = self._loop_condition_fp(node)
        self.control_flow_effects.add(f"dowhile:{cond_fp}")
        # Dynamic angr/codegen compatibility boundary.
        self._record_body_calls("dowhile", cond_fp, node.body)
        self._record_loop_body_writes("dowhile", cond_fp, node.body, id(node))
        if self.mode == "live_out":
            self.conditions.add(cond_fp)
        return True

    @cython.ccall
    def _switch_arm(self, node: TailValidationValue) -> cython.bint:
        case_body: object
        case_value: object
        switch_fp = _expr_fingerprint(node.switch, self.project)
        self.control_flow_effects.add(f"switch:{switch_fp}")
        if self.mode == "live_out":
            self.conditions.add(switch_fp)
        # Dynamic angr/codegen compatibility boundary.
        for case_value, case_body in _switch_case_items_8616(node.cases):
            case_fp = _switch_case_fingerprint(case_value, self.project)
            self.control_flow_effects.add(f"case:{case_fp}")
            self._record_body_calls("case", case_fp, case_body)
        if node.default is not None:
            self.control_flow_effects.add("case:default")
            # Dynamic angr/codegen compatibility boundary.
            self._record_body_calls("case-default", "default", node.default)
        return True

    @cython.ccall
    def run(self) -> cython.bint:
        """Record supported control-flow observables and report recognition."""
        node = self.node
        if isinstance(node, CIfElse):
            return self._if_else_arm(node)
        if isinstance(node, CIfBreak):
            return self._if_break_arm(node)
        if isinstance(node, (CWhileLoop, CForLoop)):
            base_kind = "while" if isinstance(node, CWhileLoop) else "for"
            self._record_loop_effect(node, base_kind)
            return True
        if isinstance(node, CDoWhileLoop):
            return self._do_while_arm(node)
        if isinstance(node, CSwitchCase):
            return self._switch_arm(node)
        if isinstance(node, CGoto):
            self.control_flow_effects.add(goto_target_effect_token_8616(node))
            return True
        if isinstance(node, CBreak):
            self.control_flow_effects.add("break")
            return True
        if isinstance(node, CContinue):
            self.control_flow_effects.add("continue")
            return True
        return False


@cython.ccall
def _process_control_flow_node_8616(
    node: TailValidationValue,
    *,
    project: TailValidationValue,
    mode: str,
    observed_locations: set[str],
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue],
    contextual_call_fingerprints: Mapping[cython.longlong, str],
    expected_helper_call_counts: Counter[str],
    contextual_condition_fingerprints: Mapping[cython.longlong, str],
    normalized_loop_conditions: Mapping[cython.longlong, str],
    canonical_loop_node_ids: Collection[cython.longlong],
    canonical_loop_body_suppressed_write_ids: Mapping[cython.longlong, frozenset[cython.longlong]],
    prunable_segment_write_ids: set[int],
    conditions: set[str],
    control_flow_effects: set[str],
    adjacent_temporary_definitions: _AdjacentTemporaryIndex8616 | None = None,
) -> cython.bint:
    run = _ControlFlowEffectRun8616(
        node=node,
        project=project,
        mode=mode,
        observed_locations=observed_locations,
        contextual_call_summaries=contextual_call_summaries,
        contextual_call_fingerprints=contextual_call_fingerprints,
        expected_helper_call_counts=expected_helper_call_counts,
        contextual_condition_fingerprints=contextual_condition_fingerprints,
        normalized_loop_conditions=normalized_loop_conditions,
        canonical_loop_node_ids=canonical_loop_node_ids,
        canonical_loop_body_suppressed_write_ids=canonical_loop_body_suppressed_write_ids,
        prunable_segment_write_ids=prunable_segment_write_ids,
        conditions=conditions,
        control_flow_effects=control_flow_effects,
    )
    run.adjacent_temporary_definitions = adjacent_temporary_definitions or {}
    return run.run()

@cython.dataclasses.dataclass
class _TailValidationNodeRun8616:
    """Run state for one structured node's validation-visible effects."""

    node: TailValidationValue
    project: TailValidationValue
    mode: str
    observed_locations: set[str]
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue]
    contextual_call_fingerprints: Mapping[cython.longlong, str]
    expected_helper_call_counts: Counter[str]
    contextual_condition_fingerprints: Mapping[cython.longlong, str]
    normalized_loop_conditions: Mapping[cython.longlong, str]
    canonical_loop_node_ids: Collection[cython.longlong]
    canonical_loop_body_suppressed_write_ids: Mapping[cython.longlong, frozenset[cython.longlong]]
    prunable_segment_write_ids: set[int]
    helper_calls: list[str]
    helper_call_node_ids: set[int]
    helper_callsite_keys: set[int]
    helper_callsite_fingerprints: set[str]
    register_writes: set[str]
    stack_writes: set[str]
    global_writes: set[str]
    segmented_writes: set[str]
    returns: set[str]
    conditions: set[str]
    control_flow_effects: set[str]
    adjacent_temporary_definitions: _AdjacentTemporaryIndex8616 = field(default_factory=dict)

    @cython.ccall
    def _record_helper_call(self, call_node: TailValidationValue) -> None:
        summary: object
        if _is_runtime_segment_helper_call_8616(call_node) or _is_structured_c_intrinsic_call_8616(call_node):
            return
        summary = self.contextual_call_summaries.get(id(call_node))
        if _call_node_is_stack_probe_helper_8616(self.project, call_node, summary):
            return
        fingerprint = _call_effect_fingerprint_8616(
            call_node,
            self.project,
            contextual_call_summaries=self.contextual_call_summaries,
            contextual_call_fingerprints=self.contextual_call_fingerprints,
        )
        if _helper_call_fingerprint_targets_stack_probe_8616(self.project, fingerprint):
            return
        normalized_fingerprint = _normalize_helper_call_fingerprint_8616(self.project, fingerprint)
        canonical_fingerprint = _canonicalize_helper_call_fingerprint_for_compare_8616(
            str(normalized_fingerprint or fingerprint)
        )
        node_id = id(call_node)
        if node_id in self.helper_call_node_ids:
            return
        self.helper_call_node_ids.add(node_id)
        callsite_addr = _call_identity_callsite_addr_8616(call_node, summary)
        if isinstance(callsite_addr, int):
            # A machine-code callsite represents one call even when angr
            # materializes multiple AST nodes or changes the target spelling.
            if callsite_addr in self.helper_callsite_keys:
                return
            self.helper_callsite_keys.add(callsite_addr)
            self.helper_callsite_fingerprints.add(canonical_fingerprint)
        else:
            if canonical_fingerprint in self.helper_callsite_fingerprints:
                return
            if fingerprint in {"<indirect>", "name:<indirect>", "<unknown-call>"} and (
                _helper_call_fingerprints_satisfy_expected_8616(self.project, self.helper_calls, self.expected_helper_call_counts)
            ):
                return
        self.helper_calls.append(fingerprint)

    @cython.ccall
    def _return_arm(self, node: TailValidationValue) -> None:
        call_node: object
        # Dynamic angr/codegen compatibility boundary.
        for call_node in _iter_observable_call_nodes_for_validation_8616(node.retval):
            self._record_helper_call(call_node)
        # Dynamic angr/codegen compatibility boundary.
        retval = node.retval
        if _active_codegen_return_value_is_unobserved_8616(self.project):
            self.returns.add("none")
        else:
            self.returns.add(_expr_fingerprint(retval, self.project))
        self.control_flow_effects.add("return")

    @cython.ccall
    def _record_assignment_location(self, node: TailValidationValue, location: str) -> None:
        if location.startswith("reg:"):
            if self.mode == "coarse" or location in self.observed_locations:
                self.register_writes.add(location)
            return
        if location.startswith(("stack:", "stack_slot:")):
            if include_x86_16_tail_validation_stack_write(
                location, mode=self.mode, observed_locations=self.observed_locations
            ):
                self.stack_writes.add(location)
                if isinstance(self.observed_locations, StackObservedLocations8616):
                    value = node.rhs
                    definitions = self.adjacent_temporary_definitions.get(id(node), {})
                    if definitions:
                        value = _through_adjacent_temporaries_8616(value, definitions)
                    self.observed_locations.record_write(location, _expr_fingerprint(value, self.project))
            return
        if location.startswith("global:"):
            self.global_writes.add(location)
            return
        if location.startswith("deref:"):
            if self.mode == "live_out" and (
                _is_dynamic_dirty_ss_location_8616(location)
                or _lhs_aliases_dynamic_stack_frame_8616(node.lhs, self.project)
            ):
                return
            self.segmented_writes.add(location)

    @cython.ccall
    def _assignment_arm(self, node: TailValidationValue) -> None:
        call_node: object
        location: object
        if id(node) in self.prunable_segment_write_ids:
            return
        tags = node.tags
        if isinstance(tags, Mapping) and tags.get("inertia_software_interrupt_status_output_8616") is True:
            # Lowering exposes FLAGS already produced by the owning INT.
            # Keep this assignment visible to def-use validation, but do
            # not count its C projection as a new machine-code effect.
            return
        # Dynamic angr/codegen compatibility boundary.
        for call_node in _iter_observable_call_nodes_for_validation_8616(node.rhs):
            self._record_helper_call(call_node)
        for location in _assignment_write_locations_8616(
            node.lhs,
            self.project,
            self.adjacent_temporary_definitions.get(id(node), {}),
        ):
            self._record_assignment_location(node, location)

    @cython.ccall
    def run(self) -> None:
        """Record this node's validation-visible call, write, return, and flow effects."""
        call_node: object
        node = self.node
        if isinstance(node, CFunctionCall):
            for call_node in _iter_observable_call_nodes_for_validation_8616(node):
                self._record_helper_call(call_node)
            return
        if isinstance(node, CReturn):
            self._return_arm(node)
            return
        if isinstance(node, CAssignment):
            self._assignment_arm(node)
            return
        _process_control_flow_node_8616(
            node,
            project=self.project,
            mode=self.mode,
            observed_locations=self.observed_locations,
            contextual_call_summaries=self.contextual_call_summaries,
            contextual_call_fingerprints=self.contextual_call_fingerprints,
            expected_helper_call_counts=self.expected_helper_call_counts,
            contextual_condition_fingerprints=self.contextual_condition_fingerprints,
            normalized_loop_conditions=self.normalized_loop_conditions,
            canonical_loop_node_ids=self.canonical_loop_node_ids,
            canonical_loop_body_suppressed_write_ids=self.canonical_loop_body_suppressed_write_ids,
            prunable_segment_write_ids=self.prunable_segment_write_ids,
            conditions=self.conditions,
            control_flow_effects=self.control_flow_effects,
            adjacent_temporary_definitions=self.adjacent_temporary_definitions,
        )


@cython.ccall
def _process_tail_validation_node_8616(
    node: TailValidationValue,
    *,
    project: TailValidationValue,
    mode: str,
    observed_locations: set[str],
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue],
    contextual_call_fingerprints: Mapping[cython.longlong, str],
    expected_helper_call_counts: Counter[str],
    contextual_condition_fingerprints: Mapping[cython.longlong, str],
    normalized_loop_conditions: Mapping[cython.longlong, str],
    canonical_loop_node_ids: Collection[cython.longlong],
    canonical_loop_body_suppressed_write_ids: Mapping[cython.longlong, frozenset[cython.longlong]],
    prunable_segment_write_ids: set[int],
    helper_calls: list[str],
    helper_call_node_ids: set[int],
    helper_callsite_keys: set[int],
    helper_callsite_fingerprints: set[str],
    register_writes: set[str],
    stack_writes: set[str],
    global_writes: set[str],
    segmented_writes: set[str],
    returns: set[str],
    conditions: set[str],
    control_flow_effects: set[str],
    adjacent_temporary_definitions: _AdjacentTemporaryIndex8616 | None = None,
) -> None:
    """Collect one structured node's validation-visible semantic effects."""

    node_run = _TailValidationNodeRun8616(
        node=node,
        project=project,
        mode=mode,
        observed_locations=observed_locations,
        contextual_call_summaries=contextual_call_summaries,
        contextual_call_fingerprints=contextual_call_fingerprints,
        expected_helper_call_counts=expected_helper_call_counts,
        contextual_condition_fingerprints=contextual_condition_fingerprints,
        normalized_loop_conditions=normalized_loop_conditions,
        canonical_loop_node_ids=canonical_loop_node_ids,
        canonical_loop_body_suppressed_write_ids=canonical_loop_body_suppressed_write_ids,
        prunable_segment_write_ids=prunable_segment_write_ids,
        helper_calls=helper_calls,
        helper_call_node_ids=helper_call_node_ids,
        helper_callsite_keys=helper_callsite_keys,
        helper_callsite_fingerprints=helper_callsite_fingerprints,
        register_writes=register_writes,
        stack_writes=stack_writes,
        global_writes=global_writes,
        segmented_writes=segmented_writes,
        returns=returns,
        conditions=conditions,
        control_flow_effects=control_flow_effects,
    )
    node_run.adjacent_temporary_definitions = adjacent_temporary_definitions or {}
    node_run.run()

def _build_tail_validation_stage_rows_8616(
    *,
    scanned_count: cython.longlong,
    structuring: Mapping[str, TailValidationValue],
    postprocess: Mapping[str, TailValidationValue],
) -> tuple[list[dict[str, TailValidationValue]], int, int, int, int]:
    def _impl() -> tuple[list[dict[str, TailValidationValue]], cython.longlong, cython.longlong, cython.longlong, cython.longlong]:
        stage_name: object
        stage_summary: object
        stage_rows: list[dict[str, TailValidationValue]] = []
        total_changed = total_missing = total_unknown = total_coverage = 0
        for stage_name, stage_summary in (("structuring", structuring), ("postprocess", postprocess)):
            changed_count = int(stage_summary.get("changed_count", 0) or 0)
            stable_count = int(stage_summary.get("stable_count", 0) or 0)
            conditional_count = int(stage_summary.get("conditional_count", 0) or 0)
            refused_count = int(stage_summary.get("refused_count", 0) or 0)
            unknown_count = int(stage_summary.get("unknown_count", 0) or 0)
            missing_count = int(stage_summary.get("missing_count", 0) or 0)
            coverage_count = int(stage_summary.get("coverage_count", stable_count + changed_count + unknown_count) or 0)
            total_changed += changed_count
            total_missing += missing_count
            total_unknown += unknown_count
            total_coverage += coverage_count
            stage_rows.append(
                {
                    "stage": stage_name,
                    "changed_count": changed_count,
                    "stable_count": stable_count,
                    "conditional_count": conditional_count,
                    "refused_count": refused_count,
                    "unknown_count": unknown_count,
                    "missing_count": missing_count,
                    "coverage_count": coverage_count,
                    "changed_rate": 0.0 if scanned_count == 0 else round(changed_count / scanned_count, 6),
                    "coverage_rate": 0.0 if scanned_count == 0 else round(coverage_count / scanned_count, 6),
                    "mode_counts": dict(stage_summary.get("mode_counts", {}) or {}),
                    "top_verdicts": _boundary_list_8616(stage_summary.get("top_verdicts", []) or []),
                }
            )
        return stage_rows, total_changed, total_missing, total_unknown, total_coverage

    return _impl()


@cython.ccall
def _tail_validation_headline_8616(severity: str, scanned_count: cython.longlong, changed_function_count: cython.longlong) -> str:
    if scanned_count == 0:
        return "whole-tail validation: no functions scanned"
    if severity == "clean":
        return f"whole-tail validation clean across {scanned_count} functions"
    if severity == "uncollected":
        return f"whole-tail validation not collected across {scanned_count} functions"
    if severity == "partial":
        return f"whole-tail validation failed across {scanned_count} functions"
    if severity == "unknown":
        return f"whole-tail validation incomplete across {scanned_count} functions"
    if operator.eq(severity, EntryPremiseStatus8616.CONDITIONAL.value):
        return f"whole-tail validation conditional across {scanned_count} functions"
    if operator.eq(severity, EntryPremiseStatus8616.REFUSED.value):
        return f"whole-tail validation refused across {scanned_count} functions"
    return f"whole-tail validation failed across {changed_function_count} functions"


@cython.ccall
def _def_use_node_call_summary_8616(
    node: TailValidationValue,
    summary_map: Mapping[cython.longlong, TailValidationValue],
    inventory: Mapping[cython.longlong, CallsiteSummary8616],
) -> CallsiteSummary8616 | None:
    """Resolve a node's callsite summary, hard-failing on tag conflicts."""
    summary: object
    tagged_callsite_addr: object

    summary = summary_map.get(id(node))
    tagged_callsite_addr = structured_callsite_addr_8616(node)
    if isinstance(summary, CallsiteSummary8616):
        if (
            tagged_callsite_addr is not None
            and operator.ne(tagged_callsite_addr, summary.callsite_addr)
        ):
            raise PipelineHardError(
                "structured call output identity conflicts with typed summary: "
                f"tag={tagged_callsite_addr:#x} summary={summary.callsite_addr:#x}"
            )
        return summary
    if tagged_callsite_addr is not None:
        summary = inventory.get(tagged_callsite_addr)
    return summary if isinstance(summary, CallsiteSummary8616) else None


def _def_use_call_output_facts_8616(
    raw_facts: TailValidationValue,
) -> dict[int, list[CallOutputStackObjectFact8616]]:
    """Group proven stack-object facts by callsite address."""
    fact: object

    facts = tuple(
        fact
        for fact in builtins.iter(_boundary_tuple_8616(raw_facts))
        if isinstance(fact, CallOutputStackObjectFact8616)
        and fact.boundary_offset > fact.base_offset
    )
    facts_by_callsite: dict[cython.longlong, list[CallOutputStackObjectFact8616]] = {}
    for fact in facts:
        facts_by_callsite.setdefault(fact.callsite_addr, []).append(fact)
    return facts_by_callsite


def _def_use_call_output_definitions_8616(
    codegen: TailValidationValue,
    query_index: StructuredAstQueryIndex8616 | None = None,
    root: TailValidationValue | None = None,
) -> dict[int, tuple[DefUseCallOutputDefinition8616, ...]]:
    """Join lowering-owned output facts to exact current structured calls.

    Structuring may regenerate a call node after Lowering records its output
    object. Reconnect that clone only through the typed machine-call tag and
    authoritative callsite inventory; target names and AST order are not
    evidence of identity. ``root`` is the tree ``query_index`` was built for:
    the codegen's own tree, or the logical view the call-input validator hands
    back once it verified call contexts (a copy that replaces each call
    context by its original call). The codegen tree is read only when no root
    is supplied; definitions are keyed by the call nodes of that same tree.
    """
    summary: object
    node: object
    try:
        raw_facts = codegen._inertia_call_output_stack_object_facts_8616
        summary_map = codegen._inertia_callsite_summaries
    except AttributeError:
        return {}
    # This optional publication belongs to the dynamic angr code generator.
    written_ranges = getattr(codegen, "_inertia_callee_written_frame_ranges_8616", ())
    if root is None:
        try:
            root = codegen.cfunc.statements
        except AttributeError:
            return {}
    if query_index is not None:
        query_index.require_root(root)
    if not isinstance(summary_map, Mapping):
        return {}
    inventory = callsite_summary_inventory_8616(codegen)
    facts_by_callsite = _def_use_call_output_facts_8616(raw_facts)
    ranges_by_callsite = _def_use_callee_written_ranges_8616(written_ranges)
    definitions: dict[cython.longlong, tuple[DefUseCallOutputDefinition8616, ...]] = {}
    nodes = query_index.nodes if query_index is not None else _iter_c_nodes_deep_8616(root)
    for node in nodes:
        if not isinstance(node, CFunctionCall):
            continue
        call_node_id = id(node)
        summary = _def_use_node_call_summary_8616(node, summary_map, inventory)
        if summary is None:
            continue
        call_definitions = tuple(
            DefUseCallOutputDefinition8616(
                base_offset=fact.base_offset,
                width=fact.boundary_offset - fact.base_offset,
            )
            for fact in (
                *facts_by_callsite.get(summary.callsite_addr, ()),
                *ranges_by_callsite.get(summary.callsite_addr, ()),
            )
        )
        if call_definitions:
            definitions[call_node_id] = call_definitions
    return definitions


def _def_use_callee_written_ranges_8616(
    written_ranges: TailValidationValue,
) -> dict[cython.longlong, list[CalleeWrittenFrameRange8616]]:
    """Group the frame ranges callees may write through BP-address arguments by callsite address."""
    ranges: dict[cython.longlong, list[CalleeWrittenFrameRange8616]] = {}
    for written in builtins.iter(_boundary_tuple_8616(written_ranges)):
        if (
            isinstance(written, CalleeWrittenFrameRange8616)
            and written.base_offset < 0
            and written.boundary_offset > written.base_offset
        ):
            ranges.setdefault(written.callsite_addr, []).append(written)
    return ranges


@cython.ccall
def _def_use_entry_registers_8616(codegen: TailValidationValue) -> tuple[object, ...]:
    """Return explicit function arguments available at the C entry boundary."""
    arg_list: object
    try:
        arg_list = codegen.cfunc.arg_list
    except AttributeError:
        return ()
    if arg_list is None:
        return ()
    try:
        return tuple(cast(Iterable[object], arg_list))
    except TypeError:
        return ()


#: Identity-pinned evidence per IR artifact object. The artifact is immutable
#: and the entry pins it, so a recycled id can never alias a live artifact.
_MACHINE_UNINITIALIZED_READS_CACHE_8616: dict[cython.longlong, tuple[object, MachineUninitializedStackReads8616]] = {}
_MACHINE_UNINITIALIZED_READS_CACHE_LIMIT_8616 = 64


@cython.ccall
def _def_use_machine_uninitialized_reads_8616(codegen: TailValidationValue) -> object:
    """Return the IR owner's machine-uninitialized frame reads of the codegen's artifact."""
    artifact: object
    cached: object
    try:
        artifact = codegen._inertia_vex_ir_artifact
    except AttributeError:
        return None
    if not isinstance(artifact, IRFunctionArtifact):
        return None
    cached = _MACHINE_UNINITIALIZED_READS_CACHE_8616.get(id(artifact))
    if cached is not None and cached[0] is artifact:
        return cached[1]
    evidence = collect_machine_uninitialized_stack_reads_8616(artifact)
    if len(_MACHINE_UNINITIALIZED_READS_CACHE_8616) >= _MACHINE_UNINITIALIZED_READS_CACHE_LIMIT_8616:
        _MACHINE_UNINITIALIZED_READS_CACHE_8616.clear()
    _MACHINE_UNINITIALIZED_READS_CACHE_8616[id(artifact)] = (artifact, evidence)
    return evidence


def _def_use_indexed_stack_read_proofs_8616(
    codegen: TailValidationValue,
    root: object,
) -> dict[int, IndexedStackReadProof8616]:
    """Collect Structuring-owned bounded-index proofs for the exact final AST."""
    try:
        raw_facts = codegen._inertia_direct_stack_move_facts_8616
    except AttributeError:
        raw_facts = ()
    direct_stack_move_facts = tuple(
        fact
        for fact in builtins.iter(_boundary_tuple_8616(raw_facts))
        if isinstance(fact, DirectStackMoveFact8616)
    )
    report = collect_indexed_stack_read_proofs_8616(
        root,
        direct_stack_move_facts=direct_stack_move_facts,
        codegen=codegen,
    )
    codegen._inertia_indexed_stack_read_proof_report_8616 = report
    if os.environ.get("INERTIA_DEBUG_INDEXED_STACK_RANGES") == "1":
        logging.getLogger(__name__).warning(
            "indexed-stack-range-proof facts=%r report=%r",
            tuple(
                (
                    fact.dst_offset,
                    fact.width,
                    fact.source_kind.value,
                    fact.source_offset,
                    fact.source_immediate,
                    fact.source_call_ins_addr,
                    fact.source_call_return_contract,
                )
                for fact in iter(direct_stack_move_facts)
            ),
            report,
        )
    return cast(dict[int, Any], report.by_read_node_id())


@cython.ccall
def _def_use_segment_register_offsets_8616(project: TailValidationValue) -> frozenset[cython.longlong]:
    """Return architectural segment-register offsets from the angr boundary."""
    register: object
    register_name: object
    try:
        registers = project.arch.registers
    except AttributeError:
        return frozenset()
    if not isinstance(registers, Mapping):
        return frozenset()
    offsets: set[cython.longlong] = set()
    for register_name in ("cs", "ds", "es", "ss"):
        register = registers.get(register_name)
        if (
            isinstance(register, (list, tuple))
            and register
            and isinstance(register[0], int)
        ):
            offsets.add(register[0])
    return frozenset(offsets)


@cython.ccall
def _def_use_entry_segment_register_offsets_8616(
    project: TailValidationValue,
    codegen: TailValidationValue,
) -> frozenset[cython.longlong]:
    """Return segment offsets proven as architectural live-ins by typed IR."""
    entry_states: object
    register: object
    register_name: object
    try:
        artifact = codegen._inertia_segment_state_artifact
    except AttributeError:
        return frozenset()
    if not isinstance(artifact, SegmentStateArtifact):
        return frozenset()
    try:
        function_addr = codegen.cfunc.addr
    except AttributeError:
        return frozenset()
    if not isinstance(function_addr, int):
        return frozenset()
    entry_states = artifact.entry_states.get(function_addr, {})
    proven_names = {
        register_name
        for register_name, state in builtins.iter(entry_states.items())
        if state.origin is SegmentOrigin.PROVEN
        and state.value_kind is SegmentValueKind8616.ARCHITECTURAL_LIVE_IN
    }
    try:
        registers = project.arch.registers
    except AttributeError:
        return frozenset()
    if not isinstance(registers, Mapping):
        return frozenset()
    offsets: set[cython.longlong] = set()
    for register_name in proven_names:
        register = registers.get(register_name)
        if isinstance(register, (list, tuple)) and register and isinstance(register[0], int):
            offsets.add(register[0])
    return frozenset(offsets)


def _def_use_stack_pointer_offsets_8616(project: TailValidationValue) -> frozenset[cython.longlong]:
    """Return the arch's stack-pointer register offsets: the SP is live-in at every entry."""
    registers: object
    try:
        registers = project.arch.registers
    except AttributeError:
        return frozenset()
    if not isinstance(registers, Mapping):
        return frozenset()
    offsets: set[cython.longlong] = set()
    for register_name in ("sp", "esp"):
        register = registers.get(register_name)
        if isinstance(register, (list, tuple)) and register and isinstance(register[0], int):
            offsets.add(register[0])
    return frozenset(offsets)


def _validate_final_control_flow_8616(
    project: TailValidationValue,
    codegen: TailValidationValue,
    root: object,
    *,
    query_index: StructuredAstQueryIndex8616 | None = None,
) -> ControlFlowValidationReport8616:
    """Join final AST reachability checks with binary-proven exit obligations."""
    shared_exits: object
    structured = validate_structured_control_flow_8616(
        root,
        query_index=query_index,
        loop_branch_facts=loop_branch_guard_facts_8616(codegen),
        condition_fingerprint=lambda condition: _expr_fingerprint(
            condition,
            project,
        ),
        condition_ir_fingerprint=lambda condition: condition_ir_semantic_fingerprint_8616(
            project, codegen, condition
        ),
        condition_fingerprint_normalizer=_canonicalize_final_branch_condition_fingerprint_8616,
        condition_storage_matcher=lambda condition, candidate, inverted: condition_storage_views_match_8616(
            project, codegen, condition, candidate, inverted,
        ),
    )
    branch_conditions = validate_materialized_branch_conditions_8616(
        codegen,
        root,
        query_index=query_index,
        condition_fingerprint=lambda condition: _expr_fingerprint(
            condition,
            project,
        ),
        condition_ir_fingerprint=lambda condition: condition_ir_semantic_fingerprint_8616(
            project,
            codegen,
            condition,
        ),
        condition_fingerprint_normalizer=_canonicalize_final_branch_condition_fingerprint_8616,
    )
    shared_exits = shared_loop_exit_report_8616(codegen)
    obligations = validate_switch_exit_obligations_8616(
        root,
        switch_exit_obligations_from_codegen_8616(codegen),
        shared_bindings=shared_exits.bindings if shared_exits is not None else (),
        fingerprint=lambda expression: shared_exit_fingerprint_8616(expression, project),
    )
    return ControlFlowValidationReport8616(
        raw_fact_count=(
            structured.raw_fact_count
            + branch_conditions.raw_fact_count
            + obligations.raw_fact_count
        ),
        normalized_fact_count=(
            structured.normalized_fact_count
            + branch_conditions.normalized_fact_count
            + obligations.normalized_fact_count
        ),
        classified_fact_count=(
            structured.classified_fact_count
            + branch_conditions.classified_fact_count
            + obligations.classified_fact_count
        ),
        materialized_count=(
            structured.materialized_count
            + branch_conditions.materialized_count
            + obligations.materialized_count
        ),
        issues=tuple(structured.issues) + tuple(branch_conditions.issues) + tuple(obligations.issues),
    )
def refresh_x86_16_final_semantic_validation_8616(
    project: TailValidationValue,
    codegen: TailValidationValue,
    *,
    persist_failures: cython.bint = True,
    include_virtual_carriers: cython.bint = False,
) -> X86_16FinalSemanticValidationReport8616:
    """Evaluate absolute semantic guards on the exact final codegen AST.

    Validation-stage comparisons can be stable even when both their baseline
    and result already contain the same lost definition or missing call. This
    refresh runs after all output mutations and promotes such absolute failures
    into the canonical ``postprocess`` snapshot. It reports only and never
    mutates the C AST. Final emission callers opt into regenerated virtual
    carriers only after all lowering and cleanup mutations have stopped.
    """
    root: object
    root = _codegen_root(codegen)
    if root is None:
        def_use_report = DefUseValidationReport8616()
        required_call_report = RequiredCallsiteValidationReport8616(
            raw_fact_count=0,
            normalized_fact_count=0,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=0,
            missing_calls=(),
        )
        callsite_multiplicity_report = CallsiteMultiplicityValidationReport8616()
        call_interface_report = CallInterfaceValidationReport8616()
        call_argument_class_report = CallArgumentClassValidationReport8616()
        function_parameter_report = FunctionParameterValidationReport8616()
        function_return_class_report = FunctionReturnClassValidationReport8616()
        control_flow_report = ControlFlowValidationReport8616()
        storage_identity_report = StorageIdentityValidationReport8616()
        required_memory_effect_report = RequiredMemoryEffectValidationReport8616()
        pointer_parameter_output_report = PointerParameterOutputValidationReport8616()
        software_interrupt_input_report = SoftwareInterruptValidationReport8616()
        return X86_16FinalSemanticValidationReport8616(
            def_use=def_use_report,
            required_calls=required_call_report,
            callsite_multiplicity=callsite_multiplicity_report,
            call_interfaces=call_interface_report,
            call_argument_classes=call_argument_class_report,
            function_parameters=function_parameter_report,
            function_return_class=function_return_class_report,
            control_flow=control_flow_report,
            storage_identities=storage_identity_report,
            required_memory_effects=required_memory_effect_report,
            pointer_parameter_outputs=pointer_parameter_output_report,
            software_interrupt_inputs=software_interrupt_input_report,
        )
    query_index = StructuredAstQueryIndex8616.build(root)
    required_call_surface = build_required_call_validation_surface_8616(
        codegen,
        root,
        query_index=query_index,
    )
    def_use_report = validate_structured_def_use_8616(
        root,
        call_output_definitions=_def_use_call_output_definitions_8616(
            codegen, query_index, root),
        indexed_stack_read_proofs=_def_use_indexed_stack_read_proofs_8616(
            codegen,
            root,
        ),
        entry_defined_stack_ranges=entry_stack_ranges_from_codegen_8616(codegen).ranges,
        machine_uninitialized_reads=_def_use_machine_uninitialized_reads_8616(codegen),
        entry_defined_registers=_def_use_entry_registers_8616(codegen),
        segment_register_offsets=_def_use_segment_register_offsets_8616(project),
        architectural_stack_pointer_offsets=_def_use_stack_pointer_offsets_8616(project),
        entry_defined_segment_register_offsets=_def_use_entry_segment_register_offsets_8616(
            project,
            codegen,
        ),
        packed_status_flag_preservation=packed_status_flag_preservation_evidence_8616(project, codegen),
        include_virtual_carriers=include_virtual_carriers,
        stack_variable_offset_resolver=lambda variable: final_c_function_machine_bp_offset_8616(
            codegen,
            variable,
        ),
    )
    # The call families judge the call each owned call-stack-input wrapper
    # makes: its original arguments, the same logical view the summary
    # collector gives them. The live tree shows only the wrapper's carriers.
    call_root = validate_call_stack_inputs_8616(codegen, root).root
    if call_root is root:
        call_query_index = query_index
        call_surface = required_call_surface
    else:
        call_query_index = StructuredAstQueryIndex8616.build(call_root)
        call_surface = build_required_call_validation_surface_8616(
            codegen,
            call_root,
            query_index=call_query_index,
        )
    required_call_report = validate_required_callsites_8616(
        codegen,
        call_root,
        query_index=call_query_index,
        surface=call_surface,
    )
    callsite_multiplicity_report = validate_required_callsite_multiplicity_8616(
        codegen,
        call_root,
    )
    call_interface_report = validate_call_interfaces_8616(
        codegen,
        call_root,
        query_index=call_query_index,
        surface=call_surface,
    )
    call_argument_class_report = validate_call_argument_classes_8616(
        codegen,
        call_root,
        query_index=call_query_index,
        surface=call_surface,
    )
    function_parameter_report = validate_function_parameters_8616(project, codegen)
    function_return_class_report = validate_function_return_class_8616(project, codegen)
    control_flow_report = _validate_final_control_flow_8616(
        project,
        codegen,
        root,
        query_index=query_index,
    )
    storage_identity_report = validate_storage_identities_8616(
        codegen,
        root,
        query_index=query_index,
    )
    required_memory_effect_report = validate_required_memory_effects_8616(project, codegen, root)
    pointer_parameter_output_report = validate_pointer_parameter_outputs_8616(
        project,
        codegen,
        root,
    )
    software_interrupt_input_report = validate_software_interrupt_inputs_8616(
        codegen,
        root,
        query_index=query_index,
    )
    report = X86_16FinalSemanticValidationReport8616(
        def_use=def_use_report,
        required_calls=required_call_report,
        callsite_multiplicity=callsite_multiplicity_report,
        call_interfaces=call_interface_report,
        call_argument_classes=call_argument_class_report,
        function_parameters=function_parameter_report,
        function_return_class=function_return_class_report,
        control_flow=control_flow_report,
        storage_identities=storage_identity_report,
        required_memory_effects=required_memory_effect_report,
        pointer_parameter_outputs=pointer_parameter_output_report,
        software_interrupt_inputs=software_interrupt_input_report,
    )
    semantic_failures = report.semantic_failures()
    if not semantic_failures or not persist_failures:
        return report
    summary_text = (
        "absolute final semantic guard failed: "
        + ", ".join(f"{family}={len(failures)}" for family, failures in builtins.iter(semantic_failures.items()))
    )
    failure_details = format_tail_semantic_failures_8616(semantic_failures)
    if failure_details:
        summary_text += "; " + "; ".join(failure_details)
    validation: dict[str, TailValidationValue] = {
        "changed": True,
        "status": "failed",
        "mode": "live_out",
        "summary_text": summary_text,
        "verdict": f"postprocess whole-tail validation [live_out] failed: {summary_text}",
    }
    snapshot_entry = persist_x86_16_tail_validation_snapshot(
        function_info=None,
        codegen=codegen,
        stage="postprocess",
        validation=validation,
    )
    snapshot_entry["semantic_failures"] = semantic_failures
    snapshot_entry["final_semantic_guard"] = report.evidence_counts()
    return report


@cython.dataclasses.dataclass
class _SummaryValidationReports8616:
    """Typed bundle of the nine validation reports for one root."""

    def_use_report: TailValidationValue
    required_call_report: TailValidationValue
    callsite_multiplicity_report: TailValidationValue
    call_interface_report: TailValidationValue
    call_argument_class_report: TailValidationValue
    function_parameter_report: TailValidationValue
    function_return_class_report: TailValidationValue
    control_flow_report: TailValidationValue
    storage_identity_report: TailValidationValue


@cython.ccall
def _unavailable_call_captures_8616(issues: tuple[CallStackInputIssue8616, ...]) -> tuple[str, ...]:
    """Retain capture refusals without treating a marker as a proven callsite."""
    failures: list[str] = []
    for issue in issues:
        if issue.reason is CallContextRefusal8616.CAPTURE_UNAVAILABLE:
            marker = "unknown" if issue.marker_site is None else f"0x{issue.marker_site:x}"
            failures.append(f"{issue.reason.value}(marker={marker})")
    return tuple(failures)


@cython.ccall
def _finish_tail_validation_summary_8616(
    summary: X86_16TailValidationSummary,
    codegen: TailValidationValue,
    cache: dict[str, TailValidationValue],
    *,
    cache_hit: cython.bint,
    cache_key: str,
) -> X86_16TailValidationSummary:
    """Emit the optional debug dump and record cache identity."""

    if os.environ.get("INERTIA_DEBUG_TV_SUMMARY", "").strip().lower() in {"1", "true", "yes", "on"}:
        import sys

        sys.stderr.write(
            "[tail-validation-summary-debug] "
            f"cache_hit={cache_hit} "
            f"helpers={summary.helper_calls!r} "
            f"registers={summary.register_writes!r} "
            f"stack={summary.stack_writes!r} "
            f"globals={summary.global_writes!r} "
            f"segmented={summary.segmented_writes!r} "
            f"conditions={summary.conditions!r} "
            f"returns={summary.returns!r} "
            f"control={summary.control_flow_effects!r} "
            f"def_use={summary.def_use_issues!r} "
            f"required_calls={summary.missing_required_calls!r} "
            f"callsite_multiplicity={summary.callsite_multiplicity_issues!r} "
            f"control_flow={summary.control_flow_issues!r} "
            f"storage_identities={summary.storage_identity_issues!r}\n"
        )
        sys.stderr.flush()
    stat_name = "hits" if cache_hit else "misses"
    cache["stats"][stat_name] = int(cache["stats"].get(stat_name, 0) or 0) + 1
    codegen._inertia_tail_validation_last_summary_cache_hit = cache_hit
    codegen._inertia_tail_validation_last_summary_cache_key = cache_key
    return summary


def _summary_validation_reports_8616(
    project: TailValidationValue,
    codegen: TailValidationValue,
    root: TailValidationValue,
    query_index: TailValidationValue,
    required_call_surface: TailValidationValue,
    architectural_inputs: CallStackInputValidation8616 | None = None,
) -> _SummaryValidationReports8616:
    """Run the nine validation passes over one structured root."""

    with span("x86_16.tail_validation.report.def_use"):
        def_use_report = validate_structured_def_use_8616(
            root,
            call_output_definitions=_def_use_call_output_definitions_8616(
                codegen, query_index, root),
            indexed_stack_read_proofs=_def_use_indexed_stack_read_proofs_8616(
                codegen,
                root,
            ),
            entry_defined_stack_ranges=entry_stack_ranges_from_codegen_8616(codegen).ranges,
            machine_uninitialized_reads=_def_use_machine_uninitialized_reads_8616(codegen),
            entry_defined_registers=_def_use_entry_registers_8616(codegen),
            segment_register_offsets=_def_use_segment_register_offsets_8616(project),
            architectural_stack_pointer_offsets=_def_use_stack_pointer_offsets_8616(project),
            entry_defined_segment_register_offsets=_def_use_entry_segment_register_offsets_8616(
                project,
                codegen,
            ),
            packed_status_flag_preservation=packed_status_flag_preservation_evidence_8616(project, codegen),
            stack_variable_offset_resolver=lambda variable: final_c_function_machine_bp_offset_8616(
                codegen,
                variable,
            ),
        )
    with span("x86_16.tail_validation.report.required_calls"):
        required_call_report = validate_required_callsites_8616(
            codegen,
            root,
            query_index=query_index,
            surface=required_call_surface,
        )
    with span("x86_16.tail_validation.report.callsite_multiplicity"):
        callsite_multiplicity_report = validate_required_callsite_multiplicity_8616(
            codegen,
            root,
        )
    with span("x86_16.tail_validation.report.call_interfaces"):
        call_interface_report = validate_call_interfaces_8616(
            codegen,
            root,
            query_index=query_index,
            surface=required_call_surface,
            architectural_inputs=architectural_inputs,
        )
    with span("x86_16.tail_validation.report.call_argument_classes"):
        call_argument_class_report = validate_call_argument_classes_8616(
            codegen,
            root,
            query_index=query_index,
            surface=required_call_surface,
        )
    with span("x86_16.tail_validation.report.function_parameters"):
        function_parameter_report = validate_function_parameters_8616(project, codegen)
    with span("x86_16.tail_validation.report.function_return_class"):
        function_return_class_report = validate_function_return_class_8616(project, codegen)
    with span("x86_16.tail_validation.report.control_flow"):
        control_flow_report = _validate_final_control_flow_8616(
            project,
            codegen,
            root,
            query_index=query_index,
        )
    with span("x86_16.tail_validation.report.storage_identities"):
        storage_identity_report = validate_storage_identities_8616(
            codegen,
            root,
            query_index=query_index,
        )
    return _SummaryValidationReports8616(
        def_use_report=def_use_report,
        required_call_report=required_call_report,
        callsite_multiplicity_report=callsite_multiplicity_report,
        call_interface_report=call_interface_report,
        call_argument_class_report=call_argument_class_report,
        function_parameter_report=function_parameter_report,
        function_return_class_report=function_return_class_report,
        control_flow_report=control_flow_report,
        storage_identity_report=storage_identity_report,
    )


@cython.dataclasses.dataclass
class _TailSummaryBuildRun8616:
    """Run state for building one tail-validation summary."""

    project: TailValidationValue
    codegen: TailValidationValue
    root: TailValidationValue
    mode: str
    boundary_context: TailValidationValue
    reports: _SummaryValidationReports8616
    helper_calls: list[str] = field(default_factory=list)
    register_writes: set[str] = field(default_factory=set)
    stack_writes: set[str] = field(default_factory=set)
    global_writes: set[str] = field(default_factory=set)
    segmented_writes: set[str] = field(default_factory=set)
    returns: set[str] = field(default_factory=set)
    conditions: set[str] = field(default_factory=set)
    control_flow_effects: set[str] = field(default_factory=set)
    helper_call_node_ids: set[int] = field(default_factory=set)
    helper_callsite_keys: set[int] = field(default_factory=set)
    helper_callsite_fingerprints: set[str] = field(default_factory=set)
    contextual_call_fingerprints: Mapping[cython.longlong, str] = field(default_factory=dict)
    contextual_call_summaries: Mapping[cython.longlong, TailValidationValue] = field(default_factory=dict)
    contextual_condition_fingerprints: Mapping[cython.longlong, str] = field(default_factory=dict)
    observed_locations: StackObservedLocations8616 = field(default_factory=StackObservedLocations8616)
    expected_helper_call_counts: Counter[str] = field(default_factory=Counter)
    prunable_segment_write_ids: set[int] = field(default_factory=set)
    split_tail_return_call_fingerprints: tuple[str, ...] | None = ()
    normalized_loop_conditions: dict[int, str] = field(default_factory=dict)
    suppressed_control_flow_nodes: set[int] = field(default_factory=set)
    canonical_loop_node_ids: set[int] = field(default_factory=set)
    canonical_loop_body_suppressed_write_ids: dict[int, frozenset[int]] = field(default_factory=dict)
    adjacent_temporary_definitions: _AdjacentTemporaryIndex8616 = field(default_factory=dict)

    @cython.ccall
    def collect_context(self, func_addr: object, summary_inventory: Mapping[int, CallsiteSummary8616] | None) -> None:
        """Resolve or reuse contextual fingerprints inside the trace span."""

        with span(
            "x86_16.tail_validation.summary.context",
            function=func_addr,
            reused_boundary=self.boundary_context is not None,
        ):
            if self.boundary_context is not None:
                self.contextual_call_fingerprints = self.boundary_context.contextual_call_fingerprints
                self.contextual_call_summaries = self.boundary_context.contextual_call_summaries
                self.contextual_condition_fingerprints = self.boundary_context.contextual_condition_fingerprints
                self.codegen._inertia_tail_validation_boundary_context_reused_8616 = (
                    # Dynamic angr/codegen compatibility boundary.
                    int(getattr(self.codegen, "_inertia_tail_validation_boundary_context_reused_8616", 0) or 0) + 1
                )
            else:
                self.contextual_call_fingerprints = build_x86_16_contextual_call_fingerprints(
                    self.root,
                    self.project,
                    summary_inventory=summary_inventory,
                )
                self.contextual_call_summaries = _build_contextual_call_summary_map(
                    self.root,
                    self.project,
                    summary_inventory,
                )
                self.contextual_condition_fingerprints = build_x86_16_contextual_condition_fingerprints(
                    self.root, self.project
                )

    @cython.ccall
    def collect_support(self, func_addr: object, summary_inventory: Mapping[int, CallsiteSummary8616] | None) -> None:
        """Collect observed locations, expected counts, and prunable writes."""

        with span("x86_16.tail_validation.summary.observed_locations", function=func_addr):
            self.observed_locations = _collect_observed_locations(
                self.root,
                self.project,
                self.mode,
                self.contextual_condition_fingerprints,
            )
        with span("x86_16.tail_validation.summary.expected_helper_counts", function=func_addr):
            self.expected_helper_call_counts = _expected_helper_call_counts_for_validation_8616(
                self.root,
                self.project,
                summary_inventory,
            )
        with span("x86_16.tail_validation.summary.prunable_segment_writes", function=func_addr):
            self.prunable_segment_write_ids = (
                _prunable_live_out_segment_write_ids_8616(self.root, self.project, self.contextual_call_summaries)
                if self.mode == "live_out"
                else set()
            )
        with span("x86_16.tail_validation.summary.adjacent_temporaries", function=func_addr):
            self.adjacent_temporary_definitions = _adjacent_temporary_definitions_8616(self.root)
        with span("x86_16.tail_validation.summary.split_tail_returns", function=func_addr):
            self.split_tail_return_call_fingerprints = (
                ()
                if _active_codegen_return_value_is_unobserved_8616(self.project)
                else _split_tail_return_call_fingerprints_8616(self.root, self.project, self.contextual_call_summaries)
            )

    @cython.ccall
    def normalize_loops(self, func_addr: object) -> None:
        """Canonicalize loop-head conditions and suppression evidence."""
        canonical_shape: object
        normalized: object
        post_body_condition: object
        node: object

        with span("x86_16.tail_validation.summary.loop_normalization", function=func_addr):
            for node in _iter_c_nodes_deep_8616(self.root):
                if isinstance(node, CDoWhileLoop):
                    post_body_condition = _do_while_post_body_condition_fingerprint_8616(node, self.project)
                    if post_body_condition is not None:
                        self.normalized_loop_conditions[id(node)] = post_body_condition
                    continue
                if not isinstance(node, (CWhileLoop, CForLoop)):
                    continue
                canonical_shape = canonical_loop_validation_shape_8616(
                    node,
                    pretest_guard=(
                        _producer_effect_pretest_guard_8616(node, self.codegen)
                        if isinstance(node, CWhileLoop) else None
                    ),
                )
                if canonical_shape is not None:
                    self.normalized_loop_conditions[id(node)] = self.contextual_condition_fingerprints.get(
                        id(canonical_shape.condition),
                        _expr_fingerprint(canonical_shape.condition, self.project),
                    )
                    self.suppressed_control_flow_nodes.update(
                        canonical_shape.suppressed_control_node_ids
                    )
                    self.canonical_loop_node_ids.add(id(node))
                    self.canonical_loop_body_suppressed_write_ids[id(node)] = (
                        canonical_shape.suppressed_body_write_node_ids
                    )
                    continue
                normalized = _extract_loop_break_guard_normalization_8616(
                    node,
                    self.project,
                    self.contextual_condition_fingerprints,
                )
                if normalized is None:
                    continue
                self.normalized_loop_conditions[id(node)] = normalized[0]
                self.suppressed_control_flow_nodes.update(normalized[1])

    @cython.ccall
    def process_nodes(self, func_addr: object) -> None:
        """Walk every node and record observable effects."""
        node: object

        with span("x86_16.tail_validation.summary.process_nodes", function=func_addr):
            for node in _iter_c_nodes_deep_8616(self.root):
                if id(node) in self.suppressed_control_flow_nodes:
                    continue
                _process_tail_validation_node_8616(
                    node,
                    project=self.project,
                    mode=self.mode,
                    observed_locations=self.observed_locations,
                    contextual_call_summaries=self.contextual_call_summaries,
                    contextual_call_fingerprints=self.contextual_call_fingerprints,
                    expected_helper_call_counts=self.expected_helper_call_counts,
                    contextual_condition_fingerprints=self.contextual_condition_fingerprints,
                    normalized_loop_conditions=self.normalized_loop_conditions,
                    canonical_loop_node_ids=self.canonical_loop_node_ids,
                    canonical_loop_body_suppressed_write_ids=(
                        self.canonical_loop_body_suppressed_write_ids
                    ),
                    prunable_segment_write_ids=self.prunable_segment_write_ids,
                    helper_calls=self.helper_calls,
                    helper_call_node_ids=self.helper_call_node_ids,
                    helper_callsite_keys=self.helper_callsite_keys,
                    helper_callsite_fingerprints=self.helper_callsite_fingerprints,
                    register_writes=self.register_writes,
                    stack_writes=self.stack_writes,
                    global_writes=self.global_writes,
                    segmented_writes=self.segmented_writes,
                    returns=self.returns,
                    conditions=self.conditions,
                    control_flow_effects=self.control_flow_effects,
                    adjacent_temporary_definitions=self.adjacent_temporary_definitions,
                )
                _maybe_add_coarse_conditions_8616(node, self.project, self.conditions, self.mode)

    def record_selector_returns(self, func_addr: object) -> None:
        """Record selector-return fingerprints, failing on classified failures."""

        selector_returns = collect_selector_return_fingerprints_8616(
            self.root,
            condition_fingerprint=lambda condition: self.contextual_condition_fingerprints.get(
                id(condition), _expr_fingerprint(condition, self.project)
            ),
            return_fingerprint=lambda value: _expr_fingerprint(value, self.project),
        )
        self.codegen._inertia_tail_validation_selector_return_stats_8616 = selector_returns.stats
        if selector_returns.stats.failure_count:
            raise PipelineHardError(
                "classified selector-return validation evidence was not materialized",
                layer="tail_validation",
                function_addr=func_addr if isinstance(func_addr, int) else None,
            )
        self.control_flow_effects.update(selector_returns.fingerprints)
        if self.split_tail_return_call_fingerprints:
            self.returns.discard("none")
            self.returns.update(self.split_tail_return_call_fingerprints)

    @cython.ccall
    def finalize(self, func_addr: object, summary_inventory: Mapping[int, CallsiteSummary8616] | None) -> X86_16TailValidationSummary:
        """Apply final contextual/fingerprint passes and emit the summary."""

        with span("x86_16.tail_validation.summary.finalize", function=func_addr):
            _append_missing_contextual_callsite_fingerprints_8616(
                self.root,
                self.project,
                self.helper_calls,
                summary_inventory,
            )
            canonical_segmented_writes = _canonicalize_segmented_write_aliases_8616(
                self.segmented_writes,
                self.global_writes,
            )
            capped_helper_calls = _cap_helper_call_fingerprints_to_expected_8616(
                self.project,
                self.helper_calls,
                self.expected_helper_call_counts,
            )
        return X86_16TailValidationSummary(
            helper_calls=capped_helper_calls,
            register_writes=_sorted_unique(self.register_writes),
            stack_writes=_sorted_unique(self.stack_writes),
            exposed_stack_values=self.observed_locations.write_fingerprints(),
            global_writes=_sorted_unique(self.global_writes),
            segmented_writes=_sorted_unique(canonical_segmented_writes),
            returns=_sorted_unique(self.returns),
            conditions=_sorted_unique(_compact_tail_validation_observables_8616("conditions", self.conditions)),
            control_flow_effects=_sorted_unique(
                _compact_tail_validation_observables_8616("control_flow_effects", self.control_flow_effects)
            ),
            def_use_issues=self.reports.def_use_report.semantic_issue_tokens(),
            def_use_machine_reads=tuple(
                dict.fromkeys(self.reports.def_use_report.machine_read_tokens())
            ),
            missing_required_calls=self.reports.required_call_report.missing_calls,
            callsite_multiplicity_issues=self.reports.callsite_multiplicity_report.issue_tokens(),
            call_interface_issues=self.reports.call_interface_report.issue_tokens(),
            unavailable_call_captures=_unavailable_call_captures_8616(
                self.reports.call_interface_report.architectural_stack_issues,
            ),
            call_argument_class_issues=self.reports.call_argument_class_report.issue_tokens(),
            function_parameter_issues=self.reports.function_parameter_report.issue_tokens(),
            function_return_class_issues=self.reports.function_return_class_report.issue_tokens(),
            control_flow_issues=self.reports.control_flow_report.issue_tokens(),
            storage_identity_issues=self.reports.storage_identity_report.issue_tokens(),
            unproven_goto_target_identities=(
                self.reports.control_flow_report.unproven_goto_target_tokens()
            ),
        )

    @cython.ccall
    def build(self) -> X86_16TailValidationSummary:
        """Run all build phases under the codegen snapshot guard."""
        func_addr: object
        previous_active_codegen: object
        previous_snapshot_expr_cache: object

        previous_active_codegen = getattr(self.project, "_inertia_tail_validation_active_codegen", None)
        # Dynamic angr/codegen compatibility boundary.
        previous_snapshot_expr_cache = getattr(
            self.project,
            "_inertia_tail_validation_snapshot_expr_cache_enabled_8616",
            None,
        )
        self.project._inertia_tail_validation_active_codegen = self.codegen
        self.project._inertia_tail_validation_snapshot_expr_cache_enabled_8616 = True
        try:
            # Dynamic angr/codegen compatibility boundary.
            func_addr = getattr(getattr(self.codegen, "cfunc", None), "addr", None)
            summary_inventory = callsite_summary_inventory_8616(self.codegen) or None
            self.collect_context(func_addr, summary_inventory)
            self.collect_support(func_addr, summary_inventory)
            self.normalize_loops(func_addr)
            self.process_nodes(func_addr)
            with span("x86_16.tail_validation.summary.selector_returns", function=func_addr):
                self.record_selector_returns(func_addr)
            return self.finalize(func_addr, summary_inventory)
        finally:
            if previous_snapshot_expr_cache is None:
                with contextlib.suppress(Exception):
                    delattr(self.project, "_inertia_tail_validation_snapshot_expr_cache_enabled_8616")
            else:
                self.project._inertia_tail_validation_snapshot_expr_cache_enabled_8616 = previous_snapshot_expr_cache
            if previous_active_codegen is None:
                with contextlib.suppress(Exception):
                    delattr(self.project, "_inertia_tail_validation_active_codegen")
            else:
                self.project._inertia_tail_validation_active_codegen = previous_active_codegen


def _cached_boundary_summary_8616(
    entries: object, key: tuple[object, ...] | None, *, started_at: float,
) -> X86_16TailValidationSummary | None:
    """Reuse a typed summary only for a boundary with an exact generation key."""
    if not isinstance(entries, dict) or key is None:
        return None
    summary = entries.get(key)
    if not isinstance(summary, X86_16TailValidationSummary):
        return None
    path = os.environ.get("INERTIA_DEBUG_PASS_TIMES")
    if path:
        with open(path, "a") as trace:
            trace.write(f"[pass] TV boundary-hit wall={time.perf_counter():.2f} t0={started_at:.2f}\n")
    return summary


def _summary_entry_traversal_8616(codegen: TailValidationValue) -> contextlib.AbstractContextManager[object]:
    """Share the declared replay budget between premise and scoped input checks.

    Both checks still consume their own live authority. Only the owning IR
    traversal can recall an enrolled verdict after checking its dependencies.
    Universal summaries have no declared call overlay and open no traversal.
    """
    if retained_scoped_call_overlay_8616(codegen) is None:
        return contextlib.nullcontext()
    from inertia.ir.segment_call_preservation import declared_entry_dependency_traversal_scope_8616

    return declared_entry_dependency_traversal_scope_8616()


def _summary_call_inputs_8616(
    codegen: TailValidationValue,
    root: TailValidationValue,
    checked: CallStackInputValidation8616 | None = None,
) -> CallStackInputValidation8616:
    """Validate once per collection, including when scoped cache lookup misses."""
    if checked is not None:
        return checked
    with span("x86_16.tail_validation.summary.call_stack_inputs"):
        return validate_call_stack_inputs_8616(codegen, root)


def _validated_boundary_key_8616(
    boundary_context: _TailValidationBoundaryContext8616 | None,
    premise: EntryPremiseReceipt8616 | None,
    codegen: TailValidationValue,
    root: TailValidationValue,
) -> tuple[tuple[object, ...] | None, CallStackInputValidation8616 | None]:
    """Separate scoped and universal cache entries and share validation on a miss."""
    boundary_cache_key = boundary_context.summary_cache_key(premise) if boundary_context is not None else None
    # A stable tree can outlive its scoped proof. Recheck live authority before
    # reuse and keep only detached evidence in the key, never the caller graph.
    architectural_inputs: CallStackInputValidation8616 | None = None
    if boundary_cache_key is not None and retained_scoped_call_overlay_8616(codegen) is not None:
        architectural_inputs = _summary_call_inputs_8616(codegen, root)
        scope = architectural_inputs.scope
        if scope is None:
            boundary_cache_key = None
        else:
            boundary_cache_key += (
                architectural_inputs.raw_fact_count,
                architectural_inputs.materialized_count,
                architectural_inputs.issues,
                scope.bound_callsites,
                scope.transfer_callsites,
            )
    return boundary_cache_key, architectural_inputs


def collect_x86_16_tail_validation_summary(
    project: TailValidationValue,
    codegen: TailValidationValue,
    *,
    mode: str = "live_out",
    boundary_fingerprint: str | None = None,
) -> X86_16TailValidationSummary:
    """Collect observable structured-codegen effects for whole-tail validation."""
    boundary_cache_key: tuple[object, ...] | None
    boundary_cached_summary: X86_16TailValidationSummary | None
    boundary_context: object
    boundary_entries: object
    entries: object
    root: object
    summary_boundary_fingerprint: object

    if mode not in _TAIL_VALIDATION_MODES:
        raise ValueError(f"Unsupported x86-16 tail validation mode: {mode}")
    # C codegen nodes are mutated in-place between validation stages. The
    # expression fingerprint cache is keyed by object identity, so carrying
    # it across summaries can make tail validation compare stale semantics.
    _clear_tail_validation_expr_fingerprint_cache_8616(project)
    with contextlib.suppress(Exception):
        codegen._inertia_jcc_register_exprs_by_ins_addr_8616 = None
    cache = _tail_validation_summary_cache_store(codegen)
    summary_boundary_fingerprint = boundary_fingerprint
    if summary_boundary_fingerprint is None:
        summary_boundary_fingerprint = fingerprint_x86_16_tail_validation_boundary(project, codegen, mode=mode)
    with _summary_entry_traversal_8616(codegen):
        premise = collect_entry_premise_8616(project, codegen)
        root = _codegen_root(codegen)
        if root is None:
            return X86_16TailValidationSummary((), (), (), (), (), (), (), (), entry_premise=premise)

        boundary_context = _consume_tail_validation_boundary_context_8616(
            codegen,
            mode=mode,
            boundary_fingerprint=summary_boundary_fingerprint,
            root=root,
        )
        boundary_entries = cache.get("boundary_entries")
        cache["last_collected_boundary"] = summary_boundary_fingerprint
        started_at = time.perf_counter()
        boundary_cache_key, architectural_inputs = _validated_boundary_key_8616(
            boundary_context, premise, codegen, root,
        )
        boundary_cached_summary = _cached_boundary_summary_8616(
            boundary_entries, boundary_cache_key, started_at=started_at,
        )
        if boundary_cached_summary is not None:
            return _finish_tail_validation_summary_8616(
                boundary_cached_summary,
                codegen,
                cache,
                cache_hit=True,
                cache_key=f"tail_validation.summary.boundary:{summary_boundary_fingerprint}",
            )
        # Observable fingerprints intentionally canonicalize structural detail,
        # but semantic guards depend on that detail. Include their current
        # results in cache identity so a rewritten definition or callsite cannot
        # reuse a stale failure/success from an observably equivalent tree.
        architectural_inputs = _summary_call_inputs_8616(codegen, root, architectural_inputs)
    root = architectural_inputs.root
    with span("x86_16.tail_validation.summary.required_call_surface"):
        query_index = StructuredAstQueryIndex8616.build(root)
        required_call_surface = build_required_call_validation_surface_8616(
            codegen,
            root,
            query_index=query_index,
        )
    with span("x86_16.tail_validation.summary.reports"):
        reports = _summary_validation_reports_8616(
            project, codegen, root, query_index, required_call_surface, architectural_inputs
        )
    descriptor = build_x86_16_validation_cache_descriptor(
        "tail_validation.summary",
        {
            "mode": mode,
            "boundary_fingerprint": summary_boundary_fingerprint,
            "entry_premise": premise.to_dict() if premise else None,
            "def_use_issues": reports.def_use_report.semantic_issue_tokens(),
            "missing_required_calls": reports.required_call_report.missing_calls,
            "callsite_multiplicity_issues": reports.callsite_multiplicity_report.issue_tokens(),
            "call_interface_issues": reports.call_interface_report.issue_tokens(),
            "unavailable_call_captures": _unavailable_call_captures_8616(
                reports.call_interface_report.architectural_stack_issues,
            ),
            "call_argument_class_issues": reports.call_argument_class_report.issue_tokens(),
            "function_parameter_issues": reports.function_parameter_report.issue_tokens(),
            "function_return_class_issues": reports.function_return_class_report.issue_tokens(),
            "control_flow_issues": reports.control_flow_report.issue_tokens(),
            "storage_identity_issues": reports.storage_identity_report.issue_tokens(),
        },
    )
    entries = cache.get("entries", {})

    def _build_summary() -> X86_16TailValidationSummary:
        return replace(_TailSummaryBuildRun8616(
            project=project,
            codegen=codegen,
            root=root,
            mode=mode,
            boundary_context=boundary_context,
            reports=reports,
        ).build(), entry_premise=premise)

    cached = resolve_x86_16_validation_cached_artifact(
        cache=entries if isinstance(entries, dict) else None,
        descriptor=descriptor,
        build=_build_summary,
    )
    summary = cached["value"]
    if not isinstance(summary, X86_16TailValidationSummary):
        raise TypeError("tail-validation summary cache must contain X86_16TailValidationSummary")
    if isinstance(boundary_entries, dict) and boundary_cache_key is not None:
        if len(boundary_entries) >= 32:
            boundary_entries.pop(next(iter(boundary_entries)))
        boundary_entries[boundary_cache_key] = summary
    if os.environ.get("INERTIA_DEBUG_PASS_TIMES"):
        with open(os.environ["INERTIA_DEBUG_PASS_TIMES"], "a") as _tv_f:
            _tv_f.write(
                f"[pass] TV full-collect wall={time.perf_counter():.2f} "
                f"elapsed={time.perf_counter() - started_at:.2f} hit={bool(cached['cache_hit'])!s}\n"
            )
    return _finish_tail_validation_summary_8616(
        summary,
        codegen,
        cache,
        cache_hit=bool(cached["cache_hit"]),
        cache_key=str(cached["cache_key"]),
    )

def _tail_validation_return_precision_improvement_8616(
    field_name: str,
    *,
    added: tuple[str, ...],
    removed: tuple[str, ...],
) -> cython.bint:
    if field_name != "returns" or not added or not removed:
        return False
    imprecise_prefixes = ("virtual:", "expr_cycle", "alias_cycle")
    if any(not value.startswith(imprecise_prefixes) for value in iter(removed)):
        return False
    concrete_prefixes = (
        "const:",
        "stack_slot:",
        "Add(",
        "Sub(",
        "Mul(",
        "And(",
        "Or(",
        "Xor(",
        "Cmp",
    )
    return all(value.startswith(concrete_prefixes) for value in iter(added))


@cython.ccall
def _tail_validation_linear_ds_write_offset_8616(location: str) -> int | None:
    """Return the DS-relative byte offset from an accepted write fingerprint."""
    direct_match: object
    match: object
    if not isinstance(location, str):
        return None
    direct_match = re.fullmatch(r"deref:ds:0x([0-9a-fA-F]+)", location)
    if direct_match is not None:
        return int(direct_match.group(1), 16)
    match = re.fullmatch(r"deref:Add\(Mul\(reg:ds,const:16\),const:(-?[0-9]+)\)", location)
    if match is not None:
        offset = int(match.group(1), 10)
        return offset if offset >= 0 else None
    match = re.fullmatch(r"deref:Add\(Add\(Mul\(reg:ds,const:16\),const:(-?[0-9]+)\),const:(-?[0-9]+)\)", location)
    if match is None:
        return None
    offset = int(match.group(1), 10) + int(match.group(2), 10)
    return offset if offset >= 0 else None


@cython.ccall
def _tail_validation_ds_global_write_offset_8616(location: str) -> int | None:
    """Return the offset from Condition IR's canonical DS-global identity."""
    match: object
    if not isinstance(location, str):
        return None
    canonical_location = canonicalize_condition_storage_fingerprint_8616(location)
    match = re.fullmatch(r"ds_global:0x([0-9a-fA-F]+)", canonical_location)
    if match is None:
        return None
    return int(match.group(1), 16)


@cython.ccall
def _linear_ds_write_offset_maps_8616(
    global_values: set[TailValidationValue],
    segmented_values: set[TailValidationValue],
) -> tuple[dict[cython.longlong, TailValidationValue], dict[cython.longlong, set[str]]]:
    """Index global and segmented write locations by resolved DS offset."""
    location: object

    global_by_offset = {
        offset: location
        for location in iter(global_values)
        if isinstance((offset := _tail_validation_ds_global_write_offset_8616(location)), int)
    }
    segmented_by_offset: dict[cython.longlong, set[str]] = {}
    for location in segmented_values:
        offset = _tail_validation_linear_ds_write_offset_8616(location)
        if isinstance(offset, int):
            segmented_by_offset.setdefault(offset, set()).add(location)
    return global_by_offset, segmented_by_offset


@cython.ccall
def _ds_byte_expanded_word_bases_8616(
    global_by_offset: dict[int, TailValidationValue],
    segmented_by_offset: dict[int, set[str]],
) -> set[cython.longlong]:
    """Return word bases whose low/high bytes appear in both surfaces."""

    return {
        offset
        for offset in iter(global_by_offset)
        if offset + 1 in global_by_offset and offset in segmented_by_offset and offset + 1 in segmented_by_offset
    }


def _suppress_linear_ds_alias_writes_8616(
    global_values: set[TailValidationValue],
    segmented_values: set[TailValidationValue],
    byte_expanded_word_bases: set[int],
    global_by_offset: dict[int, TailValidationValue],
) -> cython.bint:
    """Remove proven byte/word aliases from both location sets."""
    high_global: object
    global_location: object
    word_base: object

    changed = False
    for word_base in sorted(byte_expanded_word_bases):
        high_global = global_by_offset.get(word_base + 1)
        if high_global in global_values:
            global_values.remove(high_global)
        changed = True
    for global_location in tuple(global_values):
        global_base = _tail_validation_ds_global_write_offset_8616(global_location)
        if not isinstance(global_base, int):
            continue
        if global_base in byte_expanded_word_bases:
            continue
        matching_segmented = {
            location
            for location in iter(segmented_values)
            if _tail_validation_linear_ds_write_offset_8616(location)
            in {global_base, global_base + 1}
        }
        if not any(
            operator.eq(_tail_validation_linear_ds_write_offset_8616(location), global_base)
            for location in iter(matching_segmented)
        ):
            continue
        global_values.remove(global_location)
        segmented_values.difference_update(matching_segmented)
        changed = True
    return changed


@cython.ccall
def _suppress_linear_ds_aliases_8616(
    global_delta: dict[str, TailValidationValue],
    segmented_delta: dict[str, TailValidationValue],
    global_key: str,
    segmented_key: str,
) -> cython.bint:
    """Suppress matching DS/global aliases for one delta direction."""

    global_values = _boundary_set_8616(global_delta.get(global_key, ()) or ())
    segmented_values = _boundary_set_8616(segmented_delta.get(segmented_key, ()) or ())
    if not global_values or not segmented_values:
        return False
    global_by_offset, segmented_by_offset = _linear_ds_write_offset_maps_8616(
        global_values, segmented_values
    )
    byte_expanded_word_bases = _ds_byte_expanded_word_bases_8616(global_by_offset, segmented_by_offset)
    changed = _suppress_linear_ds_alias_writes_8616(
        global_values, segmented_values, byte_expanded_word_bases, global_by_offset
    )
    if changed:
        global_delta[global_key] = tuple(sorted(global_values))
        segmented_delta[segmented_key] = tuple(sorted(segmented_values))
    return changed


@cython.ccall
def _suppress_global_linear_ds_write_precision_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Suppress only proven DS/global write-location precision aliases."""
    delta: object
    global_delta: object
    segmented_delta: object
    delta = diff.get("delta")
    if not isinstance(delta, dict):
        return
    global_delta = delta.get("global_writes")
    segmented_delta = delta.get("segmented_writes")
    if not isinstance(global_delta, dict) or not isinstance(segmented_delta, dict):
        return

    _suppress_linear_ds_aliases_8616(global_delta, segmented_delta, "added", "removed")
    _suppress_linear_ds_aliases_8616(global_delta, segmented_delta, "removed", "added")

def compare_x86_16_tail_validation_summaries(
    before: X86_16TailValidationSummary,
    after: X86_16TailValidationSummary,
) -> dict[str, TailValidationValue]:
    """Compare two tail-validation summaries and return normalized deltas."""
    field_name: object
    changed = False
    precision_improvements: dict[str, TailValidationValue] = {}
    before_fields = before.as_dict()
    after_fields = after.as_dict()
    diff: dict[str, TailValidationValue] = {
        "changed": False,
        "before": before_fields,
        "after": after_fields,
        "delta": {},
        "precision_improvements": precision_improvements,
    }
    for field_name in _TAIL_VALIDATION_OBSERVABLE_FIELDS:
        before_field = before_fields[field_name]
        after_field = after_fields[field_name]
        if field_name == "helper_calls":
            before_counter = _canonicalize_summary_field_counter_8616(field_name, before_field)
            after_counter = _canonicalize_summary_field_counter_8616(field_name, after_field)
            added = _counter_delta_items_8616(after_counter, before_counter)
            removed = _counter_delta_items_8616(before_counter, after_counter)
            missing_callsite_fingerprints = _missing_callsite_fingerprints_8616(after_field)
            if missing_callsite_fingerprints:
                removed = tuple(dict.fromkeys(tuple(removed) + missing_callsite_fingerprints))
        else:
            before_values = canonicalize_tail_validation_summary_field_values_8616(
                field_name, _boundary_set_8616(before_field)
            )
            after_values = canonicalize_tail_validation_summary_field_values_8616(
                field_name, _boundary_set_8616(after_field)
            )
            added = tuple(sorted(after_values - before_values))
            removed = tuple(sorted(before_values - after_values))
        if _tail_validation_return_precision_improvement_8616(field_name, added=added, removed=removed):
            precision_improvements[field_name] = {"added": added, "removed": removed}
            added = ()
            removed = ()
        if added or removed:
            changed = True
        diff["delta"][field_name] = {"added": added, "removed": removed}
    _suppress_global_linear_ds_write_precision_delta_8616(diff)
    _suppress_switch_helper_structuring_precision_delta_8616(diff)
    _suppress_structuring_callsite_target_local_int_precision_delta_8616(diff)
    _suppress_void_return_loop_exit_guard_structuring_delta_8616(diff)
    _suppress_loop_continue_exit_guard_inverse_structuring_delta_8616(diff)
    _suppress_if_else_inverse_guard_structuring_delta_8616(diff)
    _suppress_if_body_call_membership_structuring_delta_8616(diff)
    _suppress_unresolved_call_argument_precision_structuring_delta_8616(diff)
    _suppress_helper_calls_accounted_by_control_body_calls_8616(diff)
    _suppress_helper_calls_accounted_by_conditions_8616(diff)
    _suppress_loop_condition_call_result_carrier_delta_8616(diff)
    _suppress_flags_register_write_condition_transfer_delta_8616(diff)
    _suppress_void_return_loop_call_feeder_delta_8616(diff)
    _suppress_straight_line_local_stack_write_precision_delta_8616(diff)
    _suppress_loop_body_local_stack_write_precision_delta_8616(diff)
    _suppress_local_stack_abi_int_width_delta_8616(diff)
    _suppress_signed_i16_return_else_structuring_delta_8616(diff)
    _suppress_typed_stack_condition_storage_delta_8616(diff)
    changed = any(
        bool((field_delta.get("added", ()) or ()) or (field_delta.get("removed", ()) or ()))
        for field_delta in builtins.iter(diff["delta"].values())
        if isinstance(field_delta, dict)
    )
    semantic_failures = collect_tail_semantic_failures_8616(
        after,
        before=before,
        scope=TailSemanticFailureScope8616.INTRODUCED,
    )
    unproven_goto_identities = tuple(after.unproven_goto_target_identities)
    if unproven_goto_identities:
        # An unproven computed-goto identity can never certify equality, so an
        # identical unknown marker in before and after must refuse rather than
        # report stable.  The introduced-scope collector above cannot express
        # this: the refusal is forced from the typed after-state evidence.
        family = "control_flow_identity"
        semantic_failures[family] = tuple(
            dict.fromkeys(tuple(semantic_failures.get(family, ())) + tuple(unproven_goto_identities))
        )
    if semantic_failures:
        diff["semantic_failures"] = semantic_failures
        changed = True
    diff["changed"] = changed
    diff["status"] = "failed" if semantic_failures else ("changed" if changed else "stable")
    _compare_entry_premises_8616(before, after, diff)
    return diff


@cython.ccall
def _compare_entry_premises_8616(
    before: X86_16TailValidationSummary,
    after: X86_16TailValidationSummary,
    diff: dict[str, TailValidationValue],
) -> None:
    """Require identical explicit conditions and prevent unconditional promotion."""
    after_premise: object
    before_premise: object
    before_premise, after_premise = before.entry_premise, after.entry_premise
    if before_premise is not None or after_premise is not None:
        if (operator.ne(before_premise, after_premise) or after_premise is None
                or after_premise.status is not EntryPremiseStatus8616.CONDITIONAL
                or not valid_entry_premise_projection_8616(after_premise.to_dict())):
            diff["status"] = EntryPremiseStatus8616.REFUSED.value
            diff["changed"] = True
            diff["premise_failure"] = "entry_premise_missing_invalid_or_changed"
        else:
            diff["entry_premise"] = after_premise.to_dict()
            if not diff["changed"]:
                diff["status"] = EntryPremiseStatus8616.CONDITIONAL.value


def _typed_stack_condition_pair_8616(
    condition_delta: dict[str, TailValidationValue],
    control_delta: dict[str, TailValidationValue],
) -> tuple[str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None:
    """Return the normalized stack/global condition pair when the shape holds."""

    added = tuple(str(value) for value in iter(condition_delta.get("added", ()) or ()))
    removed = tuple(str(value) for value in iter(condition_delta.get("removed", ()) or ()))
    control_added = tuple(str(value) for value in iter(control_delta.get("added", ()) or ()))
    control_removed = tuple(str(value) for value in iter(control_delta.get("removed", ()) or ()))
    if len(added) != len(removed) != len(control_added) != len(control_removed) or len(added) != 1:
        return None
    if "stack_slot:SS:BP-" not in added[0] or "ds_global:" not in removed[0]:
        return None
    added_condition = _canonicalize_structuring_precision_condition_text_8616(added[0])
    removed_condition = _canonicalize_structuring_precision_condition_text_8616(removed[0])
    if added_condition == removed_condition:
        return None
    if not any(added_condition in value for value in iter(control_added)):
        return None
    if not any(removed_condition in value for value in iter(control_removed)):
        return None
    return added_condition, removed_condition, added, removed, control_added, control_removed


@cython.ccall
def _suppress_typed_stack_condition_storage_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify a typed local-store condition replacing a wider global alias.

    The branch validator separately proves the final predicate against ConditionIR
    and the call-return store. This comparison rule only removes the corresponding
    representation delta when every other observable field is unchanged.
    """
    condition_delta: object
    control_delta: object
    delta: object
    pair: object
    precision: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    condition_delta = delta.get("conditions")
    control_delta = delta.get("control_flow_effects")
    if not isinstance(condition_delta, dict) or not isinstance(control_delta, dict):
        return
    pair = _typed_stack_condition_pair_8616(condition_delta, control_delta)
    if pair is None:
        return
    _added_condition, _removed_condition, added, removed, control_added, control_removed = pair
    if not _delta_other_fields_stable_8616(delta, frozenset({"conditions", "control_flow_effects"})):
        return
    precision["typed_stack_condition_storage"] = {
        "conditions": {"added": added, "removed": removed},
        "control_flow_effects": {"added": control_added, "removed": control_removed},
    }
    condition_delta["added"] = ()
    condition_delta["removed"] = ()
    control_delta["added"] = ()
    control_delta["removed"] = ()




@cython.ccall
def _control_body_call_addr_tokens_8616(values: Sequence[str]) -> set[str]:
    value: object
    tokens: set[str] = set()
    for value in values:
        if "-body-calls:" not in str(value):
            continue
        tokens.update(re.findall(r"(?<![A-Za-z0-9_])addr:0x[0-9a-fA-F]+", str(value)))
    return tokens


@cython.ccall
def _control_body_call_token_counter_8616(values: Sequence[str]) -> Counter[str]:
    split: object
    call: object
    value: object
    counter: Counter[str] = Counter()
    for value in values:
        split = _split_control_flow_body_call_effect_8616(str(value))
        if split is None:
            continue
        _prefix, calls = split
        for call in calls:
            counter[_canonicalize_helper_call_fingerprint_for_compare_8616(call)] += 1
    return counter


@cython.ccall
def _is_control_body_call_fingerprint_token_8616(value: str) -> cython.bint:
    if value in {"<indirect>", "name:<indirect>", "<unknown-call>"}:
        return True
    return value.startswith(("addr:", "name:"))


def _split_control_flow_body_call_effect_8616(value: str) -> tuple[str, tuple[str, ...]] | None:
    char: object
    idx: object
    if "-body-calls:" not in value:
        return None
    depth = 0
    for idx, char in enumerate(value):
        if char == "(":
            depth += 1
            continue
        if char == ")":
            depth = max(0, depth - 1)
            continue
        if char != ":" or depth != 0:
            continue
        payload = value[idx + 1 :]
        calls = tuple(part for part in builtins.iter(payload.split(",")) if part)
        if calls and all(_is_control_body_call_fingerprint_token_8616(call) for call in iter(calls)):
            return value[: idx + 1], calls
    return None


def _canonicalize_structuring_precision_condition_text_8616(value: str) -> str:
    value = _canonicalize_local_stack_abi_int_width_8616(value)

    def _replace_linear_ds(match: re.Match[str]) -> str:
        return f"ds_global:{int(match.group('offset'), 10):#x}"

    return re.sub(
        r"Dereference\(Add\(Mul\(reg:ds,const:16\),const:(?P<offset>\d+)\)\)",
        _replace_linear_ds,
        value,
    )


def _canonicalize_structuring_precision_effect_8616(value: str) -> str | None:
    split: object
    value = _canonicalize_embedded_helper_call_tokens_for_compare_8616(
        _canonicalize_structuring_precision_condition_text_8616(value)
    )
    if "-body-writes:" in value:
        if value.endswith(":reg:ax"):
            return None
        if value.endswith(",reg:ax"):
            value = value[: -len(",reg:ax")]
    split = _split_control_flow_loop_body_write_effect_8616(value)
    if split is None:
        return value
    prefix, locations = split
    kept_locations = tuple(location for location in iter(locations) if location != "reg:ax")
    if not kept_locations:
        return None
    return f"{prefix}{','.join(kept_locations)}"


@cython.ccall
def _canonicalize_structuring_precision_counter_8616(values: Sequence[str]) -> Counter[str]:
    canonical: object
    value: object
    counter: Counter[str] = Counter()
    for value in values:
        canonical = _canonicalize_structuring_precision_effect_8616(str(value))
        if canonical is not None:
            counter[canonical] += 1
    return counter


def _collect_structuring_precision_suppressed_fields_8616(
    delta: dict[str, TailValidationValue],
    allowed_fields: set[str],
) -> dict[str, dict[str, tuple[str, ...]]] | None:
    """Collect nonempty field deltas limited to the allowed field set."""
    field_delta: object
    field_name: object

    suppressed: dict[str, dict[str, tuple[str, ...]]] = {}
    for field_name, field_delta in delta.items():
        if not isinstance(field_delta, dict):
            return None
        added = _boundary_tuple_8616(str(value) for value in builtins.iter(_boundary_tuple_8616(field_delta.get("added", ()) or ())))
        removed = _boundary_tuple_8616(
            str(value) for value in builtins.iter(_boundary_tuple_8616(field_delta.get("removed", ()) or ()))
        )
        if not added and not removed:
            continue
        if field_name not in allowed_fields:
            return None
        suppressed[field_name] = {"added": added, "removed": removed}
    return suppressed


def _callsite_int_helper_control_gate_8616(
    helper_delta: dict[str, tuple[str, ...]],
    control_delta: dict[str, tuple[str, ...]],
) -> cython.bint:
    """Return whether helper and body-call targets share an identity."""

    helper_added = helper_delta["added"]
    helper_removed = helper_delta["removed"]
    if any(value not in {"<indirect>", "name:<indirect>"} and not value.startswith("addr:") for value in iter(helper_added)):
        return False
    if any(not value.startswith("addr:") for value in iter(helper_removed)):
        return False
    control_added = control_delta["added"]
    control_removed = control_delta["removed"]
    body_targets = _control_body_call_addr_tokens_8616(control_added) & _control_body_call_addr_tokens_8616(
        control_removed
    )
    if not body_targets:
        return False
    return any(value in body_targets for value in iter(helper_added))


def _stack_writes_int_width_gate_8616(stack_delta: dict[str, tuple[str, ...]]) -> cython.bint:
    """Return whether stack writes only narrow DOS int locals to size2."""

    added_stack = stack_delta["added"]
    removed_stack = stack_delta["removed"]
    if any(not value.startswith("stack_slot:SS:BP-") for value in iter(added_stack + removed_stack)):
        return False
    removed_canonical = Counter(_canonicalize_local_stack_abi_int_width_8616(value) for value in iter(removed_stack))
    added_canonical = Counter(_canonicalize_local_stack_abi_int_width_8616(value) for value in iter(added_stack))
    return not any(count > added_canonical.get(key, 0) for key, count in builtins.iter(removed_canonical.items()))


def _conditions_canonical_gate_8616(condition_delta: dict[str, tuple[str, ...]]) -> cython.bint:
    """Return whether added/removed conditions canonicalize identically."""

    added_conditions = Counter(
        _canonicalize_structuring_precision_condition_text_8616(value) for value in iter(condition_delta["added"])
    )
    removed_conditions = Counter(
        _canonicalize_structuring_precision_condition_text_8616(value) for value in iter(condition_delta["removed"])
    )
    return added_conditions == removed_conditions


def _callsite_int_precision_field_gates_8616(
    suppressed: dict[str, dict[str, tuple[str, ...]]],
) -> cython.bint:
    """Return whether all optional per-field precision gates pass."""
    condition_delta: object
    control_delta: object
    helper_delta: object
    register_delta: object
    stack_delta: object

    helper_delta = suppressed.get("helper_calls")
    control_delta = suppressed.get("control_flow_effects")
    if helper_delta is None or control_delta is None:
        return False
    if not _callsite_int_helper_control_gate_8616(helper_delta, control_delta):
        return False

    register_delta = suppressed.get("register_writes")
    if register_delta is not None:  # noqa: SIM102
        if register_delta["added"] or any(value != "reg:ax" for value in iter(register_delta["removed"])):
            return False

    stack_delta = suppressed.get("stack_writes")
    if stack_delta is not None and not _stack_writes_int_width_gate_8616(stack_delta):
        return False

    condition_delta = suppressed.get("conditions")
    if condition_delta is not None and not _conditions_canonical_gate_8616(condition_delta):
        return False

    return operator.eq(_canonicalize_structuring_precision_counter_8616(control_delta["added"]), (
        _canonicalize_structuring_precision_counter_8616(control_delta["removed"])
    ))


@cython.ccall
def _suppress_structuring_callsite_target_local_int_precision_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify structuring-only precision when the same loop helper remains.

    This comparison accepts a narrow before/after bundle produced when
    structuring replaces an unstructured callsite identity with the resolved
    helper target while also narrowing source-backed DOS ``int`` locals from
    host size4 to x86-16 size2.  It refuses global, segmented, return, or
    unrelated helper changes, so true call loss remains a validation failure.
    """
    delta: object
    field_delta: object
    precision: object
    suppressed: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    allowed_fields = {"helper_calls", "register_writes", "stack_writes", "conditions", "control_flow_effects"}
    suppressed = _collect_structuring_precision_suppressed_fields_8616(delta, allowed_fields)
    if suppressed is None:
        return

    if not _callsite_int_precision_field_gates_8616(suppressed):
        return

    precision["structuring_callsite_target_local_int_precision"] = suppressed
    for field_name in suppressed:
        field_delta = delta.get(field_name)
        if isinstance(field_delta, dict):
            field_delta["added"] = ()
            field_delta["removed"] = ()


def _void_return_exit_condition_pair_8616(
    condition_delta: dict[str, tuple[str, ...]],
) -> tuple[str, str] | None:
    """Return the normalized added/inverted-removed condition pair."""

    condition_added = tuple(value for value in iter(condition_delta["added"]) if value != "const:True")
    condition_removed = tuple(value for value in iter(condition_delta["removed"]) if value != "const:True")
    if len(condition_added) != 1 or len(condition_removed) != 1:
        return None
    added_condition = normalize_condition_fingerprint_string_8616(condition_added[0])
    removed_condition = normalize_condition_fingerprint_string_8616(condition_removed[0])
    inverted_removed = invert_condition_fingerprint_string_8616(removed_condition)
    if operator.ne(normalize_condition_fingerprint_string_8616(inverted_removed or ""), added_condition):
        return None
    if "const:True" not in condition_delta["removed"]:
        return None
    return added_condition, removed_condition


@cython.ccall
def _void_return_exit_control_gate_8616(
    control_delta: dict[str, tuple[str, ...]],
    added_condition: str,
    removed_condition: str,
    helper_target: str,
) -> cython.bint:
    """Return whether control effects match the expected guard fold."""

    control_added = set(control_delta["added"])
    control_removed = set(control_delta["removed"])
    expected_added = {
        f"while:{added_condition}",
        f"while-body-calls:{added_condition}:{helper_target}",
    }
    expected_removed = {
        f"if:{removed_condition}",
        "return",
        "while:const:True",
        f"while-body-calls:const:True:{helper_target}",
    }
    return control_added == expected_added and control_removed == expected_removed


def _void_return_exit_helper_target_8616(
    helper_delta: dict[str, tuple[str, ...]],
    return_delta: dict[str, tuple[str, ...]],
) -> str | None:
    """Return the single removed helper target when the shape gates pass."""

    helper_added = helper_delta["added"]
    helper_removed = helper_delta["removed"]
    if helper_added or not helper_removed or any(not value.startswith("addr:") for value in iter(helper_removed)):
        return None
    helper_targets = set(helper_removed)
    if len(helper_targets) != 1:
        return None
    if return_delta["added"] or return_delta["removed"] != ("none",):
        return None
    return next(iter(helper_targets))


@cython.ccall
def _suppress_void_return_loop_exit_guard_structuring_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify while(true)+void-exit guard normalization.

    Structuring can turn ``while (true) { if (exit) return; body; }`` into a
    structured loop with the inverted condition.  Tail validation should compare
    the same helper call in that loop body, not treat the removed synthetic void
    return as call loss.
    """
    condition_delta: object
    condition_pair: object
    control_delta: object
    delta: object
    field_delta: object
    helper_delta: object
    helper_target: object
    precision: object
    return_delta: object
    suppressed: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    allowed_fields = {"helper_calls", "returns", "conditions", "control_flow_effects"}
    suppressed = _collect_structuring_precision_suppressed_fields_8616(delta, allowed_fields)
    if suppressed is None:
        return

    helper_delta = suppressed.get("helper_calls")
    return_delta = suppressed.get("returns")
    condition_delta = suppressed.get("conditions")
    control_delta = suppressed.get("control_flow_effects")
    if (
        not isinstance(helper_delta, dict)
        or not isinstance(return_delta, dict)
        or not isinstance(condition_delta, dict)
        or not isinstance(control_delta, dict)
    ):
        return
    helper_target = _void_return_exit_helper_target_8616(helper_delta, return_delta)
    if helper_target is None:
        return

    condition_pair = _void_return_exit_condition_pair_8616(condition_delta)
    if condition_pair is None:
        return
    added_condition, removed_condition = condition_pair
    if not _void_return_exit_control_gate_8616(
        control_delta, added_condition, removed_condition, helper_target
    ):
        return

    precision["void_return_loop_exit_guard_structuring"] = suppressed
    for field_name in suppressed:
        field_delta = delta.get(field_name)
        if isinstance(field_delta, dict):
            field_delta["added"] = ()
            field_delta["removed"] = ()

def _inverse_guard_condition_control_parts_8616(
    condition_delta: dict[str, TailValidationValue],
    control_delta: dict[str, TailValidationValue],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None:
    """Return condition/control tuples when they invert one guard exactly."""

    condition_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(condition_delta.get("added", ()) or ()))
    )
    condition_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(condition_delta.get("removed", ()) or ()))
    )
    control_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("added", ()) or ()))
    )
    control_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("removed", ()) or ()))
    )
    if len(condition_added) != 1 or len(condition_removed) != 1:
        return None
    if control_added != (f"if:{condition_added[0]}",) or control_removed != (f"if:{condition_removed[0]}",):
        return None

    added_condition = normalize_condition_fingerprint_string_8616(condition_added[0])
    removed_condition = normalize_condition_fingerprint_string_8616(condition_removed[0])
    inverted_removed = invert_condition_fingerprint_string_8616(removed_condition)
    if operator.ne(normalize_condition_fingerprint_string_8616(inverted_removed or ""), added_condition):
        return None
    return condition_added, condition_removed, control_added, control_removed


def _inverse_guard_register_suppression_8616(
    register_delta: TailValidationValue,
    suppressed: dict[str, dict[str, tuple[str, ...]]],
) -> cython.bint:
    """Validate the optional register delta (AX add only) and record it."""

    if not isinstance(register_delta, dict):
        return True
    register_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(register_delta.get("added", ()) or ()))
    )
    register_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(register_delta.get("removed", ()) or ()))
    )
    if register_removed or any(value != "reg:ax" for value in iter(register_added)):
        return False
    if register_added:
        suppressed["register_writes"] = {"added": register_added, "removed": register_removed}
    return True


@cython.ccall
def _suppress_loop_continue_exit_guard_inverse_structuring_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify loop continue guard vs machine exit-branch guard inversion.

    A structured loop commonly prints the condition for continuing the loop
    body, while the machine branch at the same boundary may be the inverted
    exit guard.  This is a validation-layer comparison rule only: it refuses if
    any helper, return, memory, or non-AX register effect changed.
    """
    condition_delta: object
    control_delta: object
    delta: object
    field_delta: object
    parts: object
    precision: object
    register_delta: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return

    condition_delta = delta.get("conditions")
    control_delta = delta.get("control_flow_effects")
    register_delta = delta.get("register_writes")
    if not isinstance(condition_delta, dict) or not isinstance(control_delta, dict):
        return
    parts = _inverse_guard_condition_control_parts_8616(condition_delta, control_delta)
    if parts is None:
        return
    condition_added, condition_removed, control_added, control_removed = parts

    suppressed: dict[str, dict[str, tuple[str, ...]]] = {
        "conditions": {"added": condition_added, "removed": condition_removed},
        "control_flow_effects": {"added": control_added, "removed": control_removed},
    }
    if not _inverse_guard_register_suppression_8616(register_delta, suppressed):
        return

    if not _delta_other_fields_stable_8616(delta, frozenset(suppressed)):
        return

    precision["loop_continue_exit_guard_inverse_structuring"] = suppressed
    for field_name in suppressed:
        field_delta = delta.get(field_name)
        if isinstance(field_delta, dict):
            field_delta["added"] = ()
            field_delta["removed"] = ()

def _inverse_guard_condition_parts_8616(
    condition_delta: dict[str, TailValidationValue],
    before: Mapping[str, TailValidationValue],
    after: Mapping[str, TailValidationValue],
) -> tuple[tuple[str, ...], tuple[str, ...], str, str] | None:
    """Validate the inverse-guard condition delta and return its parts."""

    condition_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(condition_delta.get("added", ()) or ()))
    )
    condition_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(condition_delta.get("removed", ()) or ()))
    )
    if len(condition_removed) != 1 or len(condition_added) > 1:
        return None
    removed_condition = normalize_condition_fingerprint_string_8616(condition_removed[0])
    inverted_condition = normalize_condition_fingerprint_string_8616(
        invert_condition_fingerprint_string_8616(removed_condition) or ""
    )
    if not inverted_condition:
        return None

    before_conditions = canonicalize_tail_validation_summary_field_values_8616(
        "conditions", {str(value) for value in iter(before.get("conditions", ()) or ())}
    )
    after_conditions = canonicalize_tail_validation_summary_field_values_8616(
        "conditions", {str(value) for value in iter(after.get("conditions", ()) or ())}
    )
    if removed_condition not in before_conditions or removed_condition in after_conditions:
        return None
    if inverted_condition not in after_conditions:
        return None
    if condition_added and condition_added != (inverted_condition,):
        return None
    if not condition_added and inverted_condition not in before_conditions:
        return None
    return condition_added, condition_removed, removed_condition, inverted_condition


def _inverse_guard_control_parts_8616(
    control_delta: dict[str, TailValidationValue],
    before: Mapping[str, TailValidationValue],
    after: Mapping[str, TailValidationValue],
    removed_condition: str,
    inverted_condition: str,
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Validate the else-fold control-flow delta and return added/removed."""
    split_else: object

    control_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("added", ()) or ()))
    )
    control_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("removed", ()) or ()))
    )
    removed_else_effects = tuple(
        value for value in iter(control_removed) if value.startswith("if-else-body-calls:else:")
    )
    if len(removed_else_effects) != 1:
        return None
    split_else = _split_control_flow_body_call_effect_8616(removed_else_effects[0])
    if split_else is None:
        return None
    _else_prefix, else_calls = split_else
    expected_added_body = f"if-body-calls:{inverted_condition}:{','.join(else_calls)}"
    expected_removed = {
        f"if:{removed_condition}",
        "if:else",
        removed_else_effects[0],
    }
    if operator.ne(set(control_removed), expected_removed):
        return None
    if set(control_added) not in ({expected_added_body}, {f"if:{inverted_condition}", expected_added_body}):
        return None

    before_control = canonicalize_tail_validation_summary_field_values_8616(
        "control_flow_effects", {str(value) for value in iter(before.get("control_flow_effects", ()) or ())}
    )
    after_control = canonicalize_tail_validation_summary_field_values_8616(
        "control_flow_effects", {str(value) for value in iter(after.get("control_flow_effects", ()) or ())}
    )
    if expected_added_body not in after_control:
        return None
    if f"if:{inverted_condition}" not in after_control:
        return None
    if f"if:{inverted_condition}" not in control_added and f"if:{inverted_condition}" not in before_control:
        return None
    return control_added, control_removed


@cython.ccall
def _inverse_guard_delta_stability_gate_8616(
    delta: dict[str, TailValidationValue],
    precision: dict[str, TailValidationValue],
    before: Mapping[str, TailValidationValue],
    after: Mapping[str, TailValidationValue],
) -> tuple[dict[str, TailValidationValue], dict[str, TailValidationValue]] | None:
    """Return the condition/control delta maps when the entry gates pass."""
    condition_delta: object
    control_delta: object
    helper_delta: object

    condition_delta = delta.get("conditions")
    control_delta = delta.get("control_flow_effects")
    helper_delta = delta.get("helper_calls")
    if not isinstance(condition_delta, dict) or not isinstance(control_delta, dict) or not isinstance(helper_delta, dict):
        return None
    if helper_delta.get("added", ()) or helper_delta.get("removed", ()):
        return None
    if operator.ne(_canonicalize_summary_field_counter_8616("helper_calls", before.get("helper_calls", ()) or ()), (
        _canonicalize_summary_field_counter_8616("helper_calls", after.get("helper_calls", ()) or ())
    )):
        return None
    return condition_delta, control_delta


@cython.ccall
def _suppress_if_else_inverse_guard_structuring_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify an empty-then inverse guard folded into one direct if body.

    angr may initially represent ``if (x == 0) {} else { call(); }`` and later
    structure the same branch as ``if (x != 0) { call(); }``. This comparison
    rule accepts only that exact inverse-guard shape with identical calls and
    no other observable delta. It does not mutate or recover control flow.
    """
    after: object
    before: object
    condition_parts: object
    control_parts: object
    delta: object
    deltas: object
    field_delta: object
    precision: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    before = diff.get("before")
    after = diff.get("after")
    if (
        not isinstance(delta, dict)
        or not isinstance(precision, dict)
        or not isinstance(before, Mapping)
        or not isinstance(after, Mapping)
    ):
        return

    deltas = _inverse_guard_delta_stability_gate_8616(delta, precision, before, after)
    if deltas is None:
        return
    condition_delta, control_delta = deltas
    condition_parts = _inverse_guard_condition_parts_8616(condition_delta, before, after)
    if condition_parts is None:
        return
    condition_added, condition_removed, removed_condition, inverted_condition = condition_parts
    control_parts = _inverse_guard_control_parts_8616(
        control_delta, before, after, removed_condition, inverted_condition
    )
    if control_parts is None:
        return
    control_added, control_removed = control_parts

    suppressed: dict[str, dict[str, tuple[str, ...]]] = {
        "conditions": {"added": condition_added, "removed": condition_removed},
        "control_flow_effects": {"added": control_added, "removed": control_removed},
    }
    if not _delta_other_fields_stable_8616(delta, frozenset(suppressed)):
        return

    precision["if_else_inverse_guard_structuring"] = suppressed
    for field_name in suppressed:
        field_delta = delta.get(field_name)
        if isinstance(field_delta, dict):
            field_delta["added"] = ()
            field_delta["removed"] = ()


@cython.ccall
def _delta_other_fields_stable_8616(
    delta: Mapping[str, TailValidationValue],
    excluded: frozenset[str],
) -> cython.bint:
    """Return whether every non-excluded delta field has no add/remove."""
    field_delta: object
    field_name: object

    for field_name, field_delta in delta.items():
        if field_name in excluded:
            continue
        if not isinstance(field_delta, dict):
            return False
        if field_delta.get("added", ()) or field_delta.get("removed", ()):
            return False
    return True


def _suppress_removed_else_membership_8616(
    delta: dict[str, TailValidationValue],
    control_delta: dict[str, TailValidationValue],
    control_removed: tuple[str, ...],
    before: Mapping[str, TailValidationValue],
    precision: dict[str, TailValidationValue],
) -> cython.bint:
    """Accept an else-body membership loss covered by the helper multiset."""
    value: object

    if any(value != "if:else" and not value.startswith("if-else-body-calls:else:") for value in iter(control_removed)):
        return False
    if not _delta_other_fields_stable_8616(delta, frozenset({"helper_calls", "control_flow_effects"})):
        return False
    helper_counter = _canonicalize_summary_field_counter_8616("helper_calls", before.get("helper_calls", ()) or ())
    removed_else_calls: Counter[str] = Counter()
    for value in control_removed:
        if not value.startswith("if-else-body-calls:else:"):
            continue
        calls = value.removeprefix("if-else-body-calls:else:").split(",")
        removed_else_calls.update(
            _canonicalize_helper_call_fingerprint_for_compare_8616(call) for call in iter(calls) if call
        )
    if any(count > helper_counter.get(call, 0) for call, count in builtins.iter(removed_else_calls.items())):
        return False
    precision["if_else_body_membership_structuring"] = {
        "control_flow_effects": {"added": (), "removed": control_removed}
    }
    control_delta["added"] = ()
    control_delta["removed"] = ()
    return True


def _suppress_added_membership_8616(
    delta: dict[str, TailValidationValue],
    control_delta: dict[str, TailValidationValue],
    control_added: tuple[str, ...],
    normalized_added_parts: list[tuple[str, tuple[str, ...]]],
    after: Mapping[str, TailValidationValue],
    precision: dict[str, TailValidationValue],
) -> cython.bint:
    """Accept an added-only body-call superset covered by helper evidence."""
    _added_prefix: object
    added_calls: object

    helper_counter = _canonicalize_summary_field_counter_8616("helper_calls", after.get("helper_calls", ()) or ())
    added_call_counter: Counter[str] = Counter()
    for _added_prefix, added_calls in normalized_added_parts:
        added_call_counter.update(
            _canonicalize_helper_call_fingerprint_for_compare_8616(call) for call in iter(added_calls)
        )
    if any(count > helper_counter.get(call, 0) for call, count in builtins.iter(added_call_counter.items())):
        return False
    precision["if_body_call_membership_structuring"] = {
        "control_flow_effects": {"added": control_added, "removed": ()}
    }
    control_delta["added"] = ()
    control_delta["removed"] = ()
    return True


def _added_parts_cover_removed_parts_8616(
    added_parts: list[tuple[str, tuple[str, ...]]],
    removed_parts: list[tuple[str, tuple[str, ...]]],
) -> cython.bint:
    """Return whether added body-call parts strictly cover every removal."""
    match_idx: object
    added_item: object
    idx: object
    removed_calls: object
    removed_prefix: object

    used_added: set[cython.longlong] = set()
    for removed_prefix, removed_calls in removed_parts:
        removed_counter = Counter(removed_calls)
        match_idx = None
        for idx, added_item in enumerate(added_parts):
            if idx in used_added:
                continue
            added_prefix, added_calls = added_item
            if added_prefix != removed_prefix:
                continue
            added_counter = Counter(added_calls)
            if not removed_counter or any(
                count > added_counter.get(call, 0) for call, count in builtins.iter(removed_counter.items())
            ):
                continue
            if added_counter == removed_counter:
                continue
            match_idx = idx
            break
        if match_idx is None:
            return False
        used_added.add(match_idx)
    return operator.eq(len(used_added), len(added_parts))


@cython.ccall
def _helper_multiset_stable_gate_8616(
    helper_delta: TailValidationValue,
    before: Mapping[str, TailValidationValue],
    after: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Return whether helper calls are unchanged as a multiset."""

    if not isinstance(helper_delta, dict):
        return False
    if _boundary_tuple_8616(helper_delta.get("added", ()) or ()) or _boundary_tuple_8616(
        helper_delta.get("removed", ()) or ()
    ):
        return False
    return operator.eq(_canonicalize_summary_field_counter_8616("helper_calls", before.get("helper_calls", ()) or ()), (
        _canonicalize_summary_field_counter_8616("helper_calls", after.get("helper_calls", ()) or ())
    ))


def _membership_control_parts_8616(
    control_delta: dict[str, TailValidationValue],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the string-normalized control add/remove tuples."""

    control_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("added", ()) or ()))
    )
    control_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("removed", ()) or ()))
    )
    return control_added, control_removed


def _suppress_added_removed_membership_8616(
    delta: dict[str, TailValidationValue],
    control_delta: dict[str, TailValidationValue],
    control_added: tuple[str, ...],
    control_removed: tuple[str, ...],
    after: Mapping[str, TailValidationValue],
    precision: dict[str, TailValidationValue],
) -> None:
    """Suppress the added-removed if-body membership supersets that survive."""

    if any(not value.startswith("if-body-calls:") for value in iter(control_added + control_removed)):
        return

    if not _delta_other_fields_stable_8616(delta, frozenset({"helper_calls", "control_flow_effects"})):
        return

    added_parts = [_split_control_flow_body_call_effect_8616(value) for value in iter(control_added)]
    removed_parts = [_split_control_flow_body_call_effect_8616(value) for value in iter(control_removed)]
    if any(item is None for item in iter(added_parts + removed_parts)):
        return
    normalized_added_parts = [item for item in iter(added_parts) if item is not None]
    normalized_removed_parts = [item for item in iter(removed_parts) if item is not None]
    if not control_removed:
        _suppress_added_membership_8616(
            delta, control_delta, control_added, normalized_added_parts, after, precision
        )
        return

    if not _added_parts_cover_removed_parts_8616(normalized_added_parts, normalized_removed_parts):
        return

    precision["if_body_call_membership_structuring"] = {
        "control_flow_effects": {"added": control_added, "removed": control_removed}
    }
    control_delta["added"] = ()
    control_delta["removed"] = ()


@cython.ccall
def _suppress_if_body_call_membership_structuring_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify an if-body call membership refinement with no call-count change.

    The pre-structuring surface can know a branch condition and all helper
    calls, but only associate the first call with the branch body.  After
    structuring, the same condition may own a larger body-call set, as in
    ``if (fSound) { Beep(); Sleep(); return; } Sleep();``.  This is accepted
    only when the complete helper-call multiset is unchanged and the delta is
    strictly an ``if-body-calls`` superset for the same condition prefix.
    """
    after: object
    before: object
    control_delta: object
    delta: object
    precision: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    before = diff.get("before")
    after = diff.get("after")
    if (
        not isinstance(delta, dict)
        or not isinstance(precision, dict)
        or not isinstance(before, Mapping)
        or not isinstance(after, Mapping)
    ):
        return

    if not _helper_multiset_stable_gate_8616(delta.get("helper_calls"), before, after):
        return

    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, dict):
        return
    control_added, control_removed = _membership_control_parts_8616(control_delta)
    if not control_added:
        if not control_removed:
            return
        _suppress_removed_else_membership_8616(
            delta, control_delta, control_removed, before, precision
        )
        return
    _suppress_added_removed_membership_8616(
        delta, control_delta, control_added, control_removed, after, precision
    )


_UNRESOLVED_CALL_ARGUMENT_RE_8616 = re.compile(r"virtual:tmp_[0-9]+")


@cython.ccall
def _balanced_expression_end_8616(text: str) -> int:
    """Return the index just past the first balanced expression of a fingerprint."""
    index = 0
    while index < len(text) and (text[index].isalnum() or text[index] in "_:"):
        index += 1
    if index >= len(text) or text[index] != "(":
        return -1
    depth = 0
    while index < len(text):
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return -1


@cython.ccall
def _split_call_arguments_8616(text: str) -> tuple:
    """Split one call's argument text on top-level commas."""
    arguments: list[str] = []
    depth = 0
    start = 0
    index = 0
    if not text:
        return ()
    while index < len(text):
        character = text[index]
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        elif character == "," and depth == 0:
            arguments.append(text[start:index])
            start = index + 1
        index += 1
    arguments.append(text[start:])
    return tuple(arguments)


@cython.ccall
def _call_argument_segments_8616(token: str) -> tuple:
    """Split a fingerprint into literal text and the argument tuples of its call lanes.

    The result alternates a literal that ends with ``(`` of a call lane and
    the tuple of that call's top-level arguments. A call inside an argument
    stays inside that argument text and is compared recursively.
    """
    segments: list[object] = []
    index = 0
    start = 0
    open_paren = 0
    depth = 0
    close_paren = -1
    position = 0
    while index < len(token):
        start = token.find("call:", index)
        if start < 0:
            break
        if start > 0 and token[start - 1] not in "(,":
            index = start + 5
            continue
        open_paren = token.find("(", start)
        if open_paren < 0:
            break
        for position in range(open_paren, len(token)):
            if token[position] == "(":
                depth += 1
            elif token[position] == ")":
                depth -= 1
                if depth == 0:
                    close_paren = position
                    break
        if close_paren < 0:
            break
        segments.append(token[index:open_paren + 1])
        segments.append(_split_call_arguments_8616(token[open_paren + 1:close_paren]))
        index = close_paren + 1
    segments.append(token[index:])
    return tuple(segments)


@cython.ccall
def _call_argument_comparison_8616(removed_argument: str, added_argument: str) -> cython.longlong:
    """Compare one call argument of two fingerprints.

    Returns 0 when identical, 1 when an unresolved ``virtual:tmp_N`` carrier
    resolved to a concrete value (an argument that is itself a call is
    compared the same way and must have resolved), -1 on any other change.
    """
    if operator.eq(removed_argument, added_argument):
        return 0
    if "call:" in removed_argument or "call:" in added_argument:
        return 1 if _unresolved_arguments_resolved_8616(removed_argument, added_argument) else -1
    if (
        _UNRESOLVED_CALL_ARGUMENT_RE_8616.fullmatch(removed_argument) is None
        or "virtual:tmp_" in added_argument
    ):
        return -1
    return 1


@cython.ccall
def _unresolved_arguments_resolved_8616(removed: str, added: str) -> cython.bint:
    """Return whether two fingerprints differ only by unresolved call arguments resolving.

    Both must split into the same literals and call lanes with equally many
    arguments. Each argument is identical, or an unresolved ``virtual:tmp_N``
    carrier on the removed side against a concrete value on the added side;
    an argument that itself contains a call is compared the same way. At
    least one argument must have resolved.
    """
    removed_segments = _call_argument_segments_8616(removed)
    added_segments = _call_argument_segments_8616(added)
    resolved = False
    if operator.ne(len(removed_segments), len(added_segments)):
        return False
    for index in range(len(removed_segments)):
        left = removed_segments[index]
        right = added_segments[index]
        if isinstance(left, str):
            if not isinstance(right, str) or operator.ne(left, right):
                return False
            continue
        if isinstance(right, str) or operator.ne(len(left), len(right)):
            return False
        for position in range(len(left)):
            outcome = _call_argument_comparison_8616(left[position], right[position])
            if outcome < 0:
                return False
            resolved = resolved or outcome == 1
    return resolved


@cython.ccall
def _first_unresolved_argument_match_8616(removed_token: str, added: tuple, used: list) -> int:
    """Return the first unused added fingerprint pairing with ``removed_token``, else -1."""
    index = 0
    while index < len(added):
        if not used[index] and _unresolved_arguments_resolved_8616(removed_token, added[index]):
            return index
        index += 1
    return -1


@cython.ccall
def _unresolved_argument_precision_pair_8616(removed: tuple, added: tuple) -> cython.bint:
    """Return whether removed and added fingerprints pair by unresolved call arguments resolving.

    Every removed item must pair with one unused added item; nothing may be
    left over, so nothing on either side is ignored.
    """
    removed_token: str
    index: int
    if operator.ne(len(removed), len(added)):
        return False
    used = [False] * len(added)
    for removed_token in builtins.iter(removed):
        index = _first_unresolved_argument_match_8616(removed_token, added, used)
        if index < 0:
            return False
        used[index] = True
    return True


@cython.ccall
def _split_condition_control_effect_8616(token: str) -> object:
    """Split an ``if`` or ``if-body-calls`` effect into kind, condition, suffix."""
    rest: str
    end: int
    if token.startswith("if:"):
        return ("if", token[3:], "")
    if not token.startswith("if-body-calls:"):
        return None
    rest = token[len("if-body-calls:"):]
    end = _balanced_expression_end_8616(rest)
    if end <= 0 or end >= len(rest) or rest[end] != ":":
        return None
    return ("if-body-calls", rest[:end], rest[end:])


@cython.ccall
def _condition_fingerprint_strings_8616(field_delta: object) -> tuple:
    """Return the removed and added fingerprint strings of one conditions delta."""
    removed: list[str] = []
    added: list[str] = []
    value: object
    for value in builtins.iter(_boundary_tuple_8616(field_delta.get("removed", ()) or ())):
        removed.append(str(value))
    for value in builtins.iter(_boundary_tuple_8616(field_delta.get("added", ()) or ())):
        added.append(str(value))
    return tuple(removed), tuple(added)


@cython.ccall
def _split_control_effects_8616(tokens: tuple) -> object:
    """Split ``if``/``if-body-calls`` effects, or return None for any other kind."""
    parts: list[object] = []
    part: object
    for token in builtins.iter(tokens):
        part = _split_condition_control_effect_8616(token)
        if part is None:
            return None
        parts.append(part)
    return parts


@cython.ccall
def _condition_effects_consume_pairs_8616(removed_parts: list, added_parts: list) -> None:
    """Remove every pair of removed and added effects of the same kind, suffix and resolved condition.

    Each removed effect takes the first added one of its kind whose call list is
    identical and whose condition differs only by unresolved call arguments
    resolving. What remains in both lists is exactly the effects without a
    counterpart; the caller decides what a leftover may be.
    """
    index: int
    position: int = 0
    while position < len(removed_parts):
        kind, condition, suffix = removed_parts[position]
        match = -1
        for index in range(len(added_parts)):
            added_kind, added_condition, added_suffix = added_parts[index]
            if (
                added_kind == kind
                and added_suffix == suffix
                and _unresolved_argument_precision_pair_8616((condition,), (added_condition,))
            ):
                match = index
                break
        if match < 0:
            position += 1
            continue
        removed_parts.pop(position)
        added_parts.pop(match)


@cython.ccall
def _added_effects_are_paired_memberships_8616(added_parts: list, paired_conditions: frozenset) -> cython.bint:
    """Return whether every effect without a counterpart is an if-body-calls membership."""
    for kind, condition, _suffix in builtins.iter(added_parts):
        if kind != "if-body-calls" or condition not in paired_conditions:
            return False
    return True


@cython.ccall
def _tail_delta_views_8616(diff: object) -> tuple:
    """Return (delta, precision, before, after) of a comparison diff, or empties when malformed."""
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    before = diff.get("before")
    after = diff.get("after")
    if (
        not isinstance(delta, dict)
        or not isinstance(precision, dict)
        or not isinstance(before, Mapping)
        or not isinstance(after, Mapping)
    ):
        return (), (), (), ()
    return delta, precision, before, after


@cython.ccall
def _split_selector_return_effect_8616(token: str) -> object:
    """Split a ``selector-return`` effect, or return ``None`` for any other or malformed token.

    The result is ``(condition, inverse_condition, false_returns, true_returns)``.
    """
    prefix: str = "selector-return:"
    payload: object
    if not token.startswith(prefix):
        return None
    try:
        payload = json.loads(token[len(prefix):])
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    condition = payload.get("condition")
    inverse = payload.get("inverse_condition")
    false_returns = payload.get("false_returns")
    true_returns = payload.get("true_returns")
    if not isinstance(condition, str) or not isinstance(inverse, str):
        return None
    if not isinstance(false_returns, list) or not isinstance(true_returns, list):
        return None
    return (condition, inverse, tuple(false_returns), tuple(true_returns))


@cython.ccall
def _selector_returns_pair_8616(removed: tuple, added: tuple) -> cython.bint:
    """Return whether two selector-return effects differ only by unresolved call arguments resolving.

    Both return arms must be identical, the guard and its inverse must each be
    the same condition or that condition with its carriers resolved, and the
    added side must be concrete: a lane that still names a carrier resolved
    nothing and is not accepted.
    """
    lane: int
    if operator.ne(removed[2], added[2]) or operator.ne(removed[3], added[3]):
        return False
    for lane in range(2):
        if operator.eq(removed[lane], added[lane]):
            if "virtual:tmp_" in added[lane]:
                return False
        elif not _unresolved_arguments_resolved_8616(removed[lane], added[lane]):
            return False
    return True


@cython.ccall
def _selector_returns_all_pair_8616(removed: tuple, added: tuple) -> cython.bint:
    """Pair every removed selector-return with one unused added one; nothing may be left over."""
    if operator.ne(len(removed), len(added)):
        return False
    used = [False] * len(added)
    for removed_part in removed:
        match = -1
        for index in range(len(added)):
            if not used[index] and _selector_returns_pair_8616(removed_part, added[index]):
                match = index
                break
        if match < 0:
            return False
        used[match] = True
    return True


@cython.ccall
def _removed_effects_are_self_memberships_8616(removed_parts: list, paired_conditions: frozenset) -> cython.bint:
    """Return whether every removed effect without a counterpart is a self-referential body-call membership.

    ``if-body-calls:C:calls`` lists the calls a branch body executes. A call that
    is an operand of ``C`` produced the tested value before the branch and can
    never execute inside the body the branch guards, so such a membership names
    where the pre-structuring surface nested the call, not a call structuring
    made unconditional.
    """
    call: str
    for kind, condition, suffix in builtins.iter(removed_parts):
        if kind != "if-body-calls" or condition not in paired_conditions or not suffix.startswith(":"):
            return False
        for call in suffix[1:].split(","):
            if not call.startswith("addr:") or operator.eq(condition.find("call:" + call + "("), -1):
                return False
    return True


@cython.ccall
def _call_argument_control_parts_8616(control_added: tuple, control_removed: tuple) -> object:
    """Split both control deltas of the call-argument precision bundle into their typed parts.

    Returns ``(selector_added, selector_removed, added_parts, removed_parts)``;
    ``selector_*`` hold split ``selector-return`` effects and ``*_parts`` the
    split ``if``/``if-body-calls`` effects. ``None`` when any token is of
    another kind or malformed.
    """
    selector_added: list = []
    selector_removed: list = []
    condition_added: list = []
    condition_removed: list = []
    part: object
    token: str
    for token in control_added:
        if token.startswith("selector-return:"):
            part = _split_selector_return_effect_8616(token)
            if part is None:
                return None
            selector_added.append(part)
        else:
            condition_added.append(token)
    for token in control_removed:
        if token.startswith("selector-return:"):
            part = _split_selector_return_effect_8616(token)
            if part is None:
                return None
            selector_removed.append(part)
        else:
            condition_removed.append(token)
    added_parts = _split_control_effects_8616(tuple(condition_added))
    removed_parts = _split_control_effects_8616(tuple(condition_removed))
    if added_parts is None or removed_parts is None:
        return None
    return (selector_added, selector_removed, added_parts, removed_parts)


@cython.ccall
def _call_argument_effects_pair_8616(parts: tuple, added_conditions: tuple, removed_conditions: tuple) -> cython.bint:
    """Return whether the split control effects of the call-argument bundle pair by resolution.

    Every removed ``if``/``if-body-calls`` effect pairs with an added one of its
    kind, suffix and resolved condition; every removed ``selector-return`` pairs
    with an added one; an effect left without a counterpart is an added
    ``if-body-calls`` membership of a paired added condition, or a removed
    membership naming only the calls of its own paired condition. Paired
    effects are removed from ``parts`` as they are consumed.
    """
    selector_added, selector_removed, added_parts, removed_parts = parts
    if not _selector_returns_all_pair_8616(tuple(selector_removed), tuple(selector_added)):
        return False
    _condition_effects_consume_pairs_8616(removed_parts, added_parts)
    if not _added_effects_are_paired_memberships_8616(added_parts, frozenset(added_conditions)):
        return False
    return _removed_effects_are_self_memberships_8616(removed_parts, frozenset(removed_conditions))


@cython.ccall
def _suppress_unresolved_call_argument_precision_structuring_delta_8616(diff: object) -> None:
    """Classify call arguments resolving from carriers to values inside branch conditions.

    The pre-structuring surface names a pushed call argument by an unresolved
    temporary carrier (``call:addr:f(virtual:tmp_44)``); structuring recovers
    the stored value and the same condition reads ``call:addr:f(const:7)``.
    This is comparison precision only. It is accepted only when every changed
    condition, every ``if``/``if-body-calls`` effect and every
    ``selector-return`` effect pairs that way, each added side is concrete, an
    effect without a counterpart is an ``if-body-calls`` membership of a paired
    condition (added) or of that kind naming only its own condition's calls
    (removed), and the helper-call multiset and every other observable field
    are unchanged.
    """
    delta, precision, before, after = _tail_delta_views_8616(diff)
    if not delta:
        return
    condition_delta = delta.get("conditions")
    control_delta = delta.get("control_flow_effects")
    if not isinstance(condition_delta, dict) or not isinstance(control_delta, dict):
        return
    removed_conditions, added_conditions = _condition_fingerprint_strings_8616(condition_delta)
    if not removed_conditions:
        return
    if not _unresolved_argument_precision_pair_8616(removed_conditions, added_conditions):
        return
    if not _delta_other_fields_stable_8616(delta, frozenset({"conditions", "control_flow_effects"})):
        return
    control_added, control_removed = _membership_control_parts_8616(control_delta)
    parts = _call_argument_control_parts_8616(control_added, control_removed)
    if parts is None or not _call_argument_effects_pair_8616(parts, added_conditions, removed_conditions):
        return
    _selector_added, _selector_removed, added_parts, removed_parts = parts
    if (added_parts or removed_parts) and not _helper_multiset_stable_gate_8616(
        delta.get("helper_calls"), before, after,
    ):
        return
    precision["unresolved_call_argument_precision_structuring"] = {
        "conditions": {"added": added_conditions, "removed": removed_conditions},
        "control_flow_effects": {"added": control_added, "removed": control_removed},
    }
    condition_delta["added"] = ()
    condition_delta["removed"] = ()
    control_delta["added"] = ()
    control_delta["removed"] = ()


def _suppress_helper_calls_accounted_by_control_body_calls_8616(diff: dict[str, TailValidationValue]) -> None:
    """Suppress top-level helper-call accounting loss when body-call evidence remains.

    Some postprocess cleanup can change how validation walks helper calls:
    top-level ``helper_calls`` may lose entries while the same calls remain in
    structured ``*-body-calls`` control-flow evidence.  This is comparison
    precision only.  It is accepted only when the helper delta has no additions,
    every removed call is still present in the after-summary body-call multiset,
    and all other observable fields are stable.
    """
    after: object
    delta: object
    helper_delta: object
    precision: object
    field_delta: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    after = diff.get("after")
    if not isinstance(delta, dict) or not isinstance(precision, dict) or not isinstance(after, Mapping):
        return

    helper_delta = delta.get("helper_calls")
    if not isinstance(helper_delta, dict):
        return
    helper_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(helper_delta.get("added", ()) or ()))
    )
    helper_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(helper_delta.get("removed", ()) or ()))
    )
    if helper_added or not helper_removed:
        return

    for field_name, field_delta in delta.items():
        if field_name == "helper_calls":
            continue
        if not isinstance(field_delta, dict):
            return
        if field_delta.get("added", ()) or field_delta.get("removed", ()):
            return

    after_control_counter = _control_body_call_token_counter_8616(after.get("control_flow_effects", ()) or ())
    removed_counter = Counter(_canonicalize_helper_call_fingerprint_for_compare_8616(value) for value in iter(helper_removed))
    if not after_control_counter:
        return
    if any(count > after_control_counter.get(call, 0) for call, count in builtins.iter(removed_counter.items())):
        return

    precision["helper_calls_accounted_by_control_body_calls"] = {
        "helper_calls": {"added": helper_added, "removed": helper_removed}
    }
    helper_delta["added"] = ()
    helper_delta["removed"] = ()


def _control_body_call_effect_without_calls_8616(value: str, removed_calls: set[str]) -> str | None:
    """Return a body-call effect fingerprint with selected helper calls removed."""
    split: object
    split = _split_control_flow_body_call_effect_8616(value)
    if split is None:
        return None
    prefix, calls = split
    kept = tuple(
        call for call in iter(calls) if _canonicalize_helper_call_fingerprint_for_compare_8616(call) not in removed_calls
    )
    return f"{prefix}{','.join(kept)}" if kept else None


def _canonical_control_flow_effect_for_compare_8616(value: str) -> str:
    """Return the canonical validation-comparison form for one control-flow effect."""
    offset: object
    split: object
    write_split: object
    location: object
    split = _split_control_flow_body_call_effect_8616(value)
    if split is not None:
        prefix, calls = split
        normalized_calls = tuple(_canonicalize_helper_call_fingerprint_for_compare_8616(call) for call in iter(calls))
        if prefix.endswith(":") and ":" in prefix[:-1]:
            kind, condition = prefix[:-1].split(":", 1)
            normalized_condition = _canonicalize_condition_fingerprint_for_compare_8616(condition)
            return f"{kind}:{normalized_condition}:{','.join(normalized_calls)}"
        return f"{prefix}{','.join(normalized_calls)}"
    write_split = _split_control_flow_loop_body_write_effect_8616(value)
    if write_split is not None:
        prefix, locations = write_split
        normalized_locations: list[str] = []
        for location in locations:
            canonical_location = _canonicalize_segmented_write_fingerprint_for_compare_8616(location)
            offset = _tail_validation_ds_global_write_offset_8616(canonical_location)
            if offset is None:
                offset = _tail_validation_linear_ds_write_offset_8616(canonical_location)
            normalized_location = f"ds_global:{offset:#x}" if offset is not None else canonical_location
            if normalized_location not in normalized_locations:
                normalized_locations.append(normalized_location)
        if prefix.endswith(":") and ":" in prefix[:-1]:
            kind, condition = prefix[:-1].split(":", 1)
            normalized_condition = _canonicalize_condition_fingerprint_for_compare_8616(condition)
            return f"{kind}:{normalized_condition}:{','.join(sorted(normalized_locations))}"
        return f"{prefix}{','.join(sorted(normalized_locations))}"
    normalized_control_flow = _canonicalize_condition_fingerprint_for_compare_8616(value)
    normalized_control_flow = _canonicalize_embedded_helper_call_tokens_for_compare_8616(normalized_control_flow)
    return normalized_control_flow


def _helper_removed_delta_parts_8616(
    helper_delta: TailValidationValue,
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Return helper add/remove tuples only for a pure removal delta."""

    if not isinstance(helper_delta, dict):
        return None
    helper_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(helper_delta.get("added", ()) or ()))
    )
    helper_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(helper_delta.get("removed", ()) or ()))
    )
    if helper_added or not helper_removed:
        return None
    return helper_added, helper_removed


def _removed_helpers_accounted_in_after_text_8616(
    after: Mapping[str, TailValidationValue],
    removed_call_tokens: set[str],
) -> cython.bint:
    """Return whether every removed helper still appears in after evidence."""

    after_condition_text = "\n".join(
        str(value)
        for value in iter(_boundary_tuple_8616(after.get("conditions", ()) or ())
        + _boundary_tuple_8616(after.get("control_flow_effects", ()) or ()))
    )
    return all(f"call:{helper}" in after_condition_text for helper in iter(removed_call_tokens))


def _control_body_call_delta_gate_8616(
    control_delta: dict[str, TailValidationValue],
    removed_calls: set[str],
    after: Mapping[str, TailValidationValue],
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    """Return control tuples when every change stays in body-call effects."""
    reduced: object
    added_effect: object
    removed_effect: object

    control_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("added", ()) or ()))
    )
    control_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("removed", ()) or ()))
    )
    after_controls = {
        _canonical_control_flow_effect_for_compare_8616(str(value))
        for value in builtins.iter(_boundary_tuple_8616(after.get("control_flow_effects", ()) or ()))
        if "-body-calls:" in str(value)
    }
    for removed_effect in control_removed:
        if "-body-calls:" not in removed_effect:
            return None
        reduced = _control_body_call_effect_without_calls_8616(removed_effect, removed_calls)
        if reduced is not None and _canonical_control_flow_effect_for_compare_8616(reduced) not in after_controls:
            return None
    for added_effect in control_added:
        if "-body-calls:" not in added_effect:
            return None
    return control_added, control_removed


@cython.ccall
def _suppress_helper_calls_accounted_by_conditions_8616(diff: dict[str, TailValidationValue]) -> None:
    """Suppress helper-call loss when the same calls remain in condition evidence."""
    after: object
    control_delta: object
    control_parts: object
    delta: object
    helper_parts: object
    precision: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    after = diff.get("after")
    if not isinstance(delta, dict) or not isinstance(precision, dict) or not isinstance(after, Mapping):
        return

    helper_parts = _helper_removed_delta_parts_8616(delta.get("helper_calls"))
    if helper_parts is None:
        return
    helper_added, helper_removed = helper_parts
    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, dict):
        return

    if not _delta_other_fields_stable_8616(delta, frozenset({"helper_calls", "control_flow_effects"})):
        return

    removed_call_tokens = set(helper_removed)
    removed_calls = {_canonicalize_helper_call_fingerprint_for_compare_8616(value) for value in iter(removed_call_tokens)}
    if not _removed_helpers_accounted_in_after_text_8616(after, removed_call_tokens):
        return

    control_parts = _control_body_call_delta_gate_8616(control_delta, removed_calls, after)
    if control_parts is None:
        return
    control_added, control_removed = control_parts

    precision["helper_calls_accounted_by_conditions"] = {
        "helper_calls": {"added": helper_added, "removed": helper_removed},
        "control_flow_effects": {"added": control_added, "removed": control_removed},
    }
    helper_delta = delta["helper_calls"]
    helper_delta["added"] = ()
    helper_delta["removed"] = ()
    control_delta["added"] = ()
    control_delta["removed"] = ()

@cython.ccall
def _value_mentions_helper_target_8616(value: str, helper_target: str) -> cython.bint:
    """Return whether a validation fingerprint references a helper target."""
    return helper_target in value or f"call:{helper_target}" in value


def _loop_body_write_effect_has_only_register_carriers_8616(value: str) -> cython.bint:
    """Return whether a loop body-write effect contains only register carriers."""
    locations: object
    locations = _control_flow_loop_body_write_locations_8616(value)
    return locations is not None and all(location.startswith("reg:") for location in iter(locations))


def _after_control_mentions_helper_as_loop_evidence_8616(after_controls: Sequence[str], helper_target: str) -> cython.bint:
    """Return whether after-summary loop evidence still accounts for a helper."""
    return any(
        _value_mentions_helper_target_8616(value, helper_target)
        and ("-body-calls:" in value or value.startswith(("while:", "for:", "dowhile:", "do-while:")))
        for value in iter(after_controls)
    )


def _no_condition_change_carrier_arm_8616(
    control_added: tuple[str, ...],
    control_removed: tuple[str, ...],
    helper_removed: tuple[str, ...],
) -> cython.bint:
    """Accept loop carriers absorbed into existing loop-head evidence."""
    value: object

    for value in control_added:
        if not (
            value.startswith(("while:", "for:", "dowhile:", "do-while:"))
            and any(
                _value_mentions_helper_target_8616(value, helper_target)
                for helper_target in iter(helper_removed)
            )
        ):
            return False
    for value in control_removed:
        if value in {
            "while:const:True",
            "for:const:True",
            "dowhile:const:True",
            "do-while:const:True",
        }:
            continue
        if not _loop_body_write_effect_has_only_register_carriers_8616(value):
            return False
    return True


def _carrier_arm_added_loop_kind_8616(
    added_condition: str,
    control_added: tuple[str, ...],
    helper_removed: tuple[str, ...],
    condition_mentions_removed_helper: cython.bint,
) -> str | None:
    """Return the loop kind when the added controls match the carrier shape."""

    loop_kinds = ("while", "for", "dowhile", "do-while")
    added_loop_kinds = tuple(
        kind for kind in iter(loop_kinds) if f"{kind}:{added_condition}" in control_added
    )
    if len(added_loop_kinds) != 1:
        return None
    loop_kind = added_loop_kinds[0]
    added_body_call_controls = {
        value
        for value in iter(control_added)
        if value.startswith(f"{loop_kind}-body-calls:{added_condition}:")
        and any(
            _value_mentions_helper_target_8616(value, helper_target) for helper_target in iter(helper_removed)
        )
    }
    if not condition_mentions_removed_helper and not added_body_call_controls:
        return None
    allowed_added_controls = {f"{loop_kind}:{added_condition}"}
    allowed_added_controls.update(added_body_call_controls)
    if operator.ne(set(control_added), allowed_added_controls):
        return None
    return loop_kind


def _carrier_arm_removed_controls_gate_8616(
    loop_kind: str,
    removed_break_condition: str | None,
    control_removed: tuple[str, ...],
    helper_removed: tuple[str, ...],
) -> cython.bint:
    """Return whether the removed controls match the carrier fold shape."""

    if removed_break_condition is None:
        allowed_removed_controls = {f"{loop_kind}:const:True"}
    else:
        required_removed_controls = {
            f"{loop_kind}:const:True",
            f"ifbreak:{removed_break_condition}",
        }
        if not required_removed_controls.issubset(control_removed):
            return False
        allowed_removed_controls = set(required_removed_controls)
    allowed_removed_controls.update(
        value
        for value in iter(control_removed)
        if value.startswith(f"{loop_kind}-body-calls:const:True:")
        and any(
            _value_mentions_helper_target_8616(value, helper_target) for helper_target in iter(helper_removed)
        )
    )
    allowed_removed_controls.update(
        value
        for value in iter(control_removed)
        if _loop_body_write_effect_has_only_register_carriers_8616(value)
    )
    return operator.eq(set(control_removed), allowed_removed_controls)


def _condition_change_carrier_arm_8616(
    condition_added: tuple[str, ...],
    condition_removed: tuple[str, ...],
    control_added: tuple[str, ...],
    control_removed: tuple[str, ...],
    helper_removed: tuple[str, ...],
) -> cython.bint:
    """Accept a restructured loop condition carrying the removed helper."""
    loop_kind: object
    removed_break_condition: object

    if len(condition_added) != 1:
        return False
    added_condition = normalize_condition_fingerprint_string_8616(condition_added[0])
    condition_mentions_removed_helper = any(
        _value_mentions_helper_target_8616(added_condition, helper_target)
        for helper_target in iter(helper_removed)
    )
    if not condition_mentions_removed_helper and "call:" not in added_condition:
        return False

    removed_nonconstant_conditions = tuple(value for value in iter(condition_removed) if value != "const:True")
    if len(removed_nonconstant_conditions) > 1:
        return False
    removed_break_condition = (
        normalize_condition_fingerprint_string_8616(removed_nonconstant_conditions[0])
        if removed_nonconstant_conditions
        else None
    )
    if removed_break_condition is not None:
        inverted_break_condition = invert_condition_fingerprint_string_8616(removed_break_condition)
        if operator.ne(normalize_condition_fingerprint_string_8616(inverted_break_condition or ""), added_condition):
            return False

    loop_kind = _carrier_arm_added_loop_kind_8616(
        added_condition, control_added, helper_removed, condition_mentions_removed_helper
    )
    if loop_kind is None:
        return False
    return _carrier_arm_removed_controls_gate_8616(
        loop_kind, removed_break_condition, control_removed, helper_removed
    )


def _suppress_loop_condition_call_result_carrier_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify a call-result carrier disappearing into a structured loop condition.

    Structuring can turn ``while (true)`` plus a helper-backed compare carrier
    into cleaner loop evidence where the same helper remains in body-call or
    condition evidence.  This is comparison precision only: the removed helper
    must still be referenced by after-summary loop evidence, and removed body
    writes must be register-only call-result carriers.
    """
    after: object
    condition_delta: object
    control_delta: object
    delta: object
    helper_delta: object
    precision: object
    helper_target: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    after = diff.get("after")
    if not isinstance(delta, dict) or not isinstance(precision, dict) or not isinstance(after, Mapping):
        return

    helper_delta = delta.get("helper_calls")
    condition_delta = delta.get("conditions")
    control_delta = delta.get("control_flow_effects")
    if (
        not isinstance(helper_delta, dict)
        or not isinstance(condition_delta, dict)
        or not isinstance(control_delta, dict)
    ):
        return

    helper_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(helper_delta.get("added", ()) or ()))
    )
    helper_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(helper_delta.get("removed", ()) or ()))
    )
    if helper_added or not helper_removed or any(not value.startswith("addr:") for value in iter(helper_removed)):
        return

    condition_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(condition_delta.get("added", ()) or ()))
    )
    condition_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(condition_delta.get("removed", ()) or ()))
    )
    control_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("added", ()) or ()))
    )
    control_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("removed", ()) or ()))
    )

    after_controls = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(after.get("control_flow_effects", ()) or ()))
    )
    for helper_target in helper_removed:
        if not _after_control_mentions_helper_as_loop_evidence_8616(after_controls, helper_target):
            return

    if not condition_added and not condition_removed:
        if not _no_condition_change_carrier_arm_8616(control_added, control_removed, helper_removed):
            return
    elif not _condition_change_carrier_arm_8616(
        condition_added, condition_removed, control_added, control_removed, helper_removed
    ):
        return

    if not _delta_other_fields_stable_8616(
        delta, frozenset({"helper_calls", "conditions", "control_flow_effects"})
    ):
        return

    precision["loop_condition_call_result_carrier_structuring"] = {
        "helper_calls": {"added": helper_added, "removed": helper_removed},
        "conditions": {"added": condition_added, "removed": condition_removed},
        "control_flow_effects": {"added": control_added, "removed": control_removed},
    }
    helper_delta["added"] = ()
    helper_delta["removed"] = ()
    condition_delta["added"] = ()
    condition_delta["removed"] = ()
    control_delta["added"] = ()
    control_delta["removed"] = ()


@cython.ccall
def _suppress_flags_register_write_condition_transfer_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    delta: object
    precision: object
    register_delta: object
    field_delta: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    register_delta = delta.get("register_writes")
    if not isinstance(register_delta, dict):
        return
    added = _boundary_tuple_8616(register_delta.get("added", ()) or ())
    removed = _boundary_tuple_8616(register_delta.get("removed", ()) or ())
    if added or removed != ("reg:flags",):
        return
    for field_name, field_delta in delta.items():
        if field_name == "register_writes":
            continue
        if not isinstance(field_delta, dict):
            return
        if field_delta.get("added", ()) or field_delta.get("removed", ()):
            return
    precision["flags_register_condition_transfer"] = {"register_writes": {"added": added, "removed": removed}}
    register_delta["added"] = ()
    register_delta["removed"] = ()


def _call_feeder_control_gate_8616(
    control_added: tuple[TailValidationValue, ...],
    register_added: tuple[TailValidationValue, ...],
) -> cython.bint:
    """Return whether control effects prove a loop-body call feeding a register."""

    if not control_added or any(
        not value.startswith(("while-body-calls:", "while-body-writes:")) for value in iter(control_added)
    ):
        return False
    if not any(":call:" in value or ":name:" in value for value in iter(control_added)):
        return False
    return any(any(str(reg) in value for reg in iter(register_added)) for value in iter(control_added))


def _suppress_void_return_loop_call_feeder_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    control_delta: object
    delta: object
    precision: object
    register_delta: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    register_delta = delta.get("register_writes")
    control_delta = delta.get("control_flow_effects")
    if not isinstance(register_delta, dict) or not isinstance(control_delta, dict):
        return
    register_added = _boundary_tuple_8616(register_delta.get("added", ()) or ())
    register_removed = _boundary_tuple_8616(register_delta.get("removed", ()) or ())
    control_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("added", ()) or ()))
    )
    control_removed = _boundary_tuple_8616(control_delta.get("removed", ()) or ())
    if register_removed or control_removed:
        return
    if not register_added or any(not str(value).startswith("reg:") for value in iter(register_added)):
        return
    if not _call_feeder_control_gate_8616(control_added, register_added):
        return
    if not _delta_other_fields_stable_8616(delta, frozenset({"register_writes", "control_flow_effects"})):
        return
    precision["void_return_loop_call_feeder"] = {
        "register_writes": {"added": register_added, "removed": register_removed},
        "control_flow_effects": {"added": control_added, "removed": control_removed},
    }
    register_delta["added"] = ()
    register_delta["removed"] = ()
    control_delta["added"] = ()
    control_delta["removed"] = ()

def _control_flow_loop_body_write_locations_8616(value: str) -> tuple[str, ...] | None:
    """Parse top-level write locations from a loop-body effect fingerprint."""
    char: object
    idx: object
    is_compact_loop_write = value.startswith("control_flow_effects:sha256:") and ":loop-body-writes:" in value
    if not value.startswith(_LOOP_BODY_WRITE_EFFECT_PREFIXES_8616) and not is_compact_loop_write:
        return None
    candidates: list[cython.longlong] = []
    depth = 0
    for idx, char in enumerate(value):
        if char == "(":
            depth += 1
            continue
        if char == ")":
            depth = max(0, depth - 1)
            continue
        if depth != 0 or idx == 0 or value[idx - 1] != ":":
            continue
        if value.startswith(_CONTROL_FLOW_WRITE_LOCATION_MARKERS_8616, idx):
            candidates.append(idx)
    for idx in sorted(candidates):
        locations = tuple(part for part in builtins.iter(_split_fingerprint_args_8616(value[idx:])) if part)
        if locations and all(location.startswith(_CONTROL_FLOW_WRITE_LOCATION_MARKERS_8616) for location in iter(locations)):
            return locations
    return None


@cython.ccall
def _split_control_flow_loop_body_write_effect_8616(value: str) -> tuple[str, tuple[str, ...]] | None:
    locations = _control_flow_loop_body_write_locations_8616(value)
    if not locations:
        return None
    first_location = locations[0]
    idx = value.find(first_location)
    if idx < 0:
        return None
    return value[:idx], locations


def _indexed_span_evidenced_location_8616(location: str, spans: tuple[tuple[int, int], ...]) -> cython.bint:
    """Return whether one location lies inside an evidenced span."""

    offset = _tail_validation_ds_global_write_offset_8616(location)
    return isinstance(offset, int) and any(((offset - start) & 0xFFFF) < width for start, width in iter(spans))


def _indexed_global_delta_parts_8616(
    delta: Mapping[str, TailValidationValue],
    spans: tuple[tuple[int, int], ...],
) -> tuple[tuple[TailValidationValue, ...], tuple[TailValidationValue, ...]] | None:
    """Return global add/remove tuples when every changed byte is evidenced."""
    control_delta: object
    global_delta: object

    if validation_delta_touched_fields_8616(delta) != {"global_writes", "control_flow_effects"}:
        return None
    global_delta = delta.get("global_writes")
    control_delta = delta.get("control_flow_effects")
    if not isinstance(global_delta, Mapping) or not isinstance(control_delta, Mapping):
        return None

    global_added = _boundary_tuple_8616(global_delta.get("added") or ())
    global_removed = _boundary_tuple_8616(global_delta.get("removed") or ())
    if not global_added and not global_removed:
        return None
    if any(
        not isinstance(item, str) or not _indexed_span_evidenced_location_8616(item, spans)
        for item in iter(tuple(global_added) + tuple(global_removed))
    ):
        return None
    return global_added, global_removed


@cython.ccall
def _indexed_control_location_parts_8616(
    control_delta: TailValidationValue,
) -> tuple[Counter[str], Counter[str]] | None:
    """Return added/removed location counters from one control-effect pair."""
    after_split: object
    before_split: object

    if not isinstance(control_delta, Mapping):
        return None
    control_added = _boundary_tuple_8616(control_delta.get("added") or ())
    control_removed = _boundary_tuple_8616(control_delta.get("removed") or ())
    if len(control_added) != 1 or len(control_removed) != 1:
        return None
    if not isinstance(control_added[0], str) or not isinstance(control_removed[0], str):
        return None
    after_split = _split_control_flow_loop_body_write_effect_8616(control_added[0])
    before_split = _split_control_flow_loop_body_write_effect_8616(control_removed[0])
    if after_split is None or before_split is None or operator.ne(after_split[0], before_split[0]):
        return None
    after_locations = Counter(after_split[1])
    before_locations = Counter(before_split[1])
    added_locations = after_locations - before_locations
    removed_locations = before_locations - after_locations
    if not added_locations and not removed_locations:
        return None
    return added_locations, removed_locations


def indexed_segmented_global_precision_delta_8616(
    materialized_count: cython.longlong,
    evidence: Sequence[IndexedSegmentedGlobalEvidence8616],
    validation: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Accept exact byte-location precision added by indexed-global lowering.

    Lowering may replace a one-byte dirty write fingerprint with the complete
    byte span of a proven indexed global. This policy accepts only that location
    refinement: the same loop/control prefix must remain, and every changed
    global byte must be covered by materialized typed evidence.
    """
    delta: object
    global_parts: object
    location_parts: object
    if materialized_count <= 0 or not evidence:
        return False
    if any(not isinstance(item, IndexedSegmentedGlobalEvidence8616) for item in iter(evidence)):
        return False
    spans = tuple((item.base_offset & 0xFFFF, int(item.width)) for item in iter(evidence) if 0 < int(item.width) <= 0x10000)
    if not spans:
        return False

    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    global_parts = _indexed_global_delta_parts_8616(delta, spans)
    if global_parts is None:
        return False
    global_added, global_removed = global_parts
    location_parts = _indexed_control_location_parts_8616(delta.get("control_flow_effects"))
    if location_parts is None:
        return False
    added_locations, removed_locations = location_parts

    changed_locations = (*added_locations.elements(), *removed_locations.elements())
    if any(
        not location.startswith("ds_global:") or not _indexed_span_evidenced_location_8616(location, spans)
        for location in iter(changed_locations)
    ):
        return False
    return operator.eq(added_locations, Counter(global_added)) and operator.eq(removed_locations, Counter(global_removed))

def _read_carrier_delta_parts_8616(
    delta: Mapping[str, TailValidationValue],
) -> tuple[str, str, str, tuple[str, ...], tuple[str, ...]] | None:
    """Return carrier/condition/control parts for an exact load replacement."""
    condition_delta: object
    control_delta: object
    register_delta: object

    if validation_delta_touched_fields_8616(delta) != {
        "register_writes",
        "conditions",
        "control_flow_effects",
    }:
        return None
    register_delta = delta.get("register_writes")
    condition_delta = delta.get("conditions")
    control_delta = delta.get("control_flow_effects")
    if (
        not isinstance(register_delta, Mapping)
        or not isinstance(condition_delta, Mapping)
        or not isinstance(control_delta, Mapping)
    ):
        return None
    register_added = _boundary_tuple_8616(register_delta.get("added") or ())
    register_removed = _boundary_tuple_8616(register_delta.get("removed") or ())
    condition_added = _boundary_tuple_8616(condition_delta.get("added") or ())
    condition_removed = _boundary_tuple_8616(condition_delta.get("removed") or ())
    control_added = _boundary_tuple_8616(control_delta.get("added") or ())
    control_removed = _boundary_tuple_8616(control_delta.get("removed") or ())
    if register_added or not control_added or not control_removed:
        return None
    if (
        len(register_removed) != 1
        or len(condition_added) != 1
        or len(condition_removed) != 1
    ):
        return None
    if not all(
        isinstance(item, str)
        for item in iter(tuple(register_removed) + tuple(condition_added) + tuple(condition_removed) + tuple(control_added) + tuple(control_removed))
    ):
        return None
    return register_removed[0], condition_removed[0], condition_added[0], control_removed, control_added


@cython.ccall
def _read_carrier_site_matches_8616(
    site: TailValidationValue,
    removed_register: str,
    before_condition: str,
    after_condition: str,
    control_removed: tuple[str, ...],
    control_added: tuple[str, ...],
) -> cython.bint:
    """Return whether one evidence site proves the carrier replacement."""
    effect: object

    register_name = site.destination_register
    if not isinstance(register_name, str) or not register_name:
        return False
    register_token = f"reg:{register_name.lower()}"
    if removed_register != register_token or before_condition.count(register_token) != 1:
        return False
    stack_sign = "+" if site.index_stack_offset >= 0 else "-"
    stack_index = (
        f"stack_slot:SS:BP{stack_sign}0x{abs(site.index_stack_offset):x}"
        f":size{site.index_stack_width}"
    )
    scaled_index = (
        stack_index
        if site.index_shift == 0
        else f"Shl({stack_index},const:{site.index_shift})"
    )
    indexed_load = (
        "Dereference(Add(Mul(reg:ds,const:16),"
        f"{scaled_index},const:{site.base_offset & 0xFFFF}))"
    )
    if operator.ne(before_condition.replace(register_token, indexed_load, 1), after_condition):
        return False

    rewritten_effects: list[str] = []
    for effect in control_removed:
        rewritten = effect.replace(before_condition, after_condition)
        rewritten = rewritten.replace(f":{register_token},", ":")
        rewritten = rewritten.replace(f",{register_token},", ",")
        rewritten = rewritten.replace(f",{register_token}", "")
        if rewritten == effect or register_token in rewritten:
            return False
        rewritten_effects.append(rewritten)
    return operator.eq(Counter(rewritten_effects), Counter(control_added))


def indexed_global_read_carrier_precision_delta_8616(
    record: IndexedGlobalReadCarrierMaterializationRecord8616,
    validation: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Accept an exact machine-proven indexed load replacing its register carrier."""
    delta: object
    parts: object
    if not _read_carrier_record_gate_8616(record):
        return False
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    parts = _read_carrier_delta_parts_8616(delta)
    if parts is None:
        return False
    removed_register, before_condition, after_condition, control_removed, control_added = parts
    return any(
        _read_carrier_site_matches_8616(
            site, removed_register, before_condition, after_condition, control_removed, control_added
        )
        for site in iter(record.evidence)
    )

def _dword_zero_test_condition_parts_8616(
    condition_delta: TailValidationValue,
    control_added: tuple[TailValidationValue, ...],
    control_removed: tuple[TailValidationValue, ...],
    touched_fields: set[str],
) -> tuple[str | None, str | None] | None:
    """Resolve the condition add/remove pair for a dword zero-test delta."""

    condition_added: str | None = None
    condition_removed: str | None = None
    if touched_fields == {"conditions", "control_flow_effects"}:
        if not isinstance(condition_delta, Mapping):
            return None
        condition_added_items = _boundary_tuple_8616(condition_delta.get("added") or ())
        condition_removed_items = _boundary_tuple_8616(condition_delta.get("removed") or ())
        if len(condition_added_items) != 1 or len(condition_removed_items) != 1:
            return None
        if not isinstance(condition_added_items[0], str) or not isinstance(condition_removed_items[0], str):
            return None
        condition_added = condition_added_items[0]
        condition_removed = condition_removed_items[0]
    else:
        control_added_conditions = tuple(
            effect[3:] for effect in iter(control_added) if effect.startswith("if:")
        )
        control_removed_conditions = tuple(
            effect[3:] for effect in iter(control_removed) if effect.startswith("if:")
        )
        if len(control_added_conditions) == 1 and len(control_removed_conditions) == 1:
            condition_added = control_added_conditions[0]
            condition_removed = control_removed_conditions[0]
    return condition_added, condition_removed


@cython.ccall
def _dword_zero_test_matched_condition_pair_8616(
    evidence: Sequence[DwordGlobalZeroTestEvidence8616],
    condition_added: str | None,
    condition_removed: str | None,
) -> tuple[str, str] | None:
    """Match the condition substitution against one piece of binary evidence."""
    compare_op: object
    item: object

    for item in evidence:
        for compare_op in ("CmpEQ", "CmpNE"):
            after_condition = f"{compare_op}(ds_global:{item.base_offset & 0xFFFF:#x},const:0)"
            before_conditions = (
                f"{compare_op}(Or(ds_global:{item.high_offset & 0xFFFF:#x},"
                f"ds_global:{item.low_offset & 0xFFFF:#x}),const:0)",
                f"{compare_op}(Or(ds_global:{item.low_offset & 0xFFFF:#x},"
                f"ds_global:{item.high_offset & 0xFFFF:#x}),const:0)",
            )
            if (
                condition_added == after_condition
                and condition_removed is not None
                and condition_removed in before_conditions
            ):
                return condition_removed, after_condition
    return None


def _dword_zero_test_control_parts_8616(
    delta: Mapping[str, TailValidationValue],
) -> tuple[set[str], TailValidationValue, tuple[TailValidationValue, ...], tuple[TailValidationValue, ...]] | None:
    """Resolve and validate the control-effect tuples for a dword zero-test."""
    control_delta: object

    touched_fields = validation_delta_touched_fields_8616(delta)
    if touched_fields not in ({"conditions", "control_flow_effects"}, {"control_flow_effects"}):
        return None
    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, Mapping):
        return None
    control_added = _boundary_tuple_8616(control_delta.get("added") or ())
    control_removed = _boundary_tuple_8616(control_delta.get("removed") or ())
    if not control_added or operator.ne(len(control_added), len(control_removed)):
        return None
    if any(not isinstance(effect, str) for effect in iter(tuple(control_added) + tuple(control_removed))):
        return None
    return touched_fields, delta.get("conditions"), control_added, control_removed


def dword_global_zero_test_precision_delta_8616(
    materialized_count: cython.longlong,
    evidence: Sequence[DwordGlobalZeroTestEvidence8616],
    validation: Mapping[str, TailValidationValue],
) -> cython.bint:
    """Accept an exact split-word OR zero-test rewritten as one dword test.

    The binary evidence proves adjacent low/high word loads feeding one OR and
    Jcc. Validation accepts only the corresponding condition substitution when
    every control-flow effect, including body calls, remains otherwise exact.
    """
    condition_parts: object
    control_parts: object
    delta: object
    matched_condition_pair: object
    if materialized_count <= 0 or not evidence:
        return False
    if any(not isinstance(item, DwordGlobalZeroTestEvidence8616) for item in iter(evidence)):
        return False
    delta = validation.get("delta")
    if not isinstance(delta, Mapping):
        return False
    control_parts = _dword_zero_test_control_parts_8616(delta)
    if control_parts is None:
        return False
    touched_fields, condition_delta, control_added, control_removed = control_parts
    condition_parts = _dword_zero_test_condition_parts_8616(
        condition_delta, control_added, control_removed, touched_fields
    )
    if condition_parts is None:
        return False
    condition_added, condition_removed = condition_parts

    matched_condition_pair = _dword_zero_test_matched_condition_pair_8616(
        evidence, condition_added, condition_removed
    )
    if matched_condition_pair is None:
        return False

    before_condition, after_condition = matched_condition_pair
    if any(effect.count(before_condition) != 1 for effect in iter(control_removed)):
        return False
    expected_added = Counter(
        effect.replace(before_condition, after_condition, 1)
        for effect in iter(control_removed)
    )
    return operator.eq(Counter(control_added), expected_added)


def _is_local_stack_body_write_precision_effect_8616(value: str) -> cython.bint:
    locations = _control_flow_loop_body_write_locations_8616(value)
    if not locations:
        return False
    return all(location.startswith(("stack_slot:SS:BP-", "stack:-")) for location in iter(locations))


def _suppress_straight_line_local_stack_write_precision_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify added straight-line local scratch writes with no observable use."""
    delta: object
    precision: object
    stack_delta: object
    field_delta: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    stack_delta = delta.get("stack_writes")
    if not isinstance(stack_delta, dict):
        return
    added = _boundary_tuple_8616(str(value) for value in builtins.iter(_boundary_tuple_8616(stack_delta.get("added", ()) or ())))
    removed = _boundary_tuple_8616(str(value) for value in builtins.iter(_boundary_tuple_8616(stack_delta.get("removed", ()) or ())))
    if not added or removed:
        return
    if any(not value.startswith(("stack_slot:SS:BP-", "stack:-")) for value in iter(added)):
        return
    for field_name, field_delta in delta.items():
        if field_name == "stack_writes":
            continue
        if not isinstance(field_delta, dict):
            return
        if field_delta.get("added", ()) or field_delta.get("removed", ()):
            return
    precision["straight_line_local_stack_write_precision"] = {"stack_writes": {"added": added, "removed": ()}}
    stack_delta["added"] = ()
    stack_delta["removed"] = ()


@cython.ccall
def _loop_body_write_precision_inputs_8616(
    diff: dict[str, TailValidationValue],
) -> tuple[dict[str, TailValidationValue], dict[str, TailValidationValue], dict[str, TailValidationValue], tuple[str, ...], tuple[str, ...]] | None:
    """Resolve the delta pieces and prove no return/write overlap."""
    control_delta: object
    delta: object
    precision: object
    split_effect: object
    effect: object

    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return None
    control_delta = delta.get("control_flow_effects")
    if not isinstance(control_delta, dict):
        return None
    added = _boundary_tuple_8616(control_delta.get("added", ()) or ())
    removed = _boundary_tuple_8616(control_delta.get("removed", ()) or ())
    if not added and not removed:
        return None
    return_locations = {
        str(value)
        for summary_key in iter(("before", "after"))
        for summary in iter((diff.get(summary_key),))
        if isinstance(summary, Mapping)
        for value in builtins.iter(_boundary_tuple_8616(summary.get("returns", ()) or ()))
    }
    loop_body_write_locations: set[str] = set()
    for effect in tuple(added) + tuple(removed):
        split_effect = _split_control_flow_loop_body_write_effect_8616(str(effect))
        if split_effect is not None:
            loop_body_write_locations.update(split_effect[1])
    if return_locations & loop_body_write_locations:
        return None
    return delta, precision, control_delta, added, removed


def _mixed_stack_write_precision_8616(
    added: tuple[object, ...],
    removed: tuple[object, ...],
) -> tuple[cython.bint, set[str]]:
    """Match added/removed body-write effects onto local-BP supersets."""
    match_idx: object
    added_item: object
    idx: object
    removed_locations: object
    removed_prefix: object

    added_effects = [_split_control_flow_loop_body_write_effect_8616(str(value)) for value in iter(added)]
    removed_effects = [_split_control_flow_loop_body_write_effect_8616(str(value)) for value in iter(removed)]
    if any(item is None for item in iter(added_effects + removed_effects)):
        return False, set()
    normalized_added_effects = [item for item in iter(added_effects) if item is not None]
    normalized_removed_effects = [item for item in iter(removed_effects) if item is not None]
    precision_added_locations: set[str] = set()
    used_added: set[cython.longlong] = set()
    for removed_prefix, removed_locations in normalized_removed_effects:
        removed_set = set(removed_locations)
        match_idx = None
        for idx, added_item in enumerate(normalized_added_effects):
            if idx in used_added:
                continue
            added_prefix, added_locations = added_item
            added_set = set(added_locations)
            extra_locations = added_set - removed_set
            if (
                added_prefix == removed_prefix
                and removed_set <= added_set
                and extra_locations
                and all(location.startswith("stack_slot:SS:BP-") for location in iter(extra_locations))
            ):
                match_idx = idx
                precision_added_locations.update(extra_locations)
                break
        if match_idx is None:
            return False, set()
        used_added.add(match_idx)
    if operator.ne(len(used_added), len(added_effects)):
        return False, set()
    return True, precision_added_locations


def _stack_writes_delta_gate_8616(
    delta: dict[str, TailValidationValue],
) -> tuple[tuple[str, ...], object] | None:
    """Gate the stack_writes delta; returns (added, stack_delta) or None."""
    stack_delta: object

    added_stack_writes: tuple[str, ...] = ()
    stack_delta = delta.get("stack_writes")
    if isinstance(stack_delta, dict):
        added_stack_writes = _boundary_tuple_8616(
            str(value) for value in builtins.iter(_boundary_tuple_8616(stack_delta.get("added", ()) or ()))
        )
        if _boundary_tuple_8616(stack_delta.get("removed", ()) or ()):
            return None
        if any(not value.startswith("stack_slot:SS:BP-") for value in iter(added_stack_writes)):
            return None
    elif "stack_writes" in delta:
        return None
    return added_stack_writes, stack_delta


def _suppress_loop_body_local_stack_write_precision_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    inputs: object
    stack_gate: object
    inputs = _loop_body_write_precision_inputs_8616(diff)
    if inputs is None:
        return
    delta, precision, control_delta, added, removed = inputs
    stack_gate = _stack_writes_delta_gate_8616(delta)
    if stack_gate is None:
        return
    added_stack_writes, stack_delta = stack_gate

    pure_local_precision = all(
        _is_local_stack_body_write_precision_effect_8616(str(value)) for value in iter(added + removed)
    )
    mixed_precision = False
    precision_added_locations: set[str] = set()
    if not pure_local_precision:
        mixed_precision, precision_added_locations = _mixed_stack_write_precision_8616(added, removed)
        if not mixed_precision:
            return

    if not _delta_other_fields_stable_8616(delta, frozenset({"control_flow_effects", "stack_writes"})):
        return
    if mixed_precision and added_stack_writes and not set(added_stack_writes) <= precision_added_locations:
        return
    precision_record = {"control_flow_effects": {"added": added, "removed": removed}}
    if added_stack_writes:
        precision_record["stack_writes"] = {"added": added_stack_writes, "removed": ()}
    precision["loop_body_local_stack_write_precision"] = precision_record
    control_delta["added"] = ()
    control_delta["removed"] = ()
    if isinstance(stack_delta, dict):
        stack_delta["added"] = ()
        stack_delta["removed"] = ()


def _canonicalize_local_stack_abi_int_width_8616(value: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        return f"stack_slot:SS:BP{match.group('offset').lower()}:size2"

    return _LOCAL_STACK_ABI_INT_WIDTH_TOKEN_RE_8616.sub(_replace, value)


def _local_stack_abi_width_field_delta_8616(
    field_name: str,
    field_delta: TailValidationValue,
    allowed_fields: set[str],
) -> tuple[dict[str, tuple[str, ...]], bool] | None:
    """Return the suppressed entry + width-token flag for one delta field."""

    if not isinstance(field_delta, dict):
        return None
    added = _boundary_tuple_8616(str(value) for value in builtins.iter(_boundary_tuple_8616(field_delta.get("added", ()) or ())))
    removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(field_delta.get("removed", ()) or ()))
    )
    if not added and not removed:
        return {}, False
    if field_name not in allowed_fields:
        return None
    added_canonical = Counter(_canonicalize_local_stack_abi_int_width_8616(value) for value in iter(added))
    removed_canonical = Counter(_canonicalize_local_stack_abi_int_width_8616(value) for value in iter(removed))
    if added_canonical != removed_canonical:
        return None
    saw_width_token = any(
        _LOCAL_STACK_ABI_INT_WIDTH_TOKEN_RE_8616.search(value) for value in iter(added + removed)
    )
    return {"added": added, "removed": removed}, saw_width_token


@cython.ccall
def _suppress_local_stack_abi_int_width_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Suppress source-backed host-int width noise for the same local BP slot.

    Source C parsed on the host can spell a DOS ``int`` stack local as size4
    while the binary/decompiled surface correctly spells the same BP slot as
    size2.  This is validation comparison canonicalization only: it does not
    rewrite recovered code, and it refuses to fire if any helper, register,
    global, segmented, return, or non-local condition delta remains.
    """
    delta: object
    field_delta: object
    field_result: object
    precision: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    allowed_fields = {"stack_writes", "conditions", "control_flow_effects"}
    suppressed: dict[str, dict[str, tuple[str, ...]]] = {}
    saw_width_token = False
    for field_name, field_delta in delta.items():
        field_result = _local_stack_abi_width_field_delta_8616(field_name, field_delta, allowed_fields)
        if field_result is None:
            return
        entry, field_saw_width = field_result
        if not entry:
            continue
        if field_saw_width:
            saw_width_token = True
        suppressed[field_name] = entry
    if not saw_width_token or not suppressed:
        return
    precision["local_stack_abi_int_width"] = suppressed
    for field_name in suppressed:
        field_delta = delta.get(field_name)
        if isinstance(field_delta, dict):
            field_delta["added"] = ()
            field_delta["removed"] = ()


@cython.dataclasses.dataclass
class _SwitchHelperDeltaParts8616:
    """Typed add/remove tuples for the five switch-helper delta fields."""

    helper_added: tuple[TailValidationValue, ...]
    helper_removed: tuple[TailValidationValue, ...]
    register_added: tuple[TailValidationValue, ...]
    register_removed: tuple[TailValidationValue, ...]
    return_added: tuple[TailValidationValue, ...]
    return_removed: tuple[TailValidationValue, ...]
    condition_added: tuple[TailValidationValue, ...]
    condition_removed: tuple[TailValidationValue, ...]
    control_added: tuple[TailValidationValue, ...]
    control_removed: tuple[TailValidationValue, ...]


@cython.ccall
def _switch_helper_delta_parts_8616(
    delta: dict[str, TailValidationValue],
) -> _SwitchHelperDeltaParts8616 | None:
    """Extract add/remove tuples when all five delta fields are present."""
    condition_delta: object
    control_delta: object
    helper_delta: object
    register_delta: object
    return_delta: object

    helper_delta = delta.get("helper_calls")
    register_delta = delta.get("register_writes")
    return_delta = delta.get("returns")
    condition_delta = delta.get("conditions")
    control_delta = delta.get("control_flow_effects")
    if (
        not isinstance(helper_delta, dict)
        or not isinstance(register_delta, dict)
        or not isinstance(return_delta, dict)
        or not isinstance(condition_delta, dict)
        or not isinstance(control_delta, dict)
    ):
        return None
    return _SwitchHelperDeltaParts8616(
        helper_added=_boundary_tuple_8616(helper_delta.get("added", ()) or ()),
        helper_removed=_boundary_tuple_8616(helper_delta.get("removed", ()) or ()),
        register_added=_boundary_tuple_8616(register_delta.get("added", ()) or ()),
        register_removed=_boundary_tuple_8616(register_delta.get("removed", ()) or ()),
        return_added=_boundary_tuple_8616(return_delta.get("added", ()) or ()),
        return_removed=_boundary_tuple_8616(return_delta.get("removed", ()) or ()),
        condition_added=_boundary_tuple_8616(condition_delta.get("added", ()) or ()),
        condition_removed=_boundary_tuple_8616(condition_delta.get("removed", ()) or ()),
        control_added=_boundary_tuple_8616(control_delta.get("added", ()) or ()),
        control_removed=_boundary_tuple_8616(control_delta.get("removed", ()) or ()),
    )


def _switch_helper_return_shape_gate_8616(parts: _SwitchHelperDeltaParts8616) -> cython.bint:
    """Return whether the return-change shape matches a switch-helper fold."""

    if not parts.return_added and not parts.return_removed:
        if parts.helper_removed or parts.register_added or parts.register_removed:
            return False
        return len(parts.condition_added) >= 2 and len(parts.condition_removed) >= 2
    if not (parts.return_added and parts.return_removed):
        return False
    if parts.helper_removed and not all(str(value).startswith("addr:") for value in iter(parts.helper_removed)):
        return False
    if not parts.helper_removed and not all(
        _switch_helper_unstructured_return_8616(str(value)) for value in iter(parts.return_removed)
    ):
        return False
    if parts.helper_removed and not any("CFakeVariable" in str(value) for value in iter(parts.return_removed)):
        return False
    if not all(_switch_helper_structured_return_8616(str(value)) for value in iter(parts.return_added)):
        return False
    if parts.register_added:
        return False
    return not parts.register_removed or all(
        str(value) == "reg:ax" for value in iter(parts.register_removed)
    )


def _suppress_switch_helper_structuring_precision_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Classify a multi-guard switch decision tree becoming structured cases."""
    delta: object
    field_delta: object
    parts: object
    precision: object
    field_name: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    parts = _switch_helper_delta_parts_8616(delta)
    if parts is None:
        return
    if parts.helper_added:
        return
    if "if:else" not in parts.control_removed:
        return
    if not _switch_helper_return_shape_gate_8616(parts):
        return
    if not parts.condition_added or not parts.condition_removed or not parts.control_added:
        return
    if not all(
        _switch_helper_condition_fingerprint_8616(str(value))
        for value in iter(parts.condition_added + parts.condition_removed)
    ):
        return
    precision["switch_helper_structuring"] = {
        "helper_calls": {"added": parts.helper_added, "removed": parts.helper_removed},
        "register_writes": {"added": parts.register_added, "removed": parts.register_removed},
        "returns": {"added": parts.return_added, "removed": parts.return_removed},
        "conditions": {"added": parts.condition_added, "removed": parts.condition_removed},
        "control_flow_effects": {"added": parts.control_added, "removed": parts.control_removed},
    }
    for field_name in ("helper_calls", "register_writes", "returns", "conditions", "control_flow_effects"):
        field_delta = delta.get(field_name)
        if isinstance(field_delta, dict):
            field_delta["added"] = ()
            field_delta["removed"] = ()

@cython.ccall
def _const_return_i16_value_8616(value: str) -> int | None:
    if not isinstance(value, str) or not value.startswith("const:"):
        return None
    try:
        return int(value[len("const:") :], 0) & 0xFFFF
    except ValueError:
        return None


def _signed_i16_return_pair_8616(
    return_delta: dict[str, TailValidationValue],
    control_delta: dict[str, TailValidationValue],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]] | None:
    """Return the signed/i16 return + if:else tuples when the shape holds."""

    return_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(return_delta.get("added", ()) or ()))
    )
    return_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(return_delta.get("removed", ()) or ()))
    )
    control_added = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("added", ()) or ()))
    )
    control_removed = _boundary_tuple_8616(
        str(value) for value in builtins.iter(_boundary_tuple_8616(control_delta.get("removed", ()) or ()))
    )
    if not return_added or not return_removed:
        return None
    if operator.ne(Counter(filter(None, (_const_return_i16_value_8616(value) for value in iter(return_added)))), Counter(
        filter(None, (_const_return_i16_value_8616(value) for value in iter(return_removed)))
    )):
        return None
    if any(_const_return_i16_value_8616(value) is None for value in iter(return_added + return_removed)):
        return None
    if control_added or tuple(value for value in iter(control_removed) if value != "if:else"):
        return None
    return return_added, return_removed, control_added, control_removed


@cython.ccall
def _suppress_signed_i16_return_else_structuring_delta_8616(diff: dict[str, TailValidationValue]) -> None:
    """Suppress signed/unsigned 16-bit return spelling drift after structuring."""
    control_delta: object
    delta: object
    pair: object
    precision: object
    return_delta: object
    delta = diff.get("delta")
    precision = diff.get("precision_improvements")
    if not isinstance(delta, dict) or not isinstance(precision, dict):
        return
    return_delta = delta.get("returns")
    control_delta = delta.get("control_flow_effects")
    if not isinstance(return_delta, dict) or not isinstance(control_delta, dict):
        return
    pair = _signed_i16_return_pair_8616(return_delta, control_delta)
    if pair is None:
        return
    return_added, return_removed, control_added, control_removed = pair
    if not _delta_other_fields_stable_8616(delta, frozenset({"returns", "control_flow_effects"})):
        return
    precision["signed_i16_return_else_structuring"] = {
        "returns": {"added": return_added, "removed": return_removed},
        "control_flow_effects": {"added": control_added, "removed": control_removed},
    }
    return_delta["added"] = ()
    return_delta["removed"] = ()
    control_delta["added"] = ()
    control_delta["removed"] = ()


@cython.ccall
def _switch_helper_structured_return_8616(value: str) -> cython.bint:
    if value.startswith("const:"):
        return True
    return "stack_slot:SS:BP+" in value and value.startswith(("Add(", "Shl(", "Mul("))


@cython.ccall
def _switch_helper_unstructured_return_8616(value: str) -> cython.bint:
    if value.startswith("const:"):
        return True
    if "CFakeVariable" in value and "Mul(reg:ss,const:16)" in value:
        return value.startswith(("Add(", "Shl(", "Mul("))
    return "stack_slot:SS:BP+" in value and (
        value.startswith(("Add(", "Shl(", "Mul(")) or "Dereference(Add(stack_slot:SS:BP+" in value
    )


@cython.ccall
def _switch_helper_condition_fingerprint_8616(value: str) -> cython.bint:
    if value.startswith("if:"):
        value = value[len("if:") :]
    if value == "else":
        return True
    if value == "CITE":
        return True
    if value in {"CmpEQ(reg:ax,const:0)", "CmpNE(reg:ax,const:0)"}:
        return True
    return value.startswith(("CmpEQ(", "CmpNE(", "CmpLT(", "CmpLE(", "CmpGT(", "CmpGE(")) and (
        "stack_slot:SS:BP+" in value
    )


def format_x86_16_tail_validation_diff(validation: dict[str, TailValidationValue]) -> str:
    """Format a tail-validation comparison for diagnostic output."""
    delta: object
    field_delta: object
    field_name: object
    if not validation.get("changed", False):
        return "no observable whole-tail changes"

    delta = validation.get("delta", {})
    parts: list[str] = []
    for field_name in _TAIL_VALIDATION_OBSERVABLE_FIELDS:
        field_delta = delta.get(field_name, {})
        added = field_delta.get("added", ()) or ()
        removed = field_delta.get("removed", ()) or ()
        if not added and not removed:
            continue

        def _display(value: TailValidationValue) -> TailValidationValue:
            if field_name == "helper_calls" and isinstance(value, str) and value.startswith("name:"):  # noqa: B023
                return value[len("name:") :]
            return value

        field_parts = [f"+{_display(value)}" for value in iter(added)] + [f"-{_display(value)}" for value in iter(removed)]
        parts.append(f"{field_name}: " + ", ".join(field_parts))
    semantic_failures = normalize_tail_semantic_failures_8616(validation.get("semantic_failures"))
    parts.extend(format_tail_semantic_failures_8616(semantic_failures))
    return "; ".join(parts) if parts else "observable whole-tail delta present"


def _format_x86_16_tail_validation_timing_suffix(validation: Mapping[str, TailValidationValue]) -> str:
    def _impl() -> str:
        collect_after_ms: object
        collect_before_ms: object
        compare_ms: object
        timing_debug: object
        timings: object
        total_ms: object
        timing_debug = os.environ.get("INERTIA_DEBUG_TIMING")
        if timing_debug is None or timing_debug.strip().lower() in {"", "0", "false", "no", "off"}:
            return ""
        timings = validation.get("timings")
        if not isinstance(timings, Mapping):
            return ""

        parts: list[str] = []
        collect_before_ms = timings.get("collect_before_ms")
        collect_after_ms = timings.get("collect_after_ms")
        compare_ms = timings.get("compare_ms")
        total_ms = timings.get("total_ms")

        if isinstance(collect_before_ms, (int, float)) and isinstance(collect_after_ms, (int, float)):
            parts.append(f"collect={collect_before_ms:.1f}+{collect_after_ms:.1f}ms")
        elif isinstance(collect_before_ms, (int, float)):
            parts.append(f"collect={collect_before_ms:.1f}ms")
        elif isinstance(collect_after_ms, (int, float)):
            parts.append(f"collect={collect_after_ms:.1f}ms")

        if isinstance(compare_ms, (int, float)):
            parts.append(f"compare={compare_ms:.1f}ms")
        if isinstance(total_ms, (int, float)):
            parts.append(f"tail_validation={total_ms:.1f}ms")
        if not parts:
            return ""
        return " [" + " ".join(parts) + "]"

    return _impl()


@cython.ccall
def build_x86_16_tail_validation_verdict(stage: str, validation: dict[str, TailValidationValue]) -> str:
    """Build a stable user-facing verdict for one tail-validation stage."""
    mode: object
    status: object
    summary_text: object
    mode = validation.get("mode", "unknown")
    summary_text = validation.get("summary_text")
    if not isinstance(summary_text, str) or not summary_text:
        summary_text = format_x86_16_tail_validation_diff(validation)
    status = validation.get("status")
    if not isinstance(status, str) or not status:
        status = "changed" if validation.get("changed", False) else "stable"
    timing_suffix = _format_x86_16_tail_validation_timing_suffix(validation)
    return f"{stage} whole-tail validation [{mode}] {status}: {summary_text}{timing_suffix}"


@cython.ccall
def describe_x86_16_tail_validation_scope() -> dict[str, TailValidationValue]:
    """Describe the owned validation boundary, modes, observables, and cache policy."""
    return {
        "boundary": (
            "whole-tail validation compares observable structured-codegen effects before and after late x86-16 passes"
        ),
        "preferred_mode": "live_out",
        "modes": ("coarse", "live_out"),
        "cache_policy": (
            "reuse summaries and stage comparisons only when structured-codegen boundary fingerprints match exactly"
        ),
        "coverage_semantics": {
            "missing": "validation metadata was not collected for that stage on that function",
            "unknown": "validation metadata existed but could not be classified into stable or changed",
        },
        "machine_read_evidence": {
            "field": _MACHINE_READ_COUNT_FIELD_8616,
            "meaning": (
                "undefined local reads the machine program makes too, kept on a stage entry as evidence; "
                "comparison ignores them and acceptance reads the final stage's count"
            ),
        },
        "layers": ("structuring", "postprocess"),
        "observables": _TAIL_VALIDATION_OBSERVABLE_FIELDS,
        "semantic_failure_fields": _TAIL_VALIDATION_SEMANTIC_FAILURE_FIELDS,
        "ignored": (
            "temporary names",
            "dead internal rewrites",
            "non-live flag churn",
        ),
    }


def build_x86_16_tail_validation_cached_result(
    *,
    owner: TailValidationValue,
    stage: str,
    mode: str,
    before_fingerprint: str,
    after_fingerprint: str,
    before_summary: X86_16TailValidationSummary,
    after_summary: X86_16TailValidationSummary,
    semantic_failure_scope: TailSemanticFailureScope8616 = TailSemanticFailureScope8616.ALL_AFTER,
) -> dict[str, TailValidationValue]:
    """Compare summaries through the validation cache owned by a stage object."""

    def _impl() -> dict[str, TailValidationValue]:
        comparisons: object
        cache = _tail_validation_validation_cache_store(owner)
        comparisons = cache.get("comparisons", {})
        descriptor = build_x86_16_validation_cache_descriptor(
            "tail_validation.comparison",
            {
                "comparison_version": _TAIL_VALIDATION_COMPARISON_VERSION_8616,
                "stage": stage,
                "mode": mode,
                "before_fingerprint": before_fingerprint,
                "after_fingerprint": after_fingerprint,
                "before_summary": before_summary.as_dict(),
                "after_summary": after_summary.as_dict(),
                "semantic_failure_scope": semantic_failure_scope.value,
            },
        )
        cached = resolve_x86_16_validation_cached_artifact(
            cache=comparisons if isinstance(comparisons, dict) else None,
            descriptor=descriptor,
            build=lambda: {
                **compare_x86_16_tail_validation_summaries(before_summary, after_summary),
                "mode": mode,
            },
            clone_on_hit=cast(Callable[[object], object], dict),
            store_value=cast(Callable[[object], Any], dict),
        )
        result = dict(cached["value"])
        machine_read_count = len(after_summary.def_use_machine_reads)
        if machine_read_count:
            # Evidence of the validated AST travels beside the comparison, not in its identity.
            result[_MACHINE_READ_COUNT_FIELD_8616] = machine_read_count
        semantic_failures = collect_tail_semantic_failures_8616(
            after_summary,
            before=before_summary,
            scope=semantic_failure_scope,
        )
        if semantic_failures:
            result["semantic_failures"] = semantic_failures
            result["changed"] = True
            result["status"] = "failed"
            result["summary_text"] = format_x86_16_tail_validation_diff(result)
        if "status" not in result or not isinstance(result.get("status"), str) or not result.get("status"):
            result["status"] = "changed" if bool(result.get("changed", False)) else "stable"
        if "summary_text" not in result:
            result["summary_text"] = format_x86_16_tail_validation_diff(result)
        if "scope" not in result:
            result["scope"] = describe_x86_16_tail_validation_scope()
        if "verdict" not in result:
            result["verdict"] = build_x86_16_tail_validation_verdict(stage, result)
        result["cache_hit"] = bool(cached["cache_hit"])
        result["cache_key"] = cached["cache_key"]
        if isinstance(comparisons, dict) and not cached["cache_hit"]:
            comparisons[cached["cache_key"]] = dict(result)
        return result

    return _impl()
