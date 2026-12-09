# cython: language_level=3, infer_types=True
"""Sequence stack lowering after structuring has prepared its inputs.

Layer: Structuring.
Responsibility: apply the existing lowering owners in order and record their typed results.
Owns CFG shape, loops, switches, and structured condition lowering from proven IR/semantic evidence.
Dynamic boundary: the angr codegen and project objects carry optional producer attachments.
Do not perform alias-state ownership, widening, type/materialization recovery, rewrite cleanup,
postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import contextlib
import os
import sys
import time
from collections.abc import Iterator
from typing import Any, Protocol, cast

import cython

from inertia.cli.runtime_support import timing_output_enabled
from inertia.ir import vex_import as _vex_ir
from inertia.lowering.argument_region_reads import redirect_argument_region_reads_8616
from inertia.lowering.call_stack_inputs import apply_call_stack_input_lowering_8616
from inertia.lowering.callsite_inventory import ensure_callsite_summary_inventory_8616
from inertia.lowering.carry_borrow_bit_values import lower_carry_borrow_bit_values_8616
from inertia.lowering.dead_register_carriers import (
    prune_unread_stack_lowered_register_carriers_8616,
)
from inertia.lowering.fact_transfer import transfer_semantic_alias_facts_to_codegen_8616
from inertia.lowering.numeric_stack_pointer_returns import (
    apply_numeric_stack_pointer_return_lowering_8616,
)
from inertia.lowering.positive_bp_arguments import materialize_positive_bp_arguments_8616
from inertia.lowering.real_mode_linear import lower_stable_ss_linear_stack_dereferences_8616
from inertia.lowering.segmented_memory_lowering import (
    lower_runtime_ss_segment_helpers_to_stack_8616,
)
from inertia.lowering.self_xor_zero_identities import lower_self_xor_zero_identities_8616
from inertia.lowering.stack_lowering_from_facts import lower_stack_accesses_from_alias_facts_8616
from inertia.lowering.stack_memory_ssa import lower_x86_16_stack_memory_ssa_alias_artifact
from inertia.lowering.stack_probe_callsite_lowering import (
    lower_fixed_stack_probe_callsite_artifacts_8616,
)
from inertia.lowering.terminal_return_render_projection import (
    project_terminal_return_renderability_8616,
)
from inertia.lowering.wide_call_output_assignments import (
    lower_wide_call_output_stack_assignments_8616,
)
from inertia.structuring import structuring_cfg_ownership as _cfg_ownership
from inertia.structuring.structuring_validation_deltas import AngrCodegenSurface, AngrProjectSurface
from inertia.widening.carry_borrow_pipeline import (
    CarryBorrowWideningPipeline8616,
    apply_carry_borrow_widening_pipeline_8616,
)
from inertia.widening.stack_memory_objects import apply_x86_16_stack_memory_object_widening_8616
from inertia.widening.stack_memory_objects_contracts import StackMemoryObjectWideningArtifact8616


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
