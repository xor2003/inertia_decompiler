# cython: language_level=3, infer_types=True
"""Evidence checks for validation deltas introduced by structuring passes.

Layer: Structuring.
Responsibility: classify a pass's observed validation delta using the proof for its transformation.
Dynamic boundary: angr project and codegen objects expose optional analysis records and backend-specific register metadata.
Owns CFG shape, loops, switches, and structured condition lowering from proven IR/semantic evidence.
Do not perform alias-state ownership, widening, type/materialization recovery, rewrite cleanup,
postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import contextlib
import logging
import operator
import os
import typing
from collections import Counter
from collections.abc import Callable
from typing import Any

import cython

from inertia.lowering.callee_saved_frame import CalleeSavedFramePruneRecord8616
from inertia.lowering.indexed_global_evidence import IndexedSegmentedGlobalEvidence8616
from inertia.lowering.pointer_memory_idioms import (
    PointerMemoryIdiomMaterializationFact8616,
    PointerSwapSpliceStats8616,
    pointer_memory_loop_validation_delta_is_precision_only_8616,
    pointer_swap_validation_delta_is_precision_only_8616,
)
from inertia.lowering.segmented_global_loads import (
    DwordGlobalZeroTestMaterializationRecord8616,
    IndexedGlobalReadCarrierMaterializationRecord8616,
    IndexedSegmentedGlobalMaterializationRecord8616,
)
from inertia.structuring import terminal_register_values as _terminal_register_values
from inertia.structuring.guard_decisions import (
    VoidTailCallGuardDecision8616 as _VoidTailCallGuardDecision8616,
)
from inertia.structuring.loop_break_jcc import loop_header_duplicate_guard_removal_facts_8616
from inertia.structuring.switch_loop_tail_breaks import SwitchLoopTailBreakResult8616
from inertia.structuring.wide_stack_return_predicates import (
    wide_stack_return_predicate_validation_delta_is_proven_8616,
)
from inertia.validation.callsite_completeness import classify_callsite_completeness_delta_8616
from inertia.validation.tail_validation import (
    build_x86_16_tail_validation_verdict,
    dword_global_zero_test_precision_delta_8616,
    indexed_global_read_carrier_precision_delta_8616,
    indexed_segmented_global_precision_delta_8616,
    loop_exit_return_guard_repair_delta_8616,
    loop_header_duplicate_guard_removal_delta_8616,
)
from inertia.validation.tail_validation_frame_spills import callee_saved_frame_prune_delta_8616
from inertia.validation.validation_condition_closure_delta import validate_condition_closure_delta_8616
from inertia.validation.validation_condition_precision import condition_precision_validation_delta_8616
from inertia.validation.validation_identical_return_guards import (
    consume_identical_return_guard_validation_delta_8616,
)
from inertia.validation.validation_switch_loop_tail_breaks import (
    consume_switch_loop_tail_break_validation_delta_8616,
)
from inertia.validation.validation_terminal_returns import terminal_return_value_validation_delta_8616

AngrProjectSurface = typing.TypeAliasType("AngrProjectSurface", Any)
AngrCodegenSurface = typing.TypeAliasType("AngrCodegenSurface", Any)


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
        logging.getLogger("inertia.structuring.decompiler_structuring_stage").warning(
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
        logging.getLogger("inertia.structuring.decompiler_structuring_stage").warning(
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
