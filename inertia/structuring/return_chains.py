# cython: language_level=3, infer_types=True
"""CFG-proven return-chain materialization helpers.

Layer: Structuring.
Responsibility: own AST shaping for CFG-proven conditional return chains.
Owns CFG shape, loops, switches, and structured condition lowering from proven IR/semantic evidence.
Do not perform alias-state ownership, widening, type/materialization recovery,
rewrite cleanup, postprocess, or CLI/reporting work here.
Dynamic boundary: this module receives angr/codegen C AST objects and callback
adapters from compatibility layers while the remaining CFG proof helpers migrate
out of legacy postprocess code.
"""

from __future__ import annotations

import builtins
import contextlib
import dataclasses
import logging
import operator
import os
import typing
from collections.abc import Callable, Iterable, Sequence
from dataclasses import field
from enum import Enum
from typing import Protocol, cast

import cython
from angr.analyses.decompiler.structured_codegen.c import (
    CITE,
    CAssignment,
    CBinaryOp,
    CBreak,
    CConstant,
    CContinue,
    CDoWhileLoop,
    CExpression,
    CExpressionStatement,
    CForLoop,
    CFunctionCall,
    CGoto,
    CIfElse,
    CLabel,
    CReturn,
    CStatement,
    CStatements,
    CTypeCast,
    CUnaryOp,
    CVariable,
    CWhileLoop,
)
from angr.sim_type import SimTypeLong, SimTypeShort
from angr.sim_variable import SimRegisterVariable

from inertia.frontend.x86_16.frontend_function_instructions import FunctionInstructionInventory8616
from inertia.ir.condition_ir import ConditionIR
from inertia.lowering.terminal_call_return_types import (
    CalleeResultContract8616 as TerminalCallResultContract8616,
)
from inertia.lowering.terminal_return_expressions import (
    return_expression_has_wide_word_composition_8616 as return_expression_has_wide_word_composition_8616,
)
from inertia.semantics.branch_target_return import (
    BranchTargetReturnEffect8616 as BranchTargetReturnEffect8616,
)
from inertia.semantics.branch_target_return import (
    BranchTargetReturnEffectKind8616 as BranchTargetReturnEffectKind8616,
)
from inertia.semantics.branch_target_return import (
    TerminalAxReturnEffect8616 as TerminalAxReturnEffect8616,
)
from inertia.semantics.branch_target_return import (
    TerminalAxReturnEffectKind8616 as TerminalAxReturnEffectKind8616,
)
from inertia.semantics.branch_target_return import (
    TerminalAxReturnOperandKind8616 as TerminalAxReturnOperandKind8616,
)
from inertia.semantics.branch_target_return import (
    branch_target_return_effect_8616 as branch_target_return_effect_8616,
)
from inertia.semantics.branch_target_return import (
    terminal_ax_return_effect_8616 as terminal_ax_return_effect_8616,
)
from inertia.semantics.callsite_summary import CallerReturnUseVerdict8616
from inertia.semantics.register_value_preservation import register_value_family_8616
from inertia.semantics.return_register_preservation import instruction_preserves_return_registers_8616
from inertia.semantics.terminal_call_paths import (
    TerminalCallPathCallbacks8616,
    TerminalCallPathResult8616,
    terminal_call_path_has_no_bypass_8616,
    TerminalCallPathStatus8616,
    prove_terminal_call_path_8616,
)
from inertia.structuring.terminal_call_result_capture import (
    TERMINAL_CALL_CAPTURE_TAG_8616,
    TerminalCallCapture8616,
    capture_terminal_call_result_8616,
    terminal_call_capture_site_8616,
)

from .expression_substitution import unique_tagged_conditions_8616
from .multi_arm_return_chains import multi_arm_wide_return_obligation_count_8616
from .return_chain_condition_selection import select_cfg_return_condition_8616
from .return_path_preservation import return_path_preserves_return_registers_8616
from .selector_return_projection import (
    assess_selector_return_projection_8616,
    mask_accumulator_has_unconsumed_effects_8616,
    require_selector_return_projection_8616,
    selector_return_storage_write_obligations_8616,
)
from .surplus_guard_contracts import (
    SurplusGuardCleanupEvidence8616 as SurplusGuardCleanupEvidence8616,
)
from .surplus_guard_contracts import (
    SurplusGuardCleanupStats8616 as SurplusGuardCleanupStats8616,
)
from .terminal_register_values import (
    compose_ax_byte_lanes_8616 as compose_ax_byte_lanes_8616,
)
from .terminal_register_values import (
    terminal_ax_value_supports_widths_8616,
)


class _ReturnChainCFunction8616(Protocol):
    """Dynamic angr/codegen C function object carrying a mutable statement root."""

    addr: cython.longlong
    statements: object


class _ReturnChainCodegen8616(Protocol):
    """Dynamic angr/codegen object plus Inertia return-chain metadata fields."""

    cfunc: _ReturnChainCFunction8616
    _inertia_cfg_selector_return_stats_8616: object
    _inertia_return_selector_materialized_8616: cython.bint
    _inertia_return_chain_flattened_8616: cython.bint
    _inertia_return_chain_suffix_materialized_8616: cython.bint
    _inertia_return_chain_materialized_values_8616: object
    _inertia_return_chain_materialized_condition_fingerprints_8616: object
    _inertia_return_chain_final_value_8616: cython.longlong
    _inertia_empty_return_branch_stats_8616: object
    _inertia_empty_return_branch_refused_unsafe_effects_8616: cython.longlong
    _inertia_empty_return_branch_values_8616: object
    _inertia_return_expr_chain_materialized_8616: cython.bint
    _inertia_return_expr_chain_materialized_return_fingerprints_8616: object
    _inertia_mask_accumulator_materialized_8616: cython.bint
    _inertia_mask_accumulator_condition_fingerprints_8616: object
    _inertia_mask_accumulator_return_fingerprint_8616: object
    _inertia_mask_accumulator_update_immediates_8616: object
    _inertia_decrement_switch_return_materialized_8616: cython.bint
    _inertia_sequential_decrement_switch_return_materialized_8616: cython.bint
    _inertia_return_selector_raw_stack_slot_aliases_8616: object


@cython.ccall
def _ensure_return_chain_counter_state_8616(
    codegen: object,
    typed_codegen: _ReturnChainCodegen8616,
) -> None:
    """Initialize dict-shaped stats fields on the dynamic codegen boundary."""
    if not hasattr(codegen, "_inertia_cfg_selector_return_stats_8616") or not isinstance(
        typed_codegen._inertia_cfg_selector_return_stats_8616, dict
    ):
        typed_codegen._inertia_cfg_selector_return_stats_8616 = {"candidates": 0, "materialized": 0, "refused": 0}
    if not hasattr(codegen, "_inertia_empty_return_branch_stats_8616") or not isinstance(
        typed_codegen._inertia_empty_return_branch_stats_8616, dict
    ):
        typed_codegen._inertia_empty_return_branch_stats_8616 = {"candidates": 0, "materialized": 0, "refused": 0}
    if not hasattr(codegen, "_inertia_return_selector_raw_stack_slot_aliases_8616") or not isinstance(
        typed_codegen._inertia_return_selector_raw_stack_slot_aliases_8616, dict
    ):
        typed_codegen._inertia_return_selector_raw_stack_slot_aliases_8616 = {}
    if not hasattr(codegen, "_inertia_empty_return_branch_refused_unsafe_effects_8616"):
        typed_codegen._inertia_empty_return_branch_refused_unsafe_effects_8616 = 0
    if not hasattr(codegen, "_inertia_return_chain_final_value_8616"):
        typed_codegen._inertia_return_chain_final_value_8616 = 0


@cython.ccall
def _ensure_return_chain_flag_state_8616(
    codegen: object,
    typed_codegen: _ReturnChainCodegen8616,
) -> None:
    """Initialize boolean materialization flags on the dynamic codegen boundary."""
    if not hasattr(codegen, "_inertia_return_selector_materialized_8616"):
        typed_codegen._inertia_return_selector_materialized_8616 = False
    if not hasattr(codegen, "_inertia_return_chain_flattened_8616"):
        typed_codegen._inertia_return_chain_flattened_8616 = False
    if not hasattr(codegen, "_inertia_return_chain_suffix_materialized_8616"):
        typed_codegen._inertia_return_chain_suffix_materialized_8616 = False
    if not hasattr(codegen, "_inertia_return_expr_chain_materialized_8616"):
        typed_codegen._inertia_return_expr_chain_materialized_8616 = False
    if not hasattr(codegen, "_inertia_mask_accumulator_materialized_8616"):
        typed_codegen._inertia_mask_accumulator_materialized_8616 = False
    if not hasattr(codegen, "_inertia_decrement_switch_return_materialized_8616"):
        typed_codegen._inertia_decrement_switch_return_materialized_8616 = False
    if not hasattr(codegen, "_inertia_sequential_decrement_switch_return_materialized_8616"):
        typed_codegen._inertia_sequential_decrement_switch_return_materialized_8616 = False


@cython.ccall
def _ensure_return_chain_evidence_state_8616(
    codegen: object,
    typed_codegen: _ReturnChainCodegen8616,
) -> None:
    """Initialize tuple/string evidence fields on the dynamic codegen boundary."""
    if not hasattr(codegen, "_inertia_return_chain_materialized_values_8616"):
        typed_codegen._inertia_return_chain_materialized_values_8616 = ()
    if not hasattr(codegen, "_inertia_return_chain_materialized_condition_fingerprints_8616"):
        typed_codegen._inertia_return_chain_materialized_condition_fingerprints_8616 = ()
    if not hasattr(codegen, "_inertia_empty_return_branch_values_8616"):
        typed_codegen._inertia_empty_return_branch_values_8616 = ()
    if not hasattr(codegen, "_inertia_return_expr_chain_materialized_return_fingerprints_8616"):
        typed_codegen._inertia_return_expr_chain_materialized_return_fingerprints_8616 = ()
    if not hasattr(codegen, "_inertia_mask_accumulator_condition_fingerprints_8616"):
        typed_codegen._inertia_mask_accumulator_condition_fingerprints_8616 = ()
    if not hasattr(codegen, "_inertia_mask_accumulator_return_fingerprint_8616"):
        typed_codegen._inertia_mask_accumulator_return_fingerprint_8616 = ""
    if not hasattr(codegen, "_inertia_mask_accumulator_update_immediates_8616"):
        typed_codegen._inertia_mask_accumulator_update_immediates_8616 = ()


@cython.ccall
def ensure_return_chain_codegen_state_8616(codegen: object) -> None:
    """Initialize structuring-owned return-chain state on a dynamic angr codegen object."""
    # Dynamic boundary: angr creates CStructuredCodeGenerator instances without
    # these Inertia extension fields. The fields become owned after initialization.
    typed_codegen = cast(_ReturnChainCodegen8616, codegen)
    _ensure_return_chain_counter_state_8616(codegen, typed_codegen)
    _ensure_return_chain_flag_state_8616(codegen, typed_codegen)
    _ensure_return_chain_evidence_state_8616(codegen, typed_codegen)


class SurplusIfGuardKind8616(Enum):
    """Structured classification for surplus empty-if guard candidates."""

    EMPTY_RETURN = "empty_return"
    EMPTY_NOOP = "empty_noop"
    IDENTICAL_ASSIGNMENT_ARMS = "identical_assignment_arms"


class IdenticalAssignmentArmCollapseStatus8616(Enum):
    """Terminal status for a surplus identical-arm structuring pass."""

    MATERIALIZED = "materialized"
    NO_BRANCH_PROOF = "no_branch_proof"
    WITHIN_BRANCH_BUDGET = "within_branch_budget"
    NO_ELIGIBLE_CANDIDATE = "no_eligible_candidate"


@dataclasses.dataclass(frozen=True, )
class IdenticalAssignmentArmCollapseStats8616:
    """Closed evidence loop for redundant conditional-arm collapse."""

    status: IdenticalAssignmentArmCollapseStatus8616
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    branch_count: int | None
    total_if_count: cython.longlong
    branch_backed_refusal_count: cython.longlong


class VoidTailCallSuffixDiamondStatus8616(Enum):
    """Structured result for CFG-proven void-tail-call suffix-diamond repair."""

    MATERIALIZED = "materialized"
    NO_SUFFIX = "no_suffix"
    EMPTY_SUFFIX = "empty_suffix"
    BRANCH_MATCH_MISSING_OR_AMBIGUOUS = "branch_match_missing_or_ambiguous"
    FALSE_ARM_MATCHES_TRUE = "false_arm_matches_true"
    SUFFIX_MISSING_TRUE = "suffix_missing_true"
    AMBIGUOUS_SUFFIX_CALL = "ambiguous_suffix_call"


class VoidTailCallGuardStatus8616(Enum):
    """Structured result for CFG-proven plain void-tail-call guard repair."""

    MATERIALIZED = "materialized"
    MISSING_FOLLOWING_TAIL = "missing_following_tail"


@dataclasses.dataclass(frozen=True, )
class VoidTailCallGuardProof8616:
    """Bind one CFG-proven true branch condition to its tail-call fingerprint."""

    condition: CExpression
    condition_keys: object
    true_fingerprint: object


class DuplicateEmptyReturnGuardPruneReason8616(Enum):
    """Structured reason for pruning a duplicate empty return guard."""

    ADJACENT_DUPLICATE_EMPTY_GUARD = "adjacent_duplicate_empty_guard"
    EMPTY_PREFIX_BEFORE_CHAIN = "empty_prefix_before_chain"
    DUPLICATE_PREFIX_BEFORE_CHAIN = "duplicate_prefix_before_chain"


class ConditionBranchTagEvidence8616(Enum):
    """Structured evidence that a condition tag maps to a real branch instruction."""

    NO_TAG = "no_tag"
    CONDITIONAL_BRANCH = "conditional_branch"
    NON_BRANCH = "non_branch"
    UNKNOWN = "unknown"


@dataclasses.dataclass(frozen=True, )
class ConditionIdentityCallbacks8616:
    """Dynamic adapters needed to fingerprint a structured branch condition."""

    condition_tags: Callable[[object], object]
    expr_fingerprint: Callable[[object, object], str]


@dataclasses.dataclass(frozen=True, )
class ConditionBranchTagCallbacks8616:
    """Dynamic adapters needed to classify condition tag branch evidence."""

    condition_tags: Callable[[object], object]
    load_block: Callable[[int], object | None]
    is_conditional_branch_insn: Callable[[object], cython.bint]


@dataclasses.dataclass(frozen=True, )
class ExpressionFingerprintCallbacks8616:
    """Dynamic adapters needed to fingerprint C AST expressions and components."""

    expr_fingerprint: Callable[[object, object], str]
    iter_c_nodes_deep: Callable[[object], Iterable[object]]


@dataclasses.dataclass(frozen=True, )
class ReturnChainCountCallbacks8616:
    """Dynamic adapters needed to account for structured return-chain AST nodes."""

    iter_c_nodes_deep: Callable[[object], Iterable[object]]


@dataclasses.dataclass(frozen=True, )
class LastAxReturnValueCallbacks8616:
    """Dynamic adapters needed to scan codegen instructions for final AX return values."""

    function_insns: Callable[[object, object], Iterable[object]]
    signed_i16_immediate: Callable[[int], cython.longlong]


@cython.ccall
def _capstone_attr_8616(obj: object, name: object, default: object = None) -> object:
    """Dynamic third-party boundary: read optional Capstone instruction/operand attributes."""
    return getattr(obj, name, default)


@cython.ccall
def _capstone_int_attr_8616(obj: object, name: object, default: cython.longlong = 0) -> cython.longlong:
    """Dynamic third-party boundary: coerce optional Capstone numeric metadata."""
    value = _capstone_attr_8616(obj, name, default)
    return int(value) if isinstance(value, (int, str)) else int(default)


@dataclasses.dataclass(frozen=True, )
class VoidTailCallShapeCallbacks8616:
    """Dynamic adapters needed to classify void-tail-call guard statement shapes."""

    c_node_semantically_empty: Callable[[object], cython.bint]


@dataclasses.dataclass(frozen=True, )
class VoidTailCallSuffixDiamondCallbacks8616:
    """Dynamic adapters needed to materialize a CFG-proven suffix diamond."""

    c_node_semantically_empty: Callable[[object], cython.bint]
    calls_in_nodes: Callable[[Iterable[object]], tuple[CFunctionCall, ...]]
    node_component_fingerprints: Callable[[object], frozenset[str]]
    call_argument_component_fingerprints: Callable[[CFunctionCall], frozenset[str]]


@dataclasses.dataclass(frozen=True, )
class VoidTailCallSuffixDiamondResult8616:
    """Outcome of a suffix-diamond materialization attempt."""

    status: VoidTailCallSuffixDiamondStatus8616
    match_fingerprint: object = None
    suffix_types: tuple[str, ...] = ()
    match_count: cython.longlong = 0
    suffix_from_else: cython.bint = False


@dataclasses.dataclass(frozen=True, )
class VoidTailCallGuardResult8616:
    """Outcome of a plain void-tail-call guard materialization attempt."""

    status: VoidTailCallGuardStatus8616
    payload_type: object = None
    removed_following_tail: cython.bint = False


@dataclasses.dataclass(frozen=True, )
class DuplicateEmptyReturnGuardPrunePlan8616:
    """Prune plan for a CFG-proven duplicate empty return guard."""

    index: cython.longlong
    reason: DuplicateEmptyReturnGuardPruneReason8616
    value: int | None = None


@dataclasses.dataclass(frozen=True, )
class ReturnChainFlattenCallbacks8616:
    """Dynamic adapters needed to compare and rebuild angr C AST return chains."""

    set_cfunc_statements_root: Callable[[_ReturnChainCodegen8616, CStatements], None]
    final_return_value: Callable[[object, object], int | None]
    expr_fingerprint: Callable[[object, object], str]
    iter_c_nodes_deep: Callable[[object], Iterable[object]]
    single_if_return: Callable[[object], tuple[object, object] | None]
    const_return_value: Callable[[object], int | None]


def return_chain_counts_8616(root: object, callbacks: ReturnChainCountCallbacks8616) -> tuple[cython.longlong, cython.longlong]:
    """Count structured if/return nodes in a materialized return-chain C AST root."""
    if root is None:
        return 0, 0
    if_count = sum(1 for node in builtins.iter(callbacks.iter_c_nodes_deep(root)) if isinstance(node, CIfElse))
    return_count = sum(1 for node in builtins.iter(callbacks.iter_c_nodes_deep(root)) if isinstance(node, CReturn))
    return if_count, return_count


@cython.ccall
def return_chain_expected_counts_8616(codegen: _ReturnChainCodegen8616) -> object:
    """Return minimum if/return counts implied by structuring materialization metadata."""
    if not (codegen._inertia_return_chain_flattened_8616 or codegen._inertia_return_chain_suffix_materialized_8616):
        return None
    values = codegen._inertia_return_chain_materialized_values_8616
    if not values:
        return None
    return len(values), len(values) + 1


def condition_identity_keys_8616(
    project: object,
    cond: object,
    callbacks: ConditionIdentityCallbacks8616,
) -> frozenset[object]:
    """Return stable identity keys for matching CFG branch proof to C AST condition."""
    keys: set[object] = set()
    try:
        tags = callbacks.condition_tags(cond)
    except Exception:
        tags = None
    if isinstance(tags, tuple) and len(tags) == 2 and all(isinstance(item, int) for item in iter(tags)):
        keys.add(("tags", tags))
    with contextlib.suppress(Exception):
        keys.add(("fp", callbacks.expr_fingerprint(cond, project)))
    return frozenset(keys)


def condition_branch_tag_evidence_8616(
    cond: object,
    callbacks: ConditionBranchTagCallbacks8616,
) -> ConditionBranchTagEvidence8616:
    """Classify condition tags through a dynamic boundary: third-party Capstone CFG blocks."""
    block: object
    try:
        tags = callbacks.condition_tags(cond)
    except Exception:
        return ConditionBranchTagEvidence8616.UNKNOWN
    if not (isinstance(tags, tuple) and len(tags) == 2 and all(isinstance(item, int) for item in iter(tags))):
        return ConditionBranchTagEvidence8616.NO_TAG
    try:
        block = callbacks.load_block(int(tags[0]))
    except Exception:
        return ConditionBranchTagEvidence8616.UNKNOWN
    insns = tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ()) if block is not None else ()
    if not insns:
        return ConditionBranchTagEvidence8616.UNKNOWN
    if callbacks.is_conditional_branch_insn(insns[0]):
        return ConditionBranchTagEvidence8616.CONDITIONAL_BRANCH
    return ConditionBranchTagEvidence8616.NON_BRANCH


@cython.ccall
def condition_has_jcc_evidence_8616(
    cond: object,
    callbacks: ConditionBranchTagCallbacks8616,
) -> cython.bint:
    """Return whether condition tag evidence is branch-backed or conservatively unknown."""
    return condition_branch_tag_evidence_8616(cond, callbacks) in {
        ConditionBranchTagEvidence8616.CONDITIONAL_BRANCH,
        ConditionBranchTagEvidence8616.UNKNOWN,
    }


@cython.ccall
def call_argument_fingerprints_8616(
    project: object,
    call: CFunctionCall,
    callbacks: ExpressionFingerprintCallbacks8616,
) -> frozenset[str]:
    """Return fingerprints for direct call arguments from a dynamic boundary: angr codegen C AST calls."""
    arg: object
    fingerprints: set[str] = set()
    for arg in tuple(getattr(call, "args", ()) or ()):
        with contextlib.suppress(Exception):
            fingerprints.add(callbacks.expr_fingerprint(arg, project))
    return frozenset(fingerprints)


@cython.ccall
def call_argument_component_fingerprints_8616(
    project: object,
    call: CFunctionCall,
    callbacks: ExpressionFingerprintCallbacks8616,
) -> frozenset[str]:
    """Return fingerprints for call arguments from a dynamic boundary: angr codegen C AST components."""
    arg: object
    node: object
    fingerprints: set[str] = set(call_argument_fingerprints_8616(project, call, callbacks))
    for arg in tuple(getattr(call, "args", ()) or ()):
        for node in (arg, ) + tuple(callbacks.iter_c_nodes_deep(arg)):
            with contextlib.suppress(Exception):
                fingerprints.add(callbacks.expr_fingerprint(node, project))
    return frozenset(fingerprints)


@cython.ccall
def node_component_fingerprints_8616(
    project: object,
    node: object,
    callbacks: ExpressionFingerprintCallbacks8616,
) -> frozenset[str]:
    """Return fingerprints for a C AST node and its nested components."""
    item: object
    fingerprints: set[str] = set()
    for item in (node, ) + tuple(callbacks.iter_c_nodes_deep(node)):
        with contextlib.suppress(Exception):
            fingerprints.add(callbacks.expr_fingerprint(item, project))
    return frozenset(fingerprints)


def tail_call_from_statement_8616(
    stmt: object,
    callbacks: VoidTailCallShapeCallbacks8616,
) -> CFunctionCall | None:
    """Return the single tail call from a dynamic boundary: angr codegen C AST statements."""
    if isinstance(stmt, CStatements):
        nested = tuple(stmt.statements or ())
        semantic_children = tuple(child for child in iter(nested) if not callbacks.c_node_semantically_empty(child))
        if len(semantic_children) == 1:
            return tail_call_from_statement_8616(semantic_children[0], callbacks)
        return None
    if isinstance(stmt, CFunctionCall):
        return stmt
    if isinstance(stmt, CExpressionStatement):
        expr = stmt.expr
        if isinstance(expr, CFunctionCall):
            return expr
    if isinstance(stmt, CReturn):
        retval = stmt.retval
        if isinstance(retval, CFunctionCall):
            return retval
    return None


@cython.ccall
def flatten_straightline_c_statements_8616(
    stmt: object,
    callbacks: VoidTailCallShapeCallbacks8616,
) -> object:
    """Flatten straight-line statements from a dynamic boundary: angr codegen C AST."""
    child_flattened: object
    child: object
    if isinstance(stmt, CStatements):
        flattened: list[object] = []
        for child in tuple(stmt.statements or ()):
            if callbacks.c_node_semantically_empty(child):
                continue
            child_flattened = flatten_straightline_c_statements_8616(child, callbacks)
            if child_flattened is None:
                return None
            flattened.extend(child_flattened)
        return tuple(flattened)
    if isinstance(stmt, (CAssignment, CExpressionStatement, CFunctionCall, CReturn)):
        return (stmt,)
    return None


@cython.ccall
def tail_call_payload_from_statement_8616(
    stmt: object,
    codegen: object,
    callbacks: VoidTailCallShapeCallbacks8616,
) -> object:
    """Extract tail-call payload from a dynamic boundary: angr codegen C AST statements."""
    collected: object
    direct_call: object
    flat: object
    direct_call = tail_call_from_statement_8616(stmt, callbacks)
    if direct_call is not None:
        if isinstance(stmt, CReturn):
            return direct_call, CExpressionStatement(direct_call, codegen=codegen)
        if isinstance(stmt, CStatements):
            flat = flatten_straightline_c_statements_8616(stmt, callbacks)
            if flat is not None and len(flat) == 1 and isinstance(flat[0], CReturn):
                return direct_call, CExpressionStatement(direct_call, codegen=codegen)
        return direct_call, stmt

    flat = flatten_straightline_c_statements_8616(stmt, callbacks)
    if flat is None:
        return None

    collected = _tail_call_flat_payload_8616(flat)
    if collected is None:
        return None
    calls, payload = collected
    if len(calls) != 1:
        return None
    if not payload:
        return None
    return calls[0], CStatements(statements=list(payload), codegen=codegen)


@cython.ccall
def _tail_call_flat_payload_8616(
    flat: object,
) -> object:
    """Split a flattened tail-call sequence into calls and payload statements."""
    item: object
    calls: list[CFunctionCall] = []
    payload: list[object] = []
    for item in flat:
        if isinstance(item, CAssignment):
            payload.append(item)
            continue
        if isinstance(item, CFunctionCall):
            calls.append(item)
            payload.append(item)
            continue
        if isinstance(item, CExpressionStatement):
            expr = item.expr
            if not isinstance(expr, CFunctionCall):
                return None
            calls.append(expr)
            payload.append(item)
            continue
        if isinstance(item, CReturn) and getattr(item, "retval", None) is None:
            payload.append(item)
            continue
        return None
    return calls, payload


@cython.ccall
def else_node_empty_8616(node: object) -> cython.bint:
    """Return whether a dynamic boundary: angr codegen C AST else-node is empty."""
    if node is None:
        return True
    if isinstance(node, CStatements):
        return not list(node.statements or ())
    return False


def c_statement_shape_8616(stmt: object, *, max_depth: cython.longlong = 3) -> object:
    """Return a bounded shape from a dynamic boundary: angr codegen C AST statements."""
    if max_depth <= 0 or stmt is None:
        return type(stmt).__name__
    if isinstance(stmt, CStatements):
        return (
            type(stmt).__name__,
            tuple(c_statement_shape_8616(child, max_depth=max_depth - 1) for child in builtins.iter(tuple(stmt.statements or ()))),
        )
    if isinstance(stmt, CReturn):
        return (type(stmt).__name__, type(stmt.retval).__name__)
    if isinstance(stmt, CIfElse):
        condition_nodes = tuple(
            cast(
                Iterable[tuple[object, object]],
                getattr(cast(object, stmt), "condition_and_nodes", ()) or (),
            )
        )
        return (
            type(stmt).__name__,
            tuple(c_statement_shape_8616(body, max_depth=max_depth - 1) for _cond, body in iter(condition_nodes)),
            c_statement_shape_8616(stmt.else_node, max_depth=max_depth - 1),
        )
    return type(stmt).__name__


@dataclasses.dataclass(frozen=True, )
class ReturnSelectorCallbacks8616:
    """Dynamic adapters for CFG-proven selector-return orchestration."""

    materialize_decrement_switch_return_chain: Callable[[object, _ReturnChainCodegen8616], cython.bint]
    ordered_32bit_selector_return_expr_pairs: Callable[
        [object, _ReturnChainCodegen8616], list[tuple[CExpression, CExpression, CExpression]]
    ]
    ordered_conditional_return_expr_pairs: Callable[
        [object, _ReturnChainCodegen8616], list[tuple[CExpression, CExpression, CExpression]]
    ]
    selector_condition_call_addrs: Callable[[list[tuple[CExpression, CExpression, CExpression]]], frozenset[cython.longlong]]
    selector_condition_call_addrs_from_cfg: Callable[[object, _ReturnChainCodegen8616], frozenset[cython.longlong]]
    selector_function_has_unsafe_effects: Callable[[object, _ReturnChainCodegen8616, frozenset[int]], cython.bint]
    clone_c_value_for_codegen_tree: Callable[[CExpression], CExpression]
    set_cfunc_statements_root: Callable[[_ReturnChainCodegen8616, CStatements], None]
    expr_fingerprint: Callable[[object, object], str]


@dataclasses.dataclass(frozen=True, )
class ReturnSelectorCallsiteProofCallbacks8616:
    """Dynamic adapters for selector-return condition-call CFG proof."""

    linear_jcc_block_starts: Callable[[object, object], Iterable[tuple[cython.longlong, object]]]
    branch_target_imm: Callable[[object], int | None]
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None]
    branch_target_return_expr: Callable[[object, object, int], CExpression | None]
    translate_cmp_jcc_guard: Callable[[object, object, int, int], object | None]
    last_call_addr_before_jcc_in_function: Callable[[object, object, int], int | None]


@dataclasses.dataclass(frozen=True, )
class ReturnSelector32BitPairCallbacks8616:
    """Dynamic adapters for CFG-proven 32-bit selector-return pair ordering."""

    function_block_addrs: Callable[[object, _ReturnChainCodegen8616], Iterable[cython.longlong]]
    load_block: Callable[[int], object | None]
    branch_target_imm: Callable[[object], int | None]
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None]
    translate_cmp_jcc_guard: Callable[[object, _ReturnChainCodegen8616, int, int], object | None]
    decoded_condition_expr: Callable[[object, _ReturnChainCodegen8616, object], CExpression | None]
    branch_target_return_expr: Callable[[object, _ReturnChainCodegen8616, int], CExpression | None]


@dataclasses.dataclass(frozen=True, )
class ReturnConditionalExprPairCallbacks8616:
    """Dynamic adapters for CFG-proven conditional return-expression pair ordering."""

    linear_jcc_block_starts: Callable[[object, _ReturnChainCodegen8616], Iterable[tuple[cython.longlong, object]]]
    branch_target_imm: Callable[[object], int | None]
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None]
    branch_target_return_expr: Callable[[object, _ReturnChainCodegen8616, int], CExpression | None]
    translate_cmp_jcc_guard: Callable[[object, _ReturnChainCodegen8616, int, int], object | None]
    decoded_condition_expr: Callable[[object, _ReturnChainCodegen8616, object, dict[str, int]], CExpression | None]
    last_call_addr_before_jcc_in_function: Callable[[object, _ReturnChainCodegen8616, int], int | None]


@dataclasses.dataclass(frozen=True, )
class ReturnConditionalVoidTailCallCallbacks8616:
    """Dynamic adapters for CFG-proven conditional void-tail-call proof ordering."""

    linear_jcc_block_starts: Callable[[object, _ReturnChainCodegen8616], Iterable[tuple[cython.longlong, object]]]
    branch_target_imm: Callable[[object], int | None]
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None]
    branch_target_return_expr: Callable[[object, _ReturnChainCodegen8616, int], CExpression | None]
    translate_cmp_jcc_guard: Callable[[object, _ReturnChainCodegen8616, int, int], object | None]
    decoded_condition_expr: Callable[[object, _ReturnChainCodegen8616, object], CExpression | None]


@dataclasses.dataclass(frozen=True, )
class Return32BitConditionalPairCallbacks8616:
    """Dynamic adapters for CFG-proven 32-bit conditional return-value ordering."""

    function_block_addrs: Callable[[object, _ReturnChainCodegen8616], Iterable[cython.longlong]]
    load_block: Callable[[int], object | None]
    branch_target_imm: Callable[[object], int | None]
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None]
    branch_target_return_value: Callable[[object, int], int | None]
    translate_cmp_jcc_guard: Callable[[object, _ReturnChainCodegen8616, int, int], object | None]
    decoded_condition_expr: Callable[[object, _ReturnChainCodegen8616, object], CExpression | None]
    expr_fingerprint: Callable[[object, object], str]


@dataclasses.dataclass(frozen=True, )
class MaskAccumulatorPairCallbacks8616:
    """Dynamic adapters for CFG-proven mask-accumulator condition/value ordering."""

    linear_jcc_block_starts: Callable[[object, _ReturnChainCodegen8616], Iterable[tuple[cython.longlong, object]]]
    selector_targets_from_32bit_jcc_chain: Callable[[int, object], tuple[int, int] | None]
    equality_return_target_from_32bit_jcc_chain: Callable[[int, object], int | None]
    inequality_target_from_32bit_jcc_chain: Callable[[int, object], int | None]
    branch_target_imm: Callable[[object], int | None]
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None]
    or_stack_update_imm: Callable[[object, int, int], int | None]
    translate_cmp_jcc_guard: Callable[[object, _ReturnChainCodegen8616, int, int], object | None]
    decoded_condition_expr: Callable[[object, _ReturnChainCodegen8616, object], CExpression | None]
    expr_fingerprint: Callable[[object, object], str]


@dataclasses.dataclass(frozen=True, )
class MaskAccumulatorMaterializationCallbacks8616:
    """Dynamic adapters for CFG-proven mask-accumulator AST materialization."""

    first_stack_zero_init: Callable[[object, _ReturnChainCodegen8616], int | None]
    ordered_mask_update_pairs: Callable[[object, _ReturnChainCodegen8616, int], list[tuple[CExpression, cython.longlong]]]
    stack_slot_expr: Callable[[_ReturnChainCodegen8616, int, int], CExpression | None]
    expr_fingerprint: Callable[[object, object], str]


@dataclasses.dataclass(frozen=True, )
class SelectorStackExprCallbacks8616:
    """Dynamic adapters for selector stack-expression recovery from instruction evidence."""

    linear_function_insns: Callable[[object, _ReturnChainCodegen8616], Iterable[object]]
    stack_slot_expr: Callable[[_ReturnChainCodegen8616, int, int, object], CExpression | None]


@dataclasses.dataclass(frozen=True, )
class SequentialDecrementSwitchCallbacks8616:
    """Dynamic adapters for sequential decrement-switch return materialization."""

    set_cfunc_statements_root: Callable[[_ReturnChainCodegen8616, CStatements], None]
    selector_stack_expr: Callable[[object, _ReturnChainCodegen8616], CExpression | None]
    selector_function_has_unsafe_effects: Callable[[object, _ReturnChainCodegen8616], cython.bint]
    selector_raw_stack_aliases: Callable[[object, CExpression], dict[str, tuple[str, ...]]]
    linear_function_insns: Callable[[object, _ReturnChainCodegen8616], Iterable[object]]
    next_linear_jmp_target: Callable[[tuple[object, ...], int], int | None]
    resolve_one_hop_jmp_target: Callable[[object, int | None], int | None]
    branch_target_imm: Callable[[object], int | None]
    branch_target_return_expr: Callable[[object, _ReturnChainCodegen8616, int], CExpression | None]
    clone_c_value: Callable[[CExpression], CExpression]
    expr_fingerprint: Callable[[object, object], str]


@dataclasses.dataclass(frozen=True, )
class ComplexDecrementSwitchCallbacks8616:
    """Dynamic adapters for complex decrement-switch return materialization."""

    set_cfunc_statements_root: Callable[[_ReturnChainCodegen8616, CStatements], None]
    selector_stack_expr: Callable[[object, _ReturnChainCodegen8616], CExpression | None]
    selector_function_has_unsafe_effects: Callable[[object, _ReturnChainCodegen8616], cython.bint]
    selector_raw_stack_aliases: Callable[[object, CExpression], dict[str, tuple[str, ...]]]
    linear_function_insns: Callable[[object, _ReturnChainCodegen8616], Iterable[object]]
    next_linear_jmp_target: Callable[[tuple[object, ...], int], int | None]
    resolve_one_hop_jmp_target: Callable[[object, int | None], int | None]
    branch_target_imm: Callable[[object], int | None]
    branch_target_return_expr: Callable[[object, _ReturnChainCodegen8616, int], CExpression | None]
    clone_c_value: Callable[[CExpression], CExpression]
    expr_fingerprint: Callable[[object, object], str]


@dataclasses.dataclass(frozen=True, )
class SelectorUnsafeEffectsCallbacks8616:
    """Dynamic adapters for selector-return unsafe instruction-effect scans."""

    function_inventory: Callable[
        [object, _ReturnChainCodegen8616],
        FunctionInstructionInventory8616,
    ]
    direct_call_target: Callable[[object], int | None]
    callee_name_for_target: Callable[[object, int], tuple[str | None, object | None]]
    target_is_stack_probe_helper: Callable[[object, int | None, str | None], cython.bint]


@dataclasses.dataclass(frozen=True, )
class ReturnChainProofCallbacks8616:
    """Dynamic adapters needed to read CFG/JCC return-chain proof from angr state."""

    linear_jcc_block_starts: Callable[[object, object], Iterable[tuple[cython.longlong, object]]]
    branch_target_imm: Callable[[object], int | None]
    branch_target_return_value: Callable[[object, int], int | None]
    decoded_condition_expr: Callable[[object, object, object, dict[str, int] | None], CExpression | None]
    translate_cmp_jcc_guard: Callable[[object, object, int, int], object | None]
    last_call_addr_before_jcc: Callable[[object, object, int], int | None]
    condition_tags: Callable[[object], object]
    iter_c_nodes_deep: Callable[[object], Iterable[object]]


@dataclasses.dataclass(frozen=True, )
class ReturnChainEmptyIfCallbacks8616:
    """Dynamic adapters for CFG-proven empty-if return-chain orchestration."""

    ordered_return_values: Callable[[object, object], list[cython.longlong]]
    selector_function_has_unsafe_effects: Callable[[object, object, frozenset[int]], cython.bint]
    condition_call_addrs: Callable[[Iterable[CExpression]], frozenset[cython.longlong]]
    condition_branch_return_value: Callable[[object, object], int | None]
    condition_branch_is_non_branch: Callable[[object, object], cython.bint]
    condition_tags: Callable[[object], object]
    ordered_return_expr_pairs: Callable[[object, object], list[tuple[CExpression, CExpression, CExpression]]]
    ordered_return_pairs: Callable[[object, object], list[tuple[CExpression, cython.longlong]]]
    ordered_32bit_return_pairs: Callable[[object, object], list[tuple[CExpression, cython.longlong]]]
    flatten_conditional_return_chain: Callable[[object, _ReturnChainCodegen8616, list[tuple[CExpression, int]]], cython.bint]
    materialize_conditional_return_suffix: Callable[
        [object, _ReturnChainCodegen8616, list[tuple[CExpression, int]]], cython.bint
    ]
    prune_duplicate_empty_return_guard: Callable[[object, _ReturnChainCodegen8616], cython.bint]
    expr_fingerprint: Callable[[object, object], str]
    iter_c_nodes_deep: Callable[[object], Iterable[object]]


@dataclasses.dataclass(frozen=True, )
class BranchTargetReturnBlockResult8616:
    """Block value plus any jump tail still requiring preservation proof.

    When ``next_target`` is present, ``expr`` is provisional, not a proven return.
    """

    expr: object | None = None
    next_target: int | None = None


@dataclasses.dataclass(frozen=True, )
class BranchTargetReturnScanCallbacks8616:
    """Dynamic adapters for branch-target return block scanning and materialization."""

    branch_target_imm: Callable[[object], int | None]
    combine_return_expr: Callable[[object | None, object | None], object | None]
    materialize_reg_imm: Callable[[int], object | None]
    materialize_stack_load: Callable[[int, int], object | None]
    materialize_direct_global_load: Callable[[int, int], object | None]
    materialize_ax_alu_imm: Callable[[object, str, int], object | None]
    materialize_ax_incdec: Callable[[object, str], object | None]
    # Optional exact-instruction source-register proof adapter. When absent,
    # full-word register copies refuse instead of guessing incoming state.
    materialize_reg_copy: Callable[[int, str], object | None] | None = None


@dataclasses.dataclass(frozen=True, )
class TerminalAxInstructionAction8616:
    """Result of consuming one instruction during terminal-AX return scanning."""

    classified: cython.bint = False
    abort: cython.bint = False


@dataclasses.dataclass(frozen=True, )
class TerminalAxScanCallbacks8616:
    """Dynamic adapters for terminal-AX scan control and instruction materialization."""

    combined_return_expr: Callable[[], object | None]
    process_instruction: Callable[[object, TerminalAxReturnEffect8616], TerminalAxInstructionAction8616]


@dataclasses.dataclass(frozen=True, )
class TerminalAxScanResult8616:
    """Result of structuring-owned terminal-AX linear scan control."""

    expr: object | None = None
    raw_insns: cython.longlong = 0
    classified: cython.longlong = 0
    terminal_value_block_count: cython.longlong = 0


class TerminalCallResultReturnStatus8616(Enum):
    """Terminal status for call-result return materialization."""

    MATERIALIZED = "materialized"
    ALREADY_MATERIALIZED = "already_materialized"
    NO_CALL_RETURN_CANDIDATE = "no_call_return_candidate"
    NON_ADJACENT_CALL_RETURN = "non_adjacent_call_return"
    AMBIGUOUS_AST_CANDIDATE = "ambiguous_ast_candidate"
    CALL_TAG_MISSING = "call_tag_missing"
    CALLEE_RETURNS_VOID = "callee_returns_void"
    CALLEE_RESULT_CONTRACT_UNKNOWN = "callee_result_contract_unknown"
    CALLER_USE_PROVEN_UNUSED = "caller_use_proven_unused"
    CALLER_USE_NOT_PROVEN = "caller_use_not_proven"
    CALL_BLOCK_MISSING_OR_AMBIGUOUS = "call_block_missing_or_ambiguous"
    CALL_INSTRUCTION_MISSING_OR_AMBIGUOUS = "call_instruction_missing_or_ambiguous"
    CFG_PATH_AMBIGUOUS = "cfg_path_ambiguous"
    UNSAFE_POST_CALL_EFFECT = "unsafe_post_call_effect"
    RETURN_NOT_REACHED = "return_not_reached"


@cython.ccall
def _unknown_terminal_call_result_contract_8616(
    _call: CFunctionCall,
) -> TerminalCallResultContract8616:
    """Keep legacy callback fixtures conservative when no type adapter exists."""
    return TerminalCallResultContract8616.UNKNOWN


@dataclasses.dataclass(frozen=True, )
class TerminalCallResultReturnCallbacks8616:
    """Dynamic adapters for proving a terminal call-result return path."""

    iter_c_nodes_deep: Callable[[object], Iterable[object]]
    function_block_ranges: Callable[[], Iterable[tuple[cython.longlong, cython.longlong]]]
    load_block: Callable[[int, int], object | None]
    successor_addrs: Callable[[int], Iterable[cython.longlong]]
    branch_target_imm: Callable[[object], int | None]
    call_result_contract: Callable[
        [CFunctionCall], TerminalCallResultContract8616
    ] = _unknown_terminal_call_result_contract_8616


@dataclasses.dataclass(frozen=True, )
class TerminalCallResultReturnStats8616:
    """Closed evidence loop for terminal call-result return materialization."""

    status: TerminalCallResultReturnStatus8616
    raw_fact_count: cython.longlong
    normalized_fact_count: cython.longlong
    classified_fact_count: cython.longlong
    materialized_count: cython.longlong
    failure_count: cython.longlong
    call_ins_addr: int | None = None
    path_block_addrs: tuple[cython.longlong, ...] = ()


@dataclasses.dataclass(frozen=True, )
class _TerminalCallReturnCandidate8616:
    """One exact structured terminal-call return candidate."""

    call_container: CStatements
    return_container: CStatements
    call: CFunctionCall
    call_statement_index: int | None
    return_index: cython.longlong
    already_materialized: cython.bint
    return_use_proven_locally: cython.bint
    return_statement: CReturn | None
    capture: TerminalCallCapture8616 | None = None


@dataclasses.dataclass(frozen=True, )
class _TerminalAssignedCall8616:
    """One call assigned to an exact structured-C result carrier."""

    container: CStatements
    index: cython.longlong
    call: CFunctionCall
    carrier: object


@dataclasses.dataclass(frozen=True, )
class _TerminalCarrierReturn8616:
    """One structured return of an exact result-carrier object."""

    container: CStatements
    index: cython.longlong
    statement: CReturn


@cython.ccall
def _terminal_call_return_containers_8616(
    root: object,
    callbacks: TerminalCallResultReturnCallbacks8616,
) -> tuple[CStatements, ...]:
    """Return unique C statement containers from a dynamic angr AST boundary."""
    node: object
    containers: list[CStatements] = []
    seen: set[cython.longlong] = set()
    for node in (root, ) + tuple(callbacks.iter_c_nodes_deep(root)):
        if not isinstance(node, CStatements) or id(node) in seen:
            continue
        seen.add(id(node))
        containers.append(node)
    return tuple(containers)


@cython.ccall
def _terminal_call_return_leaf_8616(
    statement: object,
) -> object:
    """Unwrap one transparent statement wrapper to a terminal call/return leaf."""
    current: object
    current = _terminal_call_return_statement_8616(statement)
    if current is None:
        return None
    if isinstance(current, CExpressionStatement) and isinstance(current.expr, CFunctionCall):
        return "call", current.expr, None
    if isinstance(current, CReturn):
        if isinstance(current.retval, CFunctionCall):
            return "returned_call", current.retval, None
        if current.retval is None:
            return "empty_return", None, current
    return None


@cython.ccall
def _terminal_call_return_statement_8616(statement: object) -> object | None:
    """Unwrap one transparent statement container without inferring meaning."""
    current = statement
    visited: set[cython.longlong] = set()
    while isinstance(current, CStatements):
        if id(current) in visited:
            return None
        visited.add(id(current))
        children = tuple(current.statements or ())
        if len(children) != 1:
            return None
        current = children[0]
    return current


@cython.ccall
def _container_assigned_carriers_8616(
    container: object,
    statements: object,
    assigned_calls: object,
    carrier_returns: object,
) -> None:
    """Census assignment-carried calls and carrier returns in one container."""
    index: object
    statement: object
    for index, statement in enumerate(statements):
        leaf_statement = _terminal_call_return_statement_8616(statement)
        if isinstance(leaf_statement, CAssignment) and isinstance(
            leaf_statement.rhs, CFunctionCall
        ):
            if (leaf_statement.tags.get(TERMINAL_CALL_CAPTURE_TAG_8616)
                    or leaf_statement.lhs.tags.get(TERMINAL_CALL_CAPTURE_TAG_8616)):
                continue
            assigned_calls.append(
                _TerminalAssignedCall8616(
                    container=container,
                    index=index,
                    call=leaf_statement.rhs,
                    carrier=leaf_statement.lhs,
                )
            )
        elif (
            isinstance(leaf_statement, CReturn)
            and leaf_statement.retval is not None
            and not isinstance(leaf_statement.retval, CFunctionCall)
        ):
            carrier_returns.append(
                _TerminalCarrierReturn8616(
                    container=container,
                    index=index,
                    statement=leaf_statement,
                )
            )


@cython.ccall
def _container_returned_call_candidates_8616(
    container: CStatements,
    leaves: object,
    candidates: object,
    candidate_keys: object,
) -> None:
    """Record already-materialized returned-call candidates in one container."""
    call: object
    leaf: object
    return_index: object
    for return_index, leaf in enumerate(leaves):
        if leaf is None or leaf[0] != "returned_call":
            continue
        call = leaf[1]
        if call is None:
            continue
        key = (id(call), id(call), True)
        if key in candidate_keys:
            continue
        candidate_keys.add(key)
        candidates.append(
            _TerminalCallReturnCandidate8616(
                call_container=container,
                return_container=container,
                call=call,
                call_statement_index=None,
                return_index=return_index,
                already_materialized=True,
                return_use_proven_locally=True,
                return_statement=None,
            )
        )


@cython.ccall
def _container_adjacent_candidates_8616(
    container: CStatements,
    leaves: object,
    empty_return_indexes: object,
    candidates: object,
    candidate_keys: object,
) -> None:
    """Record exact adjacent call→empty-return candidates in one container."""
    call: object
    call_leaf: object
    empty_return: object
    return_leaf: object
    return_index: object
    for return_index in empty_return_indexes:
        call_index = return_index - 1
        if call_index < 0:
            continue
        call_leaf = leaves[call_index]
        return_leaf = leaves[return_index]
        if call_leaf is None or call_leaf[0] != "call" or return_leaf is None:
            continue
        call = call_leaf[1]
        empty_return = return_leaf[2]
        if call is None or empty_return is None:
            continue
        key = (id(call), id(empty_return), False)
        if key in candidate_keys:
            continue
        candidate_keys.add(key)
        candidates.append(
            _TerminalCallReturnCandidate8616(
                call_container=container,
                return_container=container,
                call=call,
                call_statement_index=call_index,
                return_index=return_index,
                already_materialized=False,
                return_use_proven_locally=False,
                return_statement=empty_return,
            )
        )


@cython.ccall
def _carrier_join_candidates_8616(
    assigned_calls: object,
    carrier_returns: object,
    candidates: object,
    candidate_keys: object,
) -> None:
    """Join assigned calls to carrier returns across containers."""
    assigned_call: object
    carrier_return: object
    for assigned_call in assigned_calls:
        for carrier_return in carrier_returns:
            if carrier_return.statement.retval is not assigned_call.carrier:
                continue
            same_container = assigned_call.container is carrier_return.container
            if same_container and operator.ne(carrier_return.index, assigned_call.index + 1):
                continue
            key = (id(assigned_call.call), id(carrier_return.statement), False)
            if key in candidate_keys:
                continue
            candidate_keys.add(key)
            candidates.append(
                _TerminalCallReturnCandidate8616(
                    call_container=assigned_call.container,
                    return_container=carrier_return.container,
                    call=assigned_call.call,
                    call_statement_index=assigned_call.index,
                    return_index=carrier_return.index,
                    already_materialized=False,
                    return_use_proven_locally=True,
                    return_statement=carrier_return.statement,
                )
            )


def _terminal_call_return_candidates_8616(
    root: object,
    callbacks: TerminalCallResultReturnCallbacks8616,
) -> tuple[tuple[_TerminalCallReturnCandidate8616, ...], cython.bint]:
    """Collect exact adjacent candidates and report a unique non-adjacent shape."""
    container: object
    candidates: list[_TerminalCallReturnCandidate8616] = []
    candidate_keys: set[tuple[cython.longlong, cython.longlong, cython.bint]] = set()
    assigned_calls: list[_TerminalAssignedCall8616] = []
    carrier_returns: list[_TerminalCarrierReturn8616] = []
    non_adjacent = False
    containers = _terminal_call_return_containers_8616(root, callbacks)
    for container in containers:
        statements = tuple(container.statements or ())
        leaves = tuple(_terminal_call_return_leaf_8616(statement) for statement in iter(statements))
        _container_assigned_carriers_8616(
            container,
            statements,
            assigned_calls,
            carrier_returns,
        )
        call_indexes = tuple(index for index, leaf in builtins.iter(enumerate(leaves)) if leaf is not None and leaf[0] == "call")
        empty_return_indexes = tuple(
            index for index, leaf in builtins.iter(enumerate(leaves)) if leaf is not None and leaf[0] == "empty_return"
        )
        _container_returned_call_candidates_8616(
            container,
            leaves,
            candidates,
            candidate_keys,
        )
        _container_adjacent_candidates_8616(
            container,
            leaves,
            empty_return_indexes,
            candidates,
            candidate_keys,
        )
        if (
            not candidates
            and len(call_indexes) == 1
            and len(empty_return_indexes) == 1
            and call_indexes[0] < empty_return_indexes[0]
        ):
            non_adjacent = True
    _carrier_join_candidates_8616(
        assigned_calls,
        carrier_returns,
        candidates,
        candidate_keys,
    )
    return tuple(candidates), non_adjacent


@cython.ccall
def _dynamic_object_tuple_8616(value: object) -> tuple[object, ...]:
    """Narrow one third-party iterable boundary to an owned object tuple."""
    if isinstance(value, Iterable) and not isinstance(value, (str, bytes)):
        return tuple(value)
    return ()


@cython.ccall
def _terminal_call_path_stack_adjust_8616(insn: object) -> cython.bint:
    """Return whether an instruction is an exact caller stack cleanup."""
    operands = _dynamic_object_tuple_8616(_capstone_attr_8616(insn, "operands", ()))
    return (
        str(_capstone_attr_8616(insn, "mnemonic", "")).lower() == "add"
        and len(operands) == 2
        and _capstone_int_attr_8616(operands[0], "type", -1) == 1
        and _return_chain_reg_name_8616(insn, operands[0]) == "sp"
        and _capstone_int_attr_8616(operands[1], "type", -1) == 2
    )


def _terminal_call_path_frame_teardown_8616(insn: object) -> cython.bint:
    """Return whether an instruction preserves an AX-family call result."""
    mnemonic = str(_capstone_attr_8616(insn, "mnemonic", "")).lower()
    operands = _dynamic_object_tuple_8616(_capstone_attr_8616(insn, "operands", ()))
    if mnemonic in {"leave", "nop"}:
        return True
    if mnemonic == "pop" and len(operands) == 1 and _capstone_int_attr_8616(operands[0], "type", -1) == 1:
        return _return_chain_reg_name_8616(insn, operands[0]) not in {
            "ax",
            "al",
            "ah",
            "dx",
            "dl",
            "dh",
        }
    return (
        mnemonic == "mov"
        and len(operands) == 2
        and all(_capstone_int_attr_8616(operand, "type", -1) == 1 for operand in iter(operands))
        and _return_chain_reg_name_8616(insn, operands[0]) == "sp"
        and _return_chain_reg_name_8616(insn, operands[1]) == "bp"
    )


def _terminal_call_path_callbacks_8616(
    callbacks: TerminalCallResultReturnCallbacks8616,
) -> TerminalCallPathCallbacks8616:
    """Adapt the structuring callbacks to the native CFG proof."""
    return TerminalCallPathCallbacks8616(
        function_block_ranges=callbacks.function_block_ranges,
        load_block=callbacks.load_block,
        successor_addrs=callbacks.successor_addrs,
        branch_target_imm=callbacks.branch_target_imm,
    )


def _terminal_call_result_path_details_8616(
    call_ins_addr: cython.longlong,
    callbacks: TerminalCallResultReturnCallbacks8616,
) -> tuple[TerminalCallResultReturnStatus8616, TerminalCallPathResult8616]:
    """Prove one AX-preserving CFG path from an exact call instruction to return."""
    result = prove_terminal_call_path_8616(call_ins_addr, _terminal_call_path_callbacks_8616(callbacks))
    status = {
        TerminalCallPathStatus8616.PROVEN: TerminalCallResultReturnStatus8616.MATERIALIZED,
        TerminalCallPathStatus8616.CALL_BLOCK_MISSING_OR_AMBIGUOUS: (
            TerminalCallResultReturnStatus8616.CALL_BLOCK_MISSING_OR_AMBIGUOUS
        ),
        TerminalCallPathStatus8616.CALL_INSTRUCTION_MISSING_OR_AMBIGUOUS: (
            TerminalCallResultReturnStatus8616.CALL_INSTRUCTION_MISSING_OR_AMBIGUOUS
        ),
        TerminalCallPathStatus8616.CFG_PATH_AMBIGUOUS: TerminalCallResultReturnStatus8616.CFG_PATH_AMBIGUOUS,
        TerminalCallPathStatus8616.UNSAFE_POST_CALL_EFFECT: TerminalCallResultReturnStatus8616.UNSAFE_POST_CALL_EFFECT,
        TerminalCallPathStatus8616.RETURN_NOT_REACHED: TerminalCallResultReturnStatus8616.RETURN_NOT_REACHED,
    }[result.status]
    return status, result


@cython.ccall
def prove_terminal_call_result_path_8616(
    call_ins_addr: cython.longlong,
    callbacks: TerminalCallResultReturnCallbacks8616,
) -> tuple[TerminalCallResultReturnStatus8616, tuple[cython.longlong, ...]]:
    """Project the typed result and block path for the caller's terminal CALL."""
    status, result = _terminal_call_result_path_details_8616(call_ins_addr, callbacks)
    return status, result.path_block_addrs


@cython.ccall
def materialize_terminal_call_result_return_8616(
    root: object,
    codegen: object,
    *,
    caller_use: CallerReturnUseVerdict8616,
    callbacks: TerminalCallResultReturnCallbacks8616,
) -> TerminalCallResultReturnStats8616:
    """Replace one CFG-proven terminal call plus empty return with a returned call."""
    refusal: object
    candidates, non_adjacent = _terminal_call_return_candidates_8616(root, callbacks)
    if not candidates:
        capture = terminal_call_capture_site_8616(root)
        if capture is not None:
            candidates = (_TerminalCallReturnCandidate8616(
                capture.container, capture.return_container, capture.call, capture.index,
                capture.return_index, False, False, capture.terminal, capture,
            ),)
    raw_count = len(candidates) or int(non_adjacent)
    if not candidates:
        return TerminalCallResultReturnStats8616(
            status=(
                TerminalCallResultReturnStatus8616.NON_ADJACENT_CALL_RETURN
                if non_adjacent
                else TerminalCallResultReturnStatus8616.NO_CALL_RETURN_CANDIDATE
            ),
            raw_fact_count=raw_count,
            normalized_fact_count=0,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=int(non_adjacent),
        )
    if len(candidates) != 1:
        return TerminalCallResultReturnStats8616(
            status=TerminalCallResultReturnStatus8616.AMBIGUOUS_AST_CANDIDATE,
            raw_fact_count=len(candidates),
            normalized_fact_count=0,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=len(candidates),
        )

    candidate = candidates[0]
    call_tags = candidate.call.tags
    call_ins_addr = call_tags.get("ins_addr") if isinstance(call_tags, dict) else None
    if not isinstance(call_ins_addr, int):
        return TerminalCallResultReturnStats8616(
            status=TerminalCallResultReturnStatus8616.CALL_TAG_MISSING,
            raw_fact_count=1,
            normalized_fact_count=0,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=1,
        )
    refusal = _terminal_candidate_refusal_8616(candidate, caller_use, call_ins_addr, callbacks)
    if refusal is not None:
        return refusal

    path_status, path_result = _terminal_call_result_path_details_8616(call_ins_addr, callbacks)
    path = path_result.path_block_addrs
    if path_status is not TerminalCallResultReturnStatus8616.MATERIALIZED:
        return TerminalCallResultReturnStats8616(
            status=path_status,
            raw_fact_count=1,
            normalized_fact_count=1,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=1,
            call_ins_addr=call_ins_addr,
            path_block_addrs=path,
        )
    if candidate.already_materialized:
        return TerminalCallResultReturnStats8616(
            status=TerminalCallResultReturnStatus8616.ALREADY_MATERIALIZED,
            raw_fact_count=1,
            normalized_fact_count=1,
            classified_fact_count=1,
            materialized_count=1,
            failure_count=0,
            call_ins_addr=call_ins_addr,
            path_block_addrs=path,
        )

    if candidate.capture is None:
        _splice_terminal_call_return_8616(candidate, codegen)
    elif not (
        terminal_call_path_has_no_bypass_8616(path_result, _terminal_call_path_callbacks_8616(callbacks))
        and capture_terminal_call_result_8616(
            root, codegen, candidate.capture, path_result.call_target_addr, path_result.return_instruction_addr,
        )
    ):
        return TerminalCallResultReturnStats8616(
            status=TerminalCallResultReturnStatus8616.RETURN_NOT_REACHED,
            raw_fact_count=1, normalized_fact_count=1, classified_fact_count=0,
            materialized_count=0, failure_count=1, call_ins_addr=call_ins_addr,
            path_block_addrs=path,
        )
    return TerminalCallResultReturnStats8616(
        status=TerminalCallResultReturnStatus8616.MATERIALIZED,
        raw_fact_count=1,
        normalized_fact_count=1,
        classified_fact_count=1,
        materialized_count=1,
        failure_count=0,
        call_ins_addr=call_ins_addr,
        path_block_addrs=path,
    )


@cython.ccall
def _terminal_candidate_refusal_8616(
    candidate: _TerminalCallReturnCandidate8616,
    caller_use: CallerReturnUseVerdict8616,
    call_ins_addr: cython.longlong,
    callbacks: TerminalCallResultReturnCallbacks8616,
) -> TerminalCallResultReturnStats8616 | None:
    """Return a typed refusal when the sole candidate fails a proof gate."""
    call_result_contract = callbacks.call_result_contract(candidate.call)
    if call_result_contract is TerminalCallResultContract8616.VOID:
        return TerminalCallResultReturnStats8616(
            status=TerminalCallResultReturnStatus8616.CALLEE_RETURNS_VOID,
            raw_fact_count=1,
            normalized_fact_count=1,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=1,
            call_ins_addr=call_ins_addr,
        )
    if caller_use is CallerReturnUseVerdict8616.UNUSED:
        return TerminalCallResultReturnStats8616(
            status=TerminalCallResultReturnStatus8616.CALLER_USE_PROVEN_UNUSED,
            raw_fact_count=1,
            normalized_fact_count=1,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=0,
            call_ins_addr=call_ins_addr,
        )
    if call_result_contract is not TerminalCallResultContract8616.VALUE:
        return TerminalCallResultReturnStats8616(
            status=TerminalCallResultReturnStatus8616.CALLEE_RESULT_CONTRACT_UNKNOWN,
            raw_fact_count=1,
            normalized_fact_count=1,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=1,
            call_ins_addr=call_ins_addr,
        )
    if (
        caller_use is not CallerReturnUseVerdict8616.USED
        and not candidate.return_use_proven_locally
    ):
        return TerminalCallResultReturnStats8616(
            status=TerminalCallResultReturnStatus8616.CALLER_USE_NOT_PROVEN,
            raw_fact_count=1,
            normalized_fact_count=1,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=1,
            call_ins_addr=call_ins_addr,
        )
    return None


@cython.ccall
def _splice_terminal_call_return_8616(
    candidate: _TerminalCallReturnCandidate8616,
    codegen: object,
) -> None:
    """Replace the call→empty-return pair with a single returned call."""
    replacement = CReturn(
        candidate.call,
        tags=(
            candidate.return_statement.tags
            if candidate.return_statement is not None
            else None
        ),
        codegen=codegen,
    )
    assert candidate.call_statement_index is not None
    if candidate.call_container is candidate.return_container:
        statements: list[CStatement] = list(
            cast(Iterable[CStatement], candidate.call_container.statements or ())
        )
        statements[candidate.call_statement_index : candidate.return_index + 1] = [
            replacement
        ]
        candidate.call_container.statements = statements
        return
    call_statements: list[CStatement] = list(
        cast(Iterable[CStatement], candidate.call_container.statements or ())
    )
    del call_statements[candidate.call_statement_index]
    candidate.call_container.statements = call_statements
    return_statements: list[CStatement] = list(
        cast(Iterable[CStatement], candidate.return_container.statements or ())
    )
    return_statements[candidate.return_index] = replacement
    candidate.return_container.statements = return_statements


@cython.ccall
def _mov_effect_value_8616(
    effect: BranchTargetReturnEffect8616,
    callbacks: BranchTargetReturnScanCallbacks8616,
) -> object | None:
    """Materialize the value for one MOV-to-register effect kind."""
    if effect.kind is BranchTargetReturnEffectKind8616.MOV_REG_IMM:
        return callbacks.materialize_reg_imm(effect.imm or 0)
    if effect.kind is BranchTargetReturnEffectKind8616.MOV_REG_STACK:
        return callbacks.materialize_stack_load(int(effect.mem_disp or 0), int(effect.mem_size or 2))
    if effect.kind is BranchTargetReturnEffectKind8616.MOV_REG_DIRECT_GLOBAL:
        return callbacks.materialize_direct_global_load(int(effect.mem_disp or 0), int(effect.mem_size or 2))
    return None


@cython.ccall
def _ax_update_effect_8616(
    effect: BranchTargetReturnEffect8616,
    ax_value: object,
    callbacks: BranchTargetReturnScanCallbacks8616,
) -> object | None:
    """Apply one consumed AX-update effect to the tracked AX expression."""
    if ax_value is None or not effect.op:
        return None
    if effect.kind is BranchTargetReturnEffectKind8616.AX_ALU_IMM:
        return callbacks.materialize_ax_alu_imm(ax_value, effect.op, effect.imm or 0)
    if effect.kind is BranchTargetReturnEffectKind8616.AX_INCDEC:
        return callbacks.materialize_ax_incdec(ax_value, effect.op)
    return None


@cython.dataclasses.dataclass()
class BranchTargetReturnRegisterState8616:
    """Retain written return halves and killed incoming sources across CFG jumps."""

    ax_value: object | None = None
    dx_value: object | None = None
    clobbered_sources: object = field(default_factory=set)


@cython.ccall
def _preserve_write_registers_8616(insn: object) -> object:
    """Return registers written by an instruction already proven AX/DX-preserving.

    Epilogue steps that pass the return-register preservation check can still
    write other registers (``pop bx``, ``leave``, ``mov sp, bp``). Source
    registers copied later in the block must observe those writes, so callers
    refuse a copy whose source was clobbered after branch entry.
    """
    mnemonic = str(getattr(insn, "mnemonic", "")).lower()
    operands = tuple(getattr(insn, "operands", ()) or ())
    if mnemonic == "leave":
        return ("sp", "bp")
    if mnemonic == "pop":
        name = _return_chain_reg_name_8616(insn, operands[0]) if operands else ""
        return tuple((name, "sp")) if name else tuple(("sp",))
    if mnemonic == "mov" and operands:
        name = _return_chain_reg_name_8616(insn, operands[0])
        return tuple((name,)) if name else tuple(())
    return ()


@cython.ccall
def _branch_copy_source_8616(
    instruction_addr: cython.longlong,
    register: object,
    callbacks: BranchTargetReturnScanCallbacks8616,
    state: BranchTargetReturnRegisterState8616,
) -> object | None:
    """Resolve a tracked write or exact-instruction incoming source, never a high half."""
    if register == "ax" and state.ax_value is not None:
        return state.ax_value
    if register == "dx" and state.dx_value is not None:
        return state.dx_value
    if register in state.clobbered_sources or callbacks.materialize_reg_copy is None:
        return None
    return callbacks.materialize_reg_copy(instruction_addr, register)


@cython.ccall
def _apply_branch_return_move_8616(
    effect: BranchTargetReturnEffect8616,
    insn: object,
    callbacks: BranchTargetReturnScanCallbacks8616,
    state: BranchTargetReturnRegisterState8616,
) -> cython.bint:
    """Consume one fully materialized write to a return half."""
    value: object
    if effect.kind is BranchTargetReturnEffectKind8616.MOV_REG_REG:
        # Dynamic Capstone boundary: the proof sink is this exact native instruction.
        value = _branch_copy_source_8616(
            int(getattr(insn, "address", -1)), effect.src_reg or "", callbacks, state,
        )
    else:
        value = _mov_effect_value_8616(effect, callbacks)
    if value is None:
        return False
    if effect.dst_reg == "ax":
        state.ax_value = value
    elif effect.dst_reg == "dx":
        state.dx_value = value
    else:
        return False
    return True


@cython.ccall
def _record_preserved_source_clobbers_8616(
    insn: object, state: BranchTargetReturnRegisterState8616,
) -> None:
    """Kill every alias of an epilogue-written source for subsequent CFG blocks."""
    register: object
    for register in _preserve_write_registers_8616(insn):
        state.clobbered_sources.update(register_value_family_8616(register))


def scan_branch_target_return_block_8616(
    block: object,
    callbacks: BranchTargetReturnScanCallbacks8616,
    *,
    register_state: BranchTargetReturnRegisterState8616 | None = None,
) -> BranchTargetReturnBlockResult8616:
    """Consume effects with optional path state that survives transparent jumps."""
    next_ax: object
    terminal: object
    insn: object
    state = register_state if register_state is not None else BranchTargetReturnRegisterState8616()

    def _combined_return_expr() -> object | None:
        return callbacks.combine_return_expr(state.ax_value, state.dx_value)

    insns = tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ())
    for insn in insns:
        effect = branch_target_return_effect_8616(insn, callbacks.branch_target_imm)
        if _apply_branch_return_move_8616(effect, insn, callbacks, state):
            continue
        next_ax = _ax_update_effect_8616(effect, state.ax_value, callbacks)
        if next_ax is not None:
            state.ax_value = next_ax
            continue
        terminal = _terminal_effect_result_8616(effect, _combined_return_expr())
        if terminal is not None:
            return terminal
        # Unmodeled arithmetic and failed materialization cannot preserve the
        # previous AX/DX value merely because the scanner did not consume them.
        if not instruction_preserves_return_registers_8616(insn):
            return BranchTargetReturnBlockResult8616()
        _record_preserved_source_clobbers_8616(insn, state)
    return BranchTargetReturnBlockResult8616()


@cython.ccall
def _terminal_effect_result_8616(
    effect: BranchTargetReturnEffect8616,
    combined_expr: object | None,
) -> BranchTargetReturnBlockResult8616 | None:
    """Resolve a JUMP/RETURN/CONTROL_BOUNDARY effect to a terminal result."""
    if effect.kind is BranchTargetReturnEffectKind8616.JUMP:
        if effect.jump_target is None:
            return BranchTargetReturnBlockResult8616()
        return BranchTargetReturnBlockResult8616(
            expr=combined_expr, next_target=effect.jump_target,
        )
    if effect.kind is BranchTargetReturnEffectKind8616.RETURN:
        return BranchTargetReturnBlockResult8616(expr=combined_expr)
    if effect.kind is BranchTargetReturnEffectKind8616.CONTROL_BOUNDARY:
        return BranchTargetReturnBlockResult8616()
    return None


@cython.ccall
def _return_chain_reg_name_8616(insn: object, operand: object) -> object:
    """Return a lower-case capstone register name for structuring pattern checks."""
    reg: object
    reg_name: object
    # Dynamic third-party capstone boundary: register ids are decoded by capstone wrappers.
    reg = getattr(operand, "reg", None)
    # Dynamic third-party capstone boundary: register-name rendering is supplied by capstone.
    reg_name = getattr(insn, "reg_name", None)
    if not isinstance(reg, int) or not callable(reg_name):
        return ""
    return str(reg_name(reg)).lower()


@cython.ccall
def _mov_sp_bp_shape_8616(insn: object, operands: object) -> cython.bint:
    """Return whether one capstone instruction is ``mov sp, bp``."""
    return (
        len(operands) == 2
        and int(getattr(operands[0], "type", -1)) == 1
        and int(getattr(operands[1], "type", -1)) == 1
        and _return_chain_reg_name_8616(insn, operands[0]) == "sp"
        and _return_chain_reg_name_8616(insn, operands[1]) == "bp"
    )


@cython.ccall
def return_epilogue_block_8616(block: object) -> cython.bint:
    """Return whether a dynamic boundary: third-party Capstone block is only an epilogue."""
    insn: object
    saw_ret = False
    for insn in tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ()):
        mnemonic = str(getattr(insn, "mnemonic", "")).lower()
        operands = tuple(getattr(insn, "operands", ()) or ())
        if mnemonic in {"ret", "retf", "iret"}:
            saw_ret = True
            break
        if mnemonic in {"pop", "leave", "nop"}:
            continue
        if mnemonic == "mov" and _mov_sp_bp_shape_8616(insn, operands):
            continue
        return False
    return saw_ret


@cython.ccall
def terminal_value_block_addrs_8616(
    block_addrs: Iterable[cython.longlong],
    load_block: Callable[[int], object | None],
    branch_target_imm: Callable[[object], int | None],
) -> tuple[cython.longlong, ...]:
    """Return value-producing blocks from a dynamic boundary: third-party Capstone CFG blocks."""
    candidate_block: object
    epilogue_block: object
    target: object
    block_addr: object
    value_block_addrs: list[cython.longlong] = []
    for block_addr in block_addrs:
        try:
            candidate_block = load_block(int(block_addr))
        except Exception:
            continue
        if candidate_block is None:
            continue
        candidate_insns = tuple(getattr(getattr(candidate_block, "capstone", None), "insns", ()) or ())
        if not candidate_insns:
            continue
        last_insn = candidate_insns[-1]
        last_mnemonic = str(getattr(last_insn, "mnemonic", "")).lower()
        if last_mnemonic not in {"jmp", "ljmp"}:
            continue
        target = branch_target_imm(last_insn)
        if target is None:
            continue
        try:
            epilogue_block = load_block(int(target))
        except Exception:
            continue
        if epilogue_block is None or not return_epilogue_block_8616(epilogue_block):
            continue
        value_block_addrs.append(int(block_addr))
    return tuple(sorted(value_block_addrs))


@cython.dataclasses.dataclass
class _TerminalAxScan8616:
    """Mutable tallies for one terminal-block AX return scan."""

    load_block: Callable[[int], object | None]
    branch_target_imm: Callable[[object], int | None]
    callbacks: TerminalAxScanCallbacks8616
    terminal_block_count: cython.longlong
    raw_insns: cython.longlong = 0
    classified: cython.longlong = 0
    ret_count: cython.longlong = 0
    conditional_branches: cython.longlong = 0

    @cython.ccall
    def _tally_result(self, expr: object | None = None) -> TerminalAxScanResult8616:
        """Assemble the scan result with the current tallies."""
        return TerminalAxScanResult8616(
            expr=expr,
            raw_insns=self.raw_insns,
            classified=self.classified,
            terminal_value_block_count=self.terminal_block_count,
        )

    @cython.ccall
    def _jmp_result(self, insn: object, block_addr: cython.longlong) -> TerminalAxScanResult8616:
        """Resolve one unconditional-jump terminal through the epilogue gate."""
        target: object
        target = self.branch_target_imm(insn)
        if (
            target is None
            or self.conditional_branches
            or int(block_addr)
            not in terminal_value_block_addrs_8616(
                (int(block_addr),), self.load_block, self.branch_target_imm
            )
        ):
            return self._tally_result()
        return self._tally_result(expr=self.callbacks.combined_return_expr())

    @cython.ccall
    def _ret_result(self) -> TerminalAxScanResult8616:
        """Resolve one return instruction through the single-return gate."""
        self.ret_count += 1
        if self.ret_count > 1 or self.conditional_branches:
            return self._tally_result()
        return self._tally_result(expr=self.callbacks.combined_return_expr())

    @cython.ccall
    def _scan_insn(self, insn: object, block_addr: cython.longlong) -> TerminalAxScanResult8616 | None:
        """Consume one instruction; return a terminal result or None."""
        self.raw_insns += 1
        mnemonic = str(getattr(insn, "mnemonic", "")).lower()
        if mnemonic.startswith("j") and mnemonic not in {"jmp", "ljmp"}:
            self.conditional_branches += 1
            return None
        if mnemonic in {"jmp", "ljmp"}:
            return self._jmp_result(insn, block_addr)
        if mnemonic in {"ret", "retf", "iret"}:
            return self._ret_result()
        action = self.callbacks.process_instruction(
            insn, terminal_ax_return_effect_8616(insn)
        )
        if action.abort:
            return self._tally_result()
        if action.classified:
            self.classified += 1
        return None

    @cython.ccall
    def scan(self, ordered_block_addrs: object) -> TerminalAxScanResult8616:
        """Walk each terminal block's instructions in order."""
        block: object
        result: object
        block_addr: object
        insn: object
        for block_addr in ordered_block_addrs:
            try:
                block = self.load_block(int(block_addr))
            except Exception:
                return TerminalAxScanResult8616(
                    raw_insns=self.raw_insns, classified=self.classified
                )
            if block is None:
                return TerminalAxScanResult8616(
                    raw_insns=self.raw_insns, classified=self.classified
                )
            for insn in tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ()):
                result = self._scan_insn(insn, block_addr)
                if result is not None:
                    return result
        return self._tally_result()


def linear_terminal_ax_return_scan_8616(
    block_addrs: Iterable[cython.longlong],
    load_block: Callable[[int], object | None],
    branch_target_imm: Callable[[object], int | None],
    callbacks: TerminalAxScanCallbacks8616,
) -> TerminalAxScanResult8616:
    """Scan terminal blocks through a dynamic boundary: third-party Capstone instructions."""
    ordered_block_addrs = tuple(sorted(int(addr) for addr in iter(block_addrs)))
    if not ordered_block_addrs:
        return TerminalAxScanResult8616()
    terminal_blocks = terminal_value_block_addrs_8616(ordered_block_addrs, load_block, branch_target_imm)
    terminal_block_count = len(terminal_blocks) or int(len(ordered_block_addrs) == 1)
    if len(terminal_blocks) > 1:
        return TerminalAxScanResult8616(
            terminal_value_block_count=terminal_block_count,
        )
    if terminal_blocks:
        ordered_block_addrs = terminal_blocks
    scan = _TerminalAxScan8616(
        load_block=load_block,
        branch_target_imm=branch_target_imm,
        callbacks=callbacks,
        terminal_block_count=terminal_block_count,
    )
    return scan.scan(ordered_block_addrs)


@cython.ccall
def last_ax_return_value_8616(
    project: object,
    codegen: object,
    callbacks: LastAxReturnValueCallbacks8616,
) -> int | None:
    """Return the last immediate AX value proven by codegen instructions."""
    insn: object
    value: int | None = None
    for insn in callbacks.function_insns(project, codegen):
        mnemonic = str(_capstone_attr_8616(insn, "mnemonic", "")).lower()
        operands = tuple(cast(Iterable[object], _capstone_attr_8616(insn, "operands", ()) or ()))
        if len(operands) != 2 or mnemonic != "mov":
            continue
        destination, source = operands
        if _capstone_int_attr_8616(destination, "type", -1) != 1 or _capstone_int_attr_8616(source, "type", -1) != 2:
            continue
        reg_name = _capstone_attr_8616(insn, "reg_name", None)
        if not callable(reg_name):
            continue
        try:
            destination_name = str(reg_name(_capstone_attr_8616(destination, "reg", None))).lower()
        except Exception:
            continue
        if destination_name != "ax":
            continue
        value = callbacks.signed_i16_immediate(_capstone_int_attr_8616(source, "imm", 0))
    return value


@cython.ccall
def _debug_cvar_slot_8616(expr: object) -> object:
    """Render C variable slot details from a dynamic boundary: angr codegen debug C AST."""
    if not isinstance(expr, CVariable):
        return type(expr).__name__
    variable = expr.variable
    return (
        f"CVariable(name={expr.name!r}, "
        f"var_name={getattr(variable, 'name', None)!r}, "
        f"offset={getattr(variable, 'offset', None)!r}, "
        f"size={getattr(variable, 'size', None)!r}, "
        f"id={id(expr):#x}, var_id={id(variable):#x})"
    )


@cython.ccall
def selector_condition_call_addrs_8616(
    pairs: Iterable[tuple[CExpression, ...]],
    iter_c_nodes_deep: Callable[[object], Iterable[object]],
) -> frozenset[cython.longlong]:
    """Return condition call addresses from dynamic angr codegen proof nodes."""
    cond_tags: object
    condition_call_addr: object
    ins_addr: object
    node: object
    pair: object
    addrs: set[cython.longlong] = set()
    for pair in pairs:
        cond = pair[0]
        cond_tags = getattr(cond, "tags", None)
        if isinstance(cond_tags, dict):
            condition_call_addr = cond_tags.get("condition_call_ins_addr")
            if isinstance(condition_call_addr, int):
                addrs.add(condition_call_addr)
        for node in (cond, ) + tuple(iter_c_nodes_deep(cond)):
            if not isinstance(node, CFunctionCall):
                continue
            tags = node.tags
            if not isinstance(tags, dict):
                continue
            ins_addr = tags.get("ins_addr")
            if isinstance(ins_addr, int):
                addrs.add(ins_addr)
            condition_call_addr = tags.get("condition_call_ins_addr")
            if isinstance(condition_call_addr, int):
                addrs.add(condition_call_addr)
    return frozenset(addrs)


@cython.ccall
def selector_condition_call_addrs_from_cfg_8616(
    project: object,
    codegen: object,
    callbacks: ReturnSelectorCallsiteProofCallbacks8616,
) -> frozenset[cython.longlong]:
    """Return pre-JCC callsites from a dynamic boundary: third-party Capstone CFG."""
    condition_call_addr: object
    decoded: object
    false_expr: object
    false_target: object
    true_expr: object
    true_target: object
    block_addr: object
    insn: object
    addrs: set[cython.longlong] = set()
    for block_addr, insn in callbacks.linear_jcc_block_starts(project, codegen):
        insn_addr = int(getattr(insn, "address", 0) or 0)
        true_target = callbacks.branch_target_imm(insn)
        false_target = callbacks.next_unconditional_target_after_jcc(project, int(block_addr), insn_addr)
        if true_target is None or false_target is None:
            continue
        true_expr = callbacks.branch_target_return_expr(project, codegen, true_target)
        false_expr = callbacks.branch_target_return_expr(project, codegen, false_target)
        if true_expr is None or false_expr is None:
            continue
        decoded = callbacks.translate_cmp_jcc_guard(project, codegen, int(block_addr), insn_addr)
        if decoded is None:
            continue
        condition_call_addr = callbacks.last_call_addr_before_jcc_in_function(project, codegen, insn_addr)
        if condition_call_addr is not None:
            addrs.add(condition_call_addr)
    return frozenset(addrs)


@cython.ccall
def last_call_addr_before_jcc_in_function_8616(insns: Iterable[object], jcc_addr: cython.longlong) -> int | None:
    """Return last callsite before a JCC from a dynamic boundary: third-party Capstone instructions."""
    insn: object
    last_call_addr: int | None = None
    for insn in insns:
        insn_addr = int(getattr(insn, "address", -1))
        if insn_addr >= int(jcc_addr):
            break
        mnemonic = str(getattr(insn, "mnemonic", "")).lower()
        if mnemonic.startswith("j"):
            last_call_addr = None
            continue
        if mnemonic in {"call", "lcall"}:
            last_call_addr = insn_addr
    return last_call_addr


@cython.ccall
def linear_jcc_block_starts_8616(insns: Iterable[object]) -> tuple[tuple[cython.longlong, object], ...]:
    """Return linear JCC block starts from a dynamic boundary: third-party Capstone instructions."""
    index: object
    insn: object
    pairs: list[tuple[cython.longlong, object]] = []
    terminators = {"jmp", "ljmp", "ret", "retf", "iret"}
    indexed_insns = tuple(insns)
    for index, insn in enumerate(indexed_insns):
        mnemonic = str(getattr(insn, "mnemonic", "")).lower()
        if not mnemonic.startswith("j") or mnemonic in {"jmp", "ljmp"}:
            continue
        block_start = int(getattr(insn, "address", 0) or 0)
        for prev_index in range(index - 1, -1, -1):
            prev = indexed_insns[prev_index]
            prev_mnemonic = str(getattr(prev, "mnemonic", "")).lower()
            if prev_mnemonic in terminators or prev_mnemonic.startswith("j") or prev_mnemonic in {"call", "lcall"}:
                break
            block_start = int(getattr(prev, "address", block_start) or block_start)
        pairs.append((block_start, insn))
    return tuple(pairs)


@cython.ccall
def is_conditional_branch_insn_8616(insn: object) -> cython.bint:
    """Return whether a dynamic boundary: third-party Capstone instruction is conditional."""
    mnemonic = str(getattr(insn, "mnemonic", "") or "").lower()
    if mnemonic in {"jmp", "ljmp"}:
        return False
    if mnemonic.startswith("j"):
        return True
    return mnemonic in {"loop", "loope", "loopne", "loopnz", "loopz"}


def conditional_branch_count_8616(insns: Iterable[object]) -> int | None:
    """Count conditional branch instructions when a linear instruction stream is available."""
    indexed_insns = tuple(insns)
    if not indexed_insns:
        return None
    return sum(1 for insn in iter(indexed_insns) if is_conditional_branch_insn_8616(insn))


@cython.ccall
def next_unconditional_target_after_jcc_8616(
    block: object,
    jcc_addr: cython.longlong,
    load_block: Callable[[int], object | None],
    branch_target_imm: Callable[[object], int | None],
) -> int | None:
    """Return following jump target from a dynamic boundary: third-party Capstone CFG blocks."""
    next_block: object
    idx: object
    insn: object
    insns = tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ())
    for idx, insn in enumerate(insns):
        if operator.ne(int(getattr(insn, "address", -1)), int(jcc_addr)):
            continue
        if idx + 1 >= len(insns):
            next_addr = int(jcc_addr) + int(getattr(insn, "size", 0) or 0)
            if next_addr <= int(jcc_addr):
                return None
            next_block = load_block(next_addr)
            if next_block is None:
                return None
            next_insns = tuple(getattr(getattr(next_block, "capstone", None), "insns", ()) or ())
            if not next_insns:
                return None
            next_insn = next_insns[0]
            if str(getattr(next_insn, "mnemonic", "")).lower() not in {"jmp", "ljmp"}:
                return None
            return branch_target_imm(next_insn)
        next_insn = insns[idx + 1]
        if str(getattr(next_insn, "mnemonic", "")).lower() not in {"jmp", "ljmp"}:
            return None
        return branch_target_imm(next_insn)
    return None


@cython.ccall
def first_conditional_jcc_8616(block: object) -> object | None:
    """Return first conditional JCC from a dynamic boundary: third-party Capstone CFG block."""
    insn: object
    insns = tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ())
    for insn in insns:
        mnemonic = str(getattr(insn, "mnemonic", "")).lower()
        if mnemonic.startswith("j") and mnemonic not in {"jmp", "ljmp"}:
            return cast(object, insn)
    return None


@cython.ccall
def _jcc_chain_step_8616(
    block_addr: cython.longlong,
    load_block: Callable[[int], object | None],
    branch_target_imm: Callable[[object], int | None],
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None],
) -> object:
    """Return the true/false targets of the first JCC inside one block."""
    block: object
    false_target: object
    jcc: object
    true_target: object
    block = load_block(int(block_addr))
    if block is None:
        return None
    jcc = first_conditional_jcc_8616(block)
    if jcc is None:
        return None
    true_target = branch_target_imm(jcc)
    # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
    jcc_addr = int(getattr(jcc, "address", -1))
    false_target = next_unconditional_target_after_jcc(block, int(block_addr), jcc_addr)
    if true_target is None or false_target is None:
        return None
    return int(true_target), int(false_target)


@cython.ccall
def selector_targets_from_32bit_jcc_chain_8616(
    block_addr: cython.longlong,
    jcc_insn: object,
    load_block: Callable[[int], object | None],
    branch_target_imm: Callable[[object], int | None],
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None],
) -> object:
    """Return true/false targets proven by a three-JCC 32-bit selector chain."""
    false_target: object
    low_step: object
    mid_step: object
    start_block: object
    true_mid: object
    true_mid = branch_target_imm(jcc_insn)
    start_block = load_block(int(block_addr))
    if start_block is None:
        return None
    # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
    first_jcc_addr = int(getattr(jcc_insn, "address", -1))
    false_target = next_unconditional_target_after_jcc(start_block, int(block_addr), first_jcc_addr)
    if true_mid is None or false_target is None:
        return None
    mid_step = _jcc_chain_step_8616(
        int(true_mid), load_block, branch_target_imm, next_unconditional_target_after_jcc
    )
    if mid_step is None:
        return None
    low_addr, mid_false = mid_step
    low_step = _jcc_chain_step_8616(
        low_addr, load_block, branch_target_imm, next_unconditional_target_after_jcc
    )
    if low_step is None:
        return None
    low_true, low_false = low_step
    if operator.eq(int(mid_false), int(low_true)) and operator.eq(int(false_target), int(low_false)):
        return int(low_true), int(false_target)
    if operator.eq(int(mid_false), int(low_false)) and operator.eq(int(false_target), int(low_true)):
        return int(low_false), int(false_target)
    return None


@cython.ccall
def equality_return_target_from_32bit_jcc_chain_8616(
    block_addr: cython.longlong,
    jcc_insn: object,
    load_block: Callable[[int], object | None],
    branch_target_imm: Callable[[object], int | None],
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None],
) -> int | None:
    """Return equality target from a dynamic boundary: third-party Capstone JCC chain."""
    false_target: object
    jcc2: object
    mid_addr: object
    mid_block: object
    second_false: object
    start_block: object
    true_target: object
    if str(getattr(jcc_insn, "mnemonic", "")).lower() not in {"je", "jz"}:
        return None
    mid_addr = branch_target_imm(jcc_insn)
    start_block = load_block(int(block_addr))
    if start_block is None:
        return None
    # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
    first_jcc_addr = int(getattr(jcc_insn, "address", -1))
    false_target = next_unconditional_target_after_jcc(start_block, int(block_addr), first_jcc_addr)
    if mid_addr is None or false_target is None:
        return None
    mid_block = load_block(int(mid_addr))
    if mid_block is None:
        return None
    jcc2 = first_conditional_jcc_8616(mid_block)
    if jcc2 is None or str(getattr(jcc2, "mnemonic", "")).lower() not in {"je", "jz"}:
        return None
    true_target = branch_target_imm(jcc2)
    # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
    second_jcc_addr = int(getattr(jcc2, "address", -1))
    second_false = next_unconditional_target_after_jcc(mid_block, int(mid_addr), second_jcc_addr)
    if true_target is None or second_false is None:
        return None
    if operator.ne(int(false_target), int(second_false)):
        return None
    return int(true_target)


@cython.ccall
def inequality_target_from_32bit_jcc_chain_8616(
    block_addr: cython.longlong,
    jcc_insn: object,
    load_block: Callable[[int], object | None],
    branch_target_imm: Callable[[object], int | None],
    next_unconditional_target_after_jcc: Callable[[object, int, int], int | None],
) -> int | None:
    """Return inequality target from a dynamic boundary: third-party Capstone JCC chain."""
    false_target: object
    jcc2: object
    mid_addr: object
    mid_block: object
    start_block: object
    true_target: object
    if str(getattr(jcc_insn, "mnemonic", "")).lower() not in {"je", "jz"}:
        return None
    mid_addr = branch_target_imm(jcc_insn)
    start_block = load_block(int(block_addr))
    if start_block is None:
        return None
    # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
    first_jcc_addr = int(getattr(jcc_insn, "address", -1))
    false_target = next_unconditional_target_after_jcc(start_block, int(block_addr), first_jcc_addr)
    if mid_addr is None or false_target is None:
        return None
    mid_block = load_block(int(mid_addr))
    if mid_block is None:
        return None
    jcc2 = first_conditional_jcc_8616(mid_block)
    if jcc2 is None or str(getattr(jcc2, "mnemonic", "")).lower() not in {"jne", "jnz"}:
        return None
    true_target = branch_target_imm(jcc2)
    if true_target is None:
        return None
    if operator.ne(int(false_target), int(true_target)):
        return None
    return int(true_target)


@cython.ccall
def resolve_one_hop_jmp_target_8616(
    target: object,
    load_block: Callable[[int], object | None],
    branch_target_imm: Callable[[object], int | None],
) -> int | None:
    """Resolve one-hop target through a dynamic boundary: third-party Capstone jump stub."""
    block: object
    resolved: object
    if target is None:
        return None
    target_addr = int(target)
    try:
        block = load_block(target_addr)
    except Exception:
        return target_addr
    if block is None:
        return target_addr
    insns = tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ())
    if not insns:
        return target_addr
    first = insns[0]
    if str(getattr(first, "mnemonic", "")).lower() in {"jmp", "ljmp"}:
        resolved = branch_target_imm(first)
        if resolved is not None:
            return int(resolved)
    return target_addr


@cython.ccall
def branch_target_return_value_8616(
    target_addr: cython.longlong,
    load_block: Callable[[int], object | None],
    signed_i16_immediate: Callable[[int], cython.longlong],
) -> int | None:
    """Return CFG target AX value from a dynamic boundary: third-party Capstone block."""
    block: object
    insn: object
    try:
        block = load_block(int(target_addr))
    except Exception:
        return None
    if block is None:
        return None
    for insn in tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ()):
        mnemonic = str(getattr(insn, "mnemonic", "")).lower()
        operands = tuple(getattr(insn, "operands", ()) or ())
        if (
            mnemonic == "mov"
            and len(operands) == 2
            and int(getattr(operands[0], "type", -1)) == 1
            and str(insn.reg_name(operands[0].reg)).lower() == "ax"
            and int(getattr(operands[1], "type", -1)) == 2
        ):
            return signed_i16_immediate(int(getattr(operands[1], "imm", 0) or 0))
        if mnemonic in {"ret", "retf", "iret"} or mnemonic.startswith("j"):
            return None
    return None


@cython.ccall
def combine_dx_ax_return_expr_8616(
    ax_value: object,
    dx_value: object,
    codegen: object,
    stack_offset: Callable[[object], int | None],
    wide_stack_expr: Callable[[int, int], object | None],
) -> object | None:
    """Compose a proven DX:AX return without discarding either word."""
    wide: object
    if ax_value is None:
        return None
    if dx_value is None:
        return ax_value
    ax_offset = stack_offset(ax_value)
    dx_offset = stack_offset(dx_value)
    if isinstance(ax_offset, int) and isinstance(dx_offset, int) and operator.eq(dx_offset, ax_offset + 2):
        wide = wide_stack_expr(ax_offset, 4)
        if wide is not None:
            return wide
    if isinstance(ax_value, CConstant) and isinstance(dx_value, CConstant):
        low = int(ax_value.value or 0) & 0xFFFF
        high = int(dx_value.value or 0) & 0xFFFF
        value = (high << 16) | low
        if value & 0x80000000:
            value -= 0x100000000
        return cast(object, CConstant(value, SimTypeLong(True), codegen=codegen))
    long_type = SimTypeLong(False)
    low = CTypeCast(None, long_type, ax_value, codegen=codegen)
    high = CTypeCast(None, long_type, dx_value, codegen=codegen)
    shifted_high = CBinaryOp(
        "Shl",
        high,
        CConstant(16, SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )
    return cast(object, CBinaryOp("Or", shifted_high, low, codegen=codegen))


@cython.ccall
def terminal_ax_fallback_supports_widths_8616(return_widths: Iterable[int | None]) -> cython.bint:
    """Preserve the compatibility name for the Structuring value-width contract."""
    return bool(terminal_ax_value_supports_widths_8616(return_widths))


@cython.ccall
def branch_target_return_expr_8616(
    target_addr: cython.longlong,
    load_block: Callable[[int], object | None],
    scan_block: Callable[[object], BranchTargetReturnBlockResult8616],
    *,
    max_depth: cython.longlong = 4,
    _depth: cython.longlong = 0,
    _seen: object = None,
) -> object | None:
    """Follow CFG target jumps while a callback recovers per-block return expressions."""
    block: object
    if _depth > max_depth:
        return None
    if _seen is None:
        _seen = set()
    target = int(target_addr)
    if target in _seen:
        return None
    _seen.add(target)
    try:
        block = load_block(target)
    except Exception:
        return None
    if block is None:
        return None
    result = scan_block(block)
    if result.expr is not None:
        if result.next_target is not None and not return_path_preserves_return_registers_8616(
            result.next_target, load_block, max_depth=max_depth - _depth - 1,
        ):
            return None
        return result.expr
    if result.next_target is None:
        return None
    return branch_target_return_expr_8616(
        int(result.next_target),
        load_block,
        scan_block,
        max_depth=max_depth,
        _depth=_depth + 1,
        _seen=_seen,
    )


def ordered_32bit_selector_return_expr_pairs_from_cfg_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnSelector32BitPairCallbacks8616,
) -> object:
    """Return selector pairs from a dynamic boundary: third-party Capstone 32-bit chains."""
    block: object
    cond: object
    decoded: object
    false_expr: object
    targets: object
    true_expr: object
    block_addr: object
    insn: object
    pairs: list[tuple[CExpression, CExpression, CExpression]] = []
    for block_addr in sorted(int(addr) for addr in builtins.iter(callbacks.function_block_addrs(project, codegen))):
        block = callbacks.load_block(int(block_addr))
        if block is None:
            continue
        # Dynamic third-party capstone boundary: block instruction streams are optional.
        insns = tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ())
        for insn in insns:
            mnemonic = str(getattr(insn, "mnemonic", "")).lower()
            if not mnemonic.startswith("j") or mnemonic in {"jmp", "ljmp"}:
                continue
            targets = selector_targets_from_32bit_jcc_chain_8616(
                int(block_addr),
                insn,
                callbacks.load_block,
                callbacks.branch_target_imm,
                callbacks.next_unconditional_target_after_jcc,
            )
            if targets is None:
                continue
            # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
            insn_addr = int(getattr(insn, "address", -1))
            decoded = callbacks.translate_cmp_jcc_guard(project, codegen, int(block_addr), insn_addr)
            if decoded is None:
                continue
            cond = callbacks.decoded_condition_expr(project, codegen, decoded)
            if cond is None:
                continue
            true_expr = callbacks.branch_target_return_expr(project, codegen, targets[0])
            false_expr = callbacks.branch_target_return_expr(project, codegen, targets[1])
            if true_expr is None or false_expr is None:
                continue
            pairs.append((cond, true_expr, false_expr))
    return pairs


@cython.ccall
def ordered_conditional_return_expr_pairs_from_cfg_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnConditionalExprPairCallbacks8616,
) -> object:
    """Return CFG-proven conditional return expression pairs for ordinary JCCs."""
    cond: object
    condition_call_addr: object
    decoded: object
    false_expr: object
    false_target: object
    true_expr: object
    true_target: object
    block_addr: object
    insn: object
    pairs: list[tuple[CExpression, CExpression, CExpression]] = []
    for block_addr, insn in callbacks.linear_jcc_block_starts(project, codegen):
        true_target = callbacks.branch_target_imm(insn)
        # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
        insn_addr = int(getattr(insn, "address", -1))
        false_target = callbacks.next_unconditional_target_after_jcc(project, int(block_addr), insn_addr)
        if true_target is None or false_target is None:
            continue
        true_expr = callbacks.branch_target_return_expr(project, codegen, int(true_target))
        false_expr = callbacks.branch_target_return_expr(project, codegen, int(false_target))
        if true_expr is None or false_expr is None:
            continue
        decoded = callbacks.translate_cmp_jcc_guard(project, codegen, int(block_addr), insn_addr)
        if decoded is None:
            continue
        tags = {"ins_addr": insn_addr, "vex_block_addr": int(block_addr)}
        cond = callbacks.decoded_condition_expr(project, codegen, decoded, tags)
        if cond is None:
            continue
        condition_call_addr = callbacks.last_call_addr_before_jcc_in_function(project, codegen, insn_addr)
        if condition_call_addr is not None:
            # Dynamic angr/codegen C AST boundary: tags are optional metadata on expressions.
            current_tags = dict(getattr(cond, "tags", {}) or {})
            cond.tags = {**current_tags, "condition_call_ins_addr": int(condition_call_addr)}
        pairs.append((cond, true_expr, false_expr))
    return pairs


@cython.ccall
def ordered_conditional_void_tail_call_proofs_from_cfg_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnConditionalVoidTailCallCallbacks8616,
) -> object:
    """Return CFG-proven conditional void-tail-call guard proofs."""
    cond: object
    decoded: object
    false_expr: object
    false_target: object
    true_expr: object
    true_target: object
    block_addr: object
    insn: object
    proofs: list[tuple[CExpression, CExpression]] = []
    for block_addr, insn in callbacks.linear_jcc_block_starts(project, codegen):
        true_target = callbacks.branch_target_imm(insn)
        # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
        insn_addr = int(getattr(insn, "address", -1))
        false_target = callbacks.next_unconditional_target_after_jcc(project, int(block_addr), insn_addr)
        if true_target is None or false_target is None:
            continue
        true_expr = callbacks.branch_target_return_expr(project, codegen, int(true_target))
        false_expr = callbacks.branch_target_return_expr(project, codegen, int(false_target))
        if true_expr is None or false_expr is not None:
            continue
        decoded = callbacks.translate_cmp_jcc_guard(project, codegen, int(block_addr), insn_addr)
        if decoded is None:
            continue
        cond = callbacks.decoded_condition_expr(project, codegen, decoded)
        if cond is None:
            continue
        proofs.append((cond, true_expr))
    return proofs


@cython.ccall
def _jcc_chain_target_8616(
    block_addr: cython.longlong,
    insn: object,
    callbacks: Return32BitConditionalPairCallbacks8616,
) -> int | None:
    """Resolve one JCC to a return target via selector/equality/inequality chains."""
    target_pair: object
    target_pair = selector_targets_from_32bit_jcc_chain_8616(
        int(block_addr),
        insn,
        callbacks.load_block,
        callbacks.branch_target_imm,
        callbacks.next_unconditional_target_after_jcc,
    )
    if target_pair is not None:
        return target_pair[0]
    equality_target = equality_return_target_from_32bit_jcc_chain_8616(
        int(block_addr),
        insn,
        callbacks.load_block,
        callbacks.branch_target_imm,
        callbacks.next_unconditional_target_after_jcc,
    )
    if isinstance(equality_target, int):
        return equality_target
    return inequality_target_from_32bit_jcc_chain_8616(
        int(block_addr),
        insn,
        callbacks.load_block,
        callbacks.branch_target_imm,
        callbacks.next_unconditional_target_after_jcc,
    )


@cython.ccall
def _dedup_condition_pair_8616(
    cond: object,
    value: cython.longlong,
    seen_conditions: object,
    pairs: object,
    expr_fingerprint: Callable[[object, object], str],
    project: object,
) -> None:
    """Append one (condition, value) pair when its fingerprint is unseen."""
    fingerprint = expr_fingerprint(cond, project)
    if fingerprint in seen_conditions:
        return
    seen_conditions.add(fingerprint)
    pairs.append((cast(CExpression, cond), int(value)))


def ordered_32bit_conditional_return_pairs_from_cfg_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: Return32BitConditionalPairCallbacks8616,
) -> object:
    """Return condition/value pairs from a dynamic boundary: third-party Capstone chains."""
    block: object
    cond: object
    decoded: object
    target: object
    value: object
    block_addr: object
    insn: object
    pairs: list[tuple[CExpression, cython.longlong]] = []
    seen_conditions: set[str] = set()
    for block_addr in sorted(int(addr) for addr in builtins.iter(callbacks.function_block_addrs(project, codegen))):
        block = callbacks.load_block(int(block_addr))
        if block is None:
            continue
        # Dynamic third-party capstone boundary: block instruction streams are optional.
        insns = tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ())
        for insn in insns:
            mnemonic = str(getattr(insn, "mnemonic", "")).lower()
            if not mnemonic.startswith("j") or mnemonic in {"jmp", "ljmp"}:
                continue
            target = _jcc_chain_target_8616(int(block_addr), insn, callbacks)
            if target is None:
                continue
            value = callbacks.branch_target_return_value(project, int(target))
            if value is None:
                continue
            # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
            insn_addr = int(getattr(insn, "address", -1))
            decoded = callbacks.translate_cmp_jcc_guard(project, codegen, int(block_addr), insn_addr)
            if decoded is None:
                continue
            cond = callbacks.decoded_condition_expr(project, codegen, decoded)
            if cond is None:
                continue
            _dedup_condition_pair_8616(
                cond,
                int(value),
                seen_conditions,
                pairs,
                callbacks.expr_fingerprint,
                project,
            )
    return pairs


@cython.ccall
def _mask_update_target_8616(
    project: object,
    block_addr: cython.longlong,
    insn: object,
    slot_offset: cython.longlong,
    callbacks: MaskAccumulatorPairCallbacks8616,
) -> int | None:
    """Resolve one JCC to a mask-update target through all fallback ladders."""
    branch_target: object
    false_target: object
    target: object
    target_pair: object
    target_pair = callbacks.selector_targets_from_32bit_jcc_chain(int(block_addr), insn)
    target = (
        target_pair[0]
        if target_pair is not None
        else callbacks.equality_return_target_from_32bit_jcc_chain(int(block_addr), insn)
    )
    if target is None:
        target = callbacks.inequality_target_from_32bit_jcc_chain(int(block_addr), insn)
    if target is None:
        branch_target = callbacks.branch_target_imm(insn)
        if (
            branch_target is not None
            and callbacks.or_stack_update_imm(project, int(branch_target), int(slot_offset)) is not None
        ):
            target = int(branch_target)
    # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
    insn_addr = int(getattr(insn, "address", -1))
    if target is None:
        false_target = callbacks.next_unconditional_target_after_jcc(project, int(block_addr), insn_addr)
        if (
            false_target is not None
            and callbacks.or_stack_update_imm(project, int(false_target), int(slot_offset)) is not None
        ):
            target = int(false_target)
    return target


@cython.ccall
def ordered_32bit_mask_update_pairs_from_cfg_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    slot_offset: cython.longlong,
    callbacks: MaskAccumulatorPairCallbacks8616,
) -> object:
    """Return mask accumulator pairs from a dynamic boundary: third-party Capstone CFG."""
    cond: object
    decoded: object
    imm: object
    target: object
    block_addr: object
    insn: object
    pairs: list[tuple[CExpression, cython.longlong]] = []
    seen_conditions: set[str] = set()
    for block_addr, insn in callbacks.linear_jcc_block_starts(project, codegen):
        mnemonic = str(getattr(insn, "mnemonic", "")).lower()
        if not mnemonic.startswith("j") or mnemonic in {"jmp", "ljmp"}:
            continue
        target = _mask_update_target_8616(project, int(block_addr), insn, int(slot_offset), callbacks)
        # Dynamic third-party capstone boundary: instruction addresses are optional metadata.
        insn_addr = int(getattr(insn, "address", -1))
        if target is None:
            continue
        imm = callbacks.or_stack_update_imm(project, int(target), int(slot_offset))
        if imm is None:
            continue
        decoded = callbacks.translate_cmp_jcc_guard(project, codegen, int(block_addr), insn_addr)
        if decoded is None:
            continue
        cond = callbacks.decoded_condition_expr(project, codegen, decoded)
        if cond is None:
            continue
        _dedup_condition_pair_8616(
            cond,
            int(imm),
            seen_conditions,
            pairs,
            callbacks.expr_fingerprint,
            project,
        )
    return pairs


def materialize_cfg_mask_accumulator_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: MaskAccumulatorMaterializationCallbacks8616,
) -> cython.bint:
    """Materialize mask accumulator chain into a dynamic boundary: angr codegen C AST."""
    cfunc: object
    eq_cond: object
    mask_expr: object
    slot_offset: object
    cond: object
    imm: object
    cfunc = codegen.cfunc
    if cfunc is None:
        return False
    slot_offset = callbacks.first_stack_zero_init(project, codegen)
    if slot_offset is None:
        return False
    pairs = list(callbacks.ordered_mask_update_pairs(project, codegen, int(slot_offset)))
    imms = tuple(int(imm) for _cond, imm in iter(pairs))
    if imms == (1, 2, 4, 8, 16):
        eq_cond = next(
            (
                cond
                for cond, imm in iter(pairs)
                if int(imm) == 16 and isinstance(cond, CBinaryOp) and getattr(cond, "op", None) == "CmpEQ"
            ),
            None,
        )
        if eq_cond is not None:
            pairs.append((CBinaryOp("CmpNE", eq_cond.lhs, eq_cond.rhs, codegen=codegen), 32))
    if len(pairs) < 2:
        return False
    mask_expr = callbacks.stack_slot_expr(codegen, int(slot_offset), 2)
    if mask_expr is None:
        return False
    if mask_accumulator_has_unconsumed_effects_8616(cfunc.statements, mask_expr):
        return False
    statements: list[CStatement] = [
        CAssignment(mask_expr, CConstant(0, SimTypeShort(False), codegen=codegen), codegen=codegen)
    ]
    for cond, imm in pairs:
        rhs = CBinaryOp("Or", mask_expr, CConstant(int(imm), SimTypeShort(False), codegen=codegen), codegen=codegen)
        body = CStatements(statements=[CAssignment(mask_expr, rhs, codegen=codegen)], codegen=codegen)
        statements.append(CIfElse([(cond, body)], else_node=None, cstyle_ifs=True, codegen=codegen))
    statements.append(CReturn(mask_expr, codegen=codegen))
    cfunc.statements = CStatements(statements=statements, codegen=codegen)
    codegen._inertia_mask_accumulator_materialized_8616 = True
    codegen._inertia_mask_accumulator_condition_fingerprints_8616 = tuple(
        callbacks.expr_fingerprint(cond, project) for cond, _imm in iter(pairs)
    )
    codegen._inertia_mask_accumulator_return_fingerprint_8616 = callbacks.expr_fingerprint(mask_expr, project)
    codegen._inertia_mask_accumulator_update_immediates_8616 = tuple(int(imm) for _cond, imm in iter(pairs))
    return True


@cython.ccall
def selector_stack_expr_from_ax_load_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: SelectorStackExprCallbacks8616,
) -> CExpression | None:
    """Recover selector stack expression from a dynamic boundary: third-party Capstone instructions."""
    mem: object
    mem_base: object
    reg_name: object
    insn: object
    for insn in callbacks.linear_function_insns(project, codegen):
        # Dynamic third-party capstone boundary: instructions expose mnemonic/operands/reg_name.
        operands = tuple(getattr(insn, "operands", ()) or ())
        reg_name = getattr(insn, "reg_name", None)
        if not callable(reg_name):
            continue
        if (
            str(getattr(insn, "mnemonic", "")).lower() == "mov"
            and len(operands) == 2
            and int(getattr(operands[0], "type", -1)) == 1
            and _return_chain_reg_name_8616(insn, operands[0]) == "ax"
            and int(getattr(operands[1], "type", -1)) == 3
        ):
            mem = getattr(operands[1], "mem", None)
            mem_base = getattr(mem, "base", None)
            if mem is not None and isinstance(mem_base, int) and mem_base and str(reg_name(mem_base)).lower() == "bp":
                return callbacks.stack_slot_expr(
                    codegen,
                    int(mem.disp),
                    int(getattr(operands[1], "size", 0) or 2),
                    project,
                )
    return None


def _ax_decrement_chain_insn_8616(insn: object) -> cython.bint:
    """Return whether one instruction is an ``or ax,ax``/``dec ax`` chain step."""
    raw_operands: object
    mnemonic = str(getattr(insn, "mnemonic", "")).lower()
    raw_operands = getattr(insn, "operands", ())
    operands: object = tuple(raw_operands) if isinstance(raw_operands, (list, tuple)) else ()
    if mnemonic == "or" and len(operands) == 2:
        return all(
            int(getattr(op, "type", -1)) == 1 and _return_chain_reg_name_8616(insn, op) == "ax"
            for op in iter(operands)
        )
    if mnemonic == "dec" and len(operands) == 1:
        return (
            int(getattr(operands[0], "type", -1)) == 1
            and _return_chain_reg_name_8616(insn, operands[0]) == "ax"
        )
    return False


@cython.ccall
def _following_jcc_8616(
    insns: object,
    index_by_addr: object,
    insn: object,
    expected: object,
) -> object | None:
    """Return following JCC from a dynamic boundary: third-party Capstone instructions."""
    start: object
    start = index_by_addr.get(int(getattr(insn, "address", -1)))
    if start is None or start + 1 >= len(insns):
        return None
    jcc = insns[start + 1]
    mnemonic = str(getattr(jcc, "mnemonic", "")).lower()
    return jcc if mnemonic in expected else None


@cython.ccall
def _fallthrough_target_8616(
    insns: object,
    index_by_addr: object,
    jcc: object,
    project: object,
    next_linear_jmp_target: Callable[[tuple[object, ...], int], int | None],
    resolve_one_hop_jmp_target: Callable[[object, int | None], int | None],
) -> int | None:
    """Return fallthrough target from a dynamic boundary: third-party Capstone instructions."""
    jcc_idx: object
    if jcc is None:
        return None
    jcc_idx = index_by_addr.get(int(getattr(jcc, "address", -1)))
    if jcc_idx is None:
        return None
    return resolve_one_hop_jmp_target(project, next_linear_jmp_target(insns, jcc_idx))


@cython.ccall
def _sequential_switch_statements_8616(
    case_exprs: object,
    default_expr: object,
    selector: object,
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: SequentialDecrementSwitchCallbacks8616,
) -> object:
    """Build CmpEQ-guarded return statements for each sequential case."""
    expr: object
    case_value: object
    statements: list[CStatement] = []
    condition_fingerprints: list[str] = []
    for case_value, expr in enumerate(case_exprs):
        if expr is None:
            return None
        cond = CBinaryOp(
            "CmpEQ",
            callbacks.clone_c_value(selector),
            CConstant(int(case_value), SimTypeShort(False), codegen=codegen),
            codegen=codegen,
        )
        condition_fingerprints.append(callbacks.expr_fingerprint(cond, project))
        statements.append(
            CIfElse(
                [
                    (
                        cond,
                        CStatements(
                            statements=[CReturn(callbacks.clone_c_value(expr), codegen=codegen)],
                            codegen=codegen,
                        ),
                    )
                ],
                else_node=None,
                cstyle_ifs=True,
                codegen=codegen,
            )
        )
    statements.append(CReturn(callbacks.clone_c_value(default_expr), codegen=codegen))
    return statements, condition_fingerprints


@cython.ccall
def _sequential_chain_insns_8616(insns: object) -> object:
    """Collect the ``or ax,ax``/``dec ax`` chain instructions in linear order."""
    reg_name: object
    insn: object
    chain: list[object] = []
    for insn in insns:
        # Dynamic third-party capstone boundary: instructions expose mnemonic/operands/reg_name/address.
        reg_name = getattr(insn, "reg_name", None)
        if not callable(reg_name):
            continue
        if _ax_decrement_chain_insn_8616(insn):
            chain.append(insn)
    return chain


def _sequential_switch_evidence_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    insns: object,
    callbacks: SequentialDecrementSwitchCallbacks8616,
) -> object:
    """Resolve the sequential chain's case/default return expressions."""
    default_expr: object
    default_target: object
    jcc: object
    last_jcc: object
    target: object
    chain = _sequential_chain_insns_8616(insns)
    if len(chain) < 2:
        return None
    index_by_addr = {int(getattr(insn, "address", -1)): idx for idx, insn in builtins.iter(enumerate(insns))}

    jccs = [_following_jcc_8616(insns, index_by_addr, insn, {"jne", "jnz"}) for insn in iter(chain)]
    if any(jcc is None for jcc in iter(jccs)):
        return None
    case_targets: list[cython.longlong] = []
    for jcc in jccs:
        target = _fallthrough_target_8616(
            insns,
            index_by_addr,
            jcc,
            project,
            callbacks.next_linear_jmp_target,
            callbacks.resolve_one_hop_jmp_target,
        )
        if target is None:
            return None
        case_targets.append(int(target))
    last_jcc = jccs[-1]
    if last_jcc is None:
        return None
    default_target = callbacks.resolve_one_hop_jmp_target(project, callbacks.branch_target_imm(last_jcc))
    if default_target is None:
        return None
    case_exprs = [callbacks.branch_target_return_expr(project, codegen, target) for target in iter(case_targets)]
    default_expr = callbacks.branch_target_return_expr(project, codegen, int(default_target))
    if default_expr is None or any(expr is None for expr in iter(case_exprs)):
        return None
    return case_exprs, default_expr


def materialize_sequential_decrement_switch_return_chain_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: SequentialDecrementSwitchCallbacks8616,
) -> cython.bint:
    """Materialize decrement/JNE chains from a dynamic boundary: third-party Capstone instructions."""
    built: object
    evidence: object
    selector: object
    selector = callbacks.selector_stack_expr(project, codegen)
    if selector is None:
        return False
    if callbacks.selector_function_has_unsafe_effects(project, codegen):
        return False
    insns = tuple(callbacks.linear_function_insns(project, codegen))
    evidence = _sequential_switch_evidence_8616(project, codegen, insns, callbacks)
    if evidence is None:
        return False
    case_exprs, default_expr = evidence

    built = _sequential_switch_statements_8616(
        case_exprs, default_expr, selector, project, codegen, callbacks
    )
    if built is None:
        return False
    statements, condition_fingerprints = built
    callbacks.set_cfunc_statements_root(codegen, CStatements(statements=statements, codegen=codegen))
    codegen._inertia_decrement_switch_return_materialized_8616 = True
    codegen._inertia_sequential_decrement_switch_return_materialized_8616 = True
    codegen._inertia_return_expr_chain_materialized_8616 = True
    codegen._inertia_return_selector_materialized_8616 = True
    codegen._inertia_return_chain_materialized_condition_fingerprints_8616 = tuple(condition_fingerprints)
    codegen._inertia_return_expr_chain_materialized_return_fingerprints_8616 = tuple(
        callbacks.expr_fingerprint(expr, project) for expr in iter(tuple(case_exprs) + (default_expr,))
    )
    codegen._inertia_return_selector_raw_stack_slot_aliases_8616 = callbacks.selector_raw_stack_aliases(
        project, selector
    )
    return True


def _complex_switch_targets_8616(
    project: object,
    chain: object,
    insns: object,
    index_by_addr: object,
    callbacks: ComplexDecrementSwitchCallbacks8616,
) -> object:
    """Resolve the four case targets and prove the shared default target."""
    jcc3: object
    target_case0: object
    target_case12: object
    target_case3: object
    target_default_1: object
    target_default_2: object
    jcc0 = _following_jcc_8616(insns, index_by_addr, chain[0], {"jne", "jnz"})
    jcc1 = _following_jcc_8616(insns, index_by_addr, chain[1], {"jge", "jnl"})
    jcc2 = _following_jcc_8616(insns, index_by_addr, chain[2], {"jg", "jnle"})
    jcc3 = _following_jcc_8616(insns, index_by_addr, chain[3], {"jne", "jnz"})
    if any(jcc is None for jcc in iter((jcc0, jcc1, jcc2, jcc3))):
        return None

    target_case0 = _fallthrough_target_8616(
        insns, index_by_addr, jcc0, project,
        callbacks.next_linear_jmp_target, callbacks.resolve_one_hop_jmp_target,
    )
    target_default_1 = _fallthrough_target_8616(
        insns, index_by_addr, jcc1, project,
        callbacks.next_linear_jmp_target, callbacks.resolve_one_hop_jmp_target,
    )
    target_case12 = _fallthrough_target_8616(
        insns, index_by_addr, jcc2, project,
        callbacks.next_linear_jmp_target, callbacks.resolve_one_hop_jmp_target,
    )
    target_case3 = _fallthrough_target_8616(
        insns, index_by_addr, jcc3, project,
        callbacks.next_linear_jmp_target, callbacks.resolve_one_hop_jmp_target,
    )
    if jcc3 is None:
        return None
    target_default_2 = callbacks.resolve_one_hop_jmp_target(project, callbacks.branch_target_imm(jcc3))
    if None in {target_case0, target_default_1, target_case12, target_case3, target_default_2}:
        return None
    if (
        target_case0 is None
        or target_default_1 is None
        or target_case12 is None
        or target_case3 is None
        or target_default_2 is None
    ):
        return None
    target_case0_int = int(target_case0)
    target_default_int = int(target_default_1)
    target_case12_int = int(target_case12)
    target_case3_int = int(target_case3)
    target_default_2_int = int(target_default_2)
    if target_default_int != target_default_2_int:
        return None
    return target_case0_int, target_default_int, target_case12_int, target_case3_int


@cython.ccall
def _selector_cmp_guard_8616(
    op: object,
    value: cython.longlong,
    selector: object,
    codegen: _ReturnChainCodegen8616,
    clone_c_value: Callable[[object], CExpression],
) -> CBinaryOp:
    """Build one selector comparison guard node."""
    return CBinaryOp(
        op,
        clone_c_value(selector),
        CConstant(int(value), SimTypeShort(False), codegen=codegen),
        codegen=codegen,
    )


def materialize_complex_decrement_switch_return_chain_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ComplexDecrementSwitchCallbacks8616,
) -> cython.bint:
    """Materialize four-guard switch chains from a dynamic boundary: third-party Capstone instructions."""
    expr_case0: object
    expr_case12: object
    expr_case3: object
    expr_default: object
    selector: object
    targets: object
    selector = callbacks.selector_stack_expr(project, codegen)
    if selector is None:
        return False
    if callbacks.selector_function_has_unsafe_effects(project, codegen):
        return False
    insns = tuple(callbacks.linear_function_insns(project, codegen))
    chain: list[object] = [
        insn for insn in iter(insns) if _ax_decrement_chain_insn_8616(insn)
    ]
    if len(chain) < 4:
        return False
    index_by_addr = {int(getattr(insn, "address", -1)): idx for idx, insn in builtins.iter(enumerate(insns))}

    targets = _complex_switch_targets_8616(project, chain, insns, index_by_addr, callbacks)
    if targets is None:
        return False
    target_case0_int, target_default_int, target_case12_int, target_case3_int = targets
    expr_case0 = callbacks.branch_target_return_expr(project, codegen, target_case0_int)
    expr_default = callbacks.branch_target_return_expr(project, codegen, target_default_int)
    expr_case12 = callbacks.branch_target_return_expr(project, codegen, target_case12_int)
    expr_case3 = callbacks.branch_target_return_expr(project, codegen, target_case3_int)
    if any(expr is None for expr in iter((expr_case0, expr_default, expr_case12, expr_case3))):
        return False
    if expr_case0 is None or expr_default is None or expr_case12 is None or expr_case3 is None:
        return False

    ordered: tuple[tuple[CExpression, CExpression], ...] = (
        (_selector_cmp_guard_8616("CmpEQ", 0, selector, codegen, callbacks.clone_c_value), expr_case0),
        (_selector_cmp_guard_8616("CmpLT", 1, selector, codegen, callbacks.clone_c_value), expr_default),
        (_selector_cmp_guard_8616("CmpLE", 2, selector, codegen, callbacks.clone_c_value), expr_case12),
        (_selector_cmp_guard_8616("CmpEQ", 3, selector, codegen, callbacks.clone_c_value), expr_case3),
    )
    statements: list[CStatement] = [
        CIfElse(
            [
                (
                    callbacks.clone_c_value(cond),
                    CStatements(
                        statements=[CReturn(callbacks.clone_c_value(expr), codegen=codegen)],
                        codegen=codegen,
                    ),
                )
            ],
            else_node=None,
            cstyle_ifs=True,
            codegen=codegen,
        )
        for cond, expr in iter(ordered)
    ]
    statements.append(CReturn(callbacks.clone_c_value(expr_default), codegen=codegen))
    callbacks.set_cfunc_statements_root(codegen, CStatements(statements=statements, codegen=codegen))
    codegen._inertia_decrement_switch_return_materialized_8616 = True
    codegen._inertia_return_expr_chain_materialized_8616 = True
    codegen._inertia_return_selector_materialized_8616 = True
    codegen._inertia_return_chain_materialized_condition_fingerprints_8616 = tuple(
        callbacks.expr_fingerprint(cond, project) for cond, _expr in iter(ordered)
    )
    codegen._inertia_return_expr_chain_materialized_return_fingerprints_8616 = (
        *tuple(callbacks.expr_fingerprint(expr, project) for _cond, expr in iter(ordered)),
        callbacks.expr_fingerprint(expr_default, project),
    )
    codegen._inertia_return_selector_raw_stack_slot_aliases_8616 = callbacks.selector_raw_stack_aliases(
        project, selector
    )
    return True


@cython.ccall
def selector_function_has_unsafe_effects_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: SelectorUnsafeEffectsCallbacks8616,
    *,
    allowed_call_addrs: object = frozenset(),
) -> cython.bint:
    """Return side-effect risk from a dynamic boundary: third-party Capstone instructions."""
    insn: object
    # Some instruction-only callers run before angr publishes a C function.
    try:
        root = codegen.cfunc.statements
    except AttributeError:
        root = None
    if selector_return_storage_write_obligations_8616(root):
        return True
    inventory = callbacks.function_inventory(project, codegen)
    if not inventory.complete:
        return True
    previous_insn: object | None = None
    seen_branch = False
    for insn in inventory.instructions:
        # Dynamic third-party capstone boundary: instructions expose mnemonic/operands/address/size.
        mnemonic = str(getattr(insn, "mnemonic", "")).lower()
        capstone_insn = _capstone_attr_8616(insn, "insn", insn)
        operands = _dynamic_object_tuple_8616(
            _capstone_attr_8616(capstone_insn, "operands", ())
        )
        if mnemonic in {"call", "lcall"}:
            if _unsafe_call_effect_8616(
                insn,
                previous_insn,
                seen_branch,
                allowed_call_addrs,
                project,
                callbacks,
            ):
                return True
            previous_insn = insn
            continue
        if mnemonic.startswith("j"):
            seen_branch = True
            previous_insn = insn
            continue
        if mnemonic in {"push", "pop", "ret", "retf", "iret", "leave"}:
            previous_insn = insn
            continue
        if _memory_write_effect_8616(mnemonic, operands):
            return True
        previous_insn = insn
    return False


@cython.ccall
def _memory_write_effect_8616(mnemonic: object, operands: object) -> cython.bint:
    """Return whether one non-call instruction writes memory."""
    if mnemonic.startswith(("stos", "movs")):
        return True
    return (
        mnemonic in _MEMORY_WRITE_MNEMONICS_8616
        and bool(operands)
        and int(getattr(operands[0], "type", -1)) == 3
    )


_MEMORY_WRITE_MNEMONICS_8616: frozenset[str] = frozenset(
    {
        "mov",
        "add",
        "sub",
        "adc",
        "sbb",
        "and",
        "or",
        "xor",
        "inc",
        "dec",
        "neg",
        "not",
        "xchg",
    }
)


@cython.ccall
def _unsafe_call_effect_8616(
    insn: object,
    previous_insn: object,
    seen_branch: cython.bint,
    allowed_call_addrs: object,
    project: object,
    callbacks: SelectorUnsafeEffectsCallbacks8616,
) -> cython.bint:
    """Return whether one call instruction is an unproven side effect."""
    target: object
    target = callbacks.direct_call_target(insn)
    if target is None:
        return True
    name, _callee = callbacks.callee_name_for_target(project, int(target))
    if callbacks.target_is_stack_probe_helper(project, int(target), name):
        return False
    previous_capstone_insn = (
        _capstone_attr_8616(previous_insn, "insn", previous_insn)
        if previous_insn is not None
        else None
    )
    prev_operands = _dynamic_object_tuple_8616(
        _capstone_attr_8616(previous_capstone_insn, "operands", ())
    )
    next_addr = int(getattr(insn, "address", 0) or 0) + int(getattr(insn, "size", 0) or 0)
    stack_probe_rel0 = (
        not seen_branch
        and operator.eq(int(target), next_addr)
        and str(getattr(previous_insn, "mnemonic", "")).lower() == "mov"
        and len(prev_operands) == 2
        and int(getattr(prev_operands[0], "type", -1)) == 1
        and _return_chain_reg_name_8616(previous_insn, prev_operands[0]) == "ax"
        and int(getattr(prev_operands[1], "type", -1)) == 2
    )
    if stack_probe_rel0:
        return False
    return int(getattr(insn, "address", -1)) not in allowed_call_addrs


@cython.ccall
def _selector_refuse_8616(
    codegen: _ReturnChainCodegen8616,
    project: object,
    repairing_stale_projection: cython.bint,
    reason: object,
    expr_fingerprint: Callable[[object, object], str],
) -> cython.bint:
    """Refuse initial discovery, but hard-fail a classified stale projection."""
    if repairing_stale_projection:
        require_selector_return_projection_8616(
            codegen,
            project,
            expr_fingerprint,
            context=f"selector-return-replay:{reason}",
        )
    return False


@cython.ccall
def _selector_pair_candidates_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnSelectorCallbacks8616,
    stats: object,
    debug: object,
    log: logging.Logger,
) -> tuple[list[tuple[CExpression, CExpression, CExpression]], str, str | None]:
    """Census ordered selector pairs and report the refusal reason, if any."""
    pairs = callbacks.ordered_32bit_selector_return_expr_pairs(project, codegen)
    pair_source = "32bit"
    if not pairs:
        pairs = callbacks.ordered_conditional_return_expr_pairs(project, codegen)
        pair_source = "jcc"
    stats["candidates"] += len(pairs)
    if debug:
        log.warning(
            "[cfg-selector-return] candidates=%d source=%s stats=%r",
            len(pairs), pair_source, stats,
        )
    if not pairs:
        return pairs, pair_source, "missing-pairs"
    if len(pairs) > 1:
        fingerprints = [
            callbacks.expr_fingerprint(cond, project) for cond, _true_expr, _false_expr in iter(pairs)
        ]
        if operator.ne(len(set(fingerprints)), len(fingerprints)):
            stats["refused"] += len(pairs)
            return pairs, pair_source, "duplicate-conditions"
    return pairs, pair_source, None


def _publish_selector_return_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnSelectorCallbacks8616,
    pairs: object,
    stats: object,
    debug: object,
    log: logging.Logger,
) -> cython.bint:
    """Splice the selector statements, publish fingerprints, and assert the projection."""
    statements, return_fingerprints = _selector_pair_statements_8616(
        pairs, project, codegen, callbacks, debug, log
    )
    callbacks.set_cfunc_statements_root(codegen, CStatements(statements=statements, codegen=codegen))
    stats["materialized"] += len(pairs)
    codegen._inertia_return_expr_chain_materialized_8616 = True
    codegen._inertia_return_selector_materialized_8616 = True
    codegen._inertia_return_chain_materialized_condition_fingerprints_8616 = tuple(
        callbacks.expr_fingerprint(cond, project) for cond, _true_expr, _false_expr in iter(pairs)
    )
    codegen._inertia_return_expr_chain_materialized_return_fingerprints_8616 = tuple(return_fingerprints)
    require_selector_return_projection_8616(
        codegen,
        project,
        callbacks.expr_fingerprint,
        context="selector-return-replay:cfg-pairs",
    )
    if debug:
        _debug_materialized_root_8616(log, codegen, project, callbacks.expr_fingerprint)
    return True


@cython.ccall
def materialize_cfg_selector_return_branches_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnSelectorCallbacks8616,
) -> cython.bint:
    """Materialize selector returns into a dynamic boundary: angr codegen C AST."""
    debug: object
    refusal: object
    ensure_return_chain_codegen_state_8616(codegen)
    projection_before = assess_selector_return_projection_8616(codegen, project, callbacks.expr_fingerprint)
    if projection_before.active and projection_before.accepted:
        return False
    repairing_stale_projection = projection_before.active

    debug = os.environ.get("INERTIA_DEBUG_RETURN_BRANCH")
    log = logging.getLogger(__name__)
    stats = _selector_return_stats_8616(codegen)
    multi_arm_obligations = multi_arm_wide_return_obligation_count_8616(
        codegen.cfunc.statements
    )
    if multi_arm_obligations:
        stats["candidates"] += multi_arm_obligations
        stats["refused"] += multi_arm_obligations
        if debug:
            log.warning(
                "[cfg-selector-return] refused existing multi-arm obligations=%d stats=%r",
                multi_arm_obligations,
                stats,
            )
        return _selector_refuse_8616(
            codegen, project, repairing_stale_projection, "multi-arm-obligation", callbacks.expr_fingerprint
        )
    write_obligations = selector_return_storage_write_obligations_8616(codegen.cfunc.statements)
    if write_obligations:
        stats["refused"] += len(write_obligations)
        log.debug("[cfg-selector-return] function=%#x refused unconsumed storage writes=%d",
                  codegen.cfunc.addr, len(write_obligations))
        return _selector_refuse_8616(
            codegen, project, repairing_stale_projection, "unconsumed-storage-writes",
            callbacks.expr_fingerprint,
        )
    if callbacks.materialize_decrement_switch_return_chain(project, codegen):
        stats["materialized"] += 1
        require_selector_return_projection_8616(
            codegen,
            project,
            callbacks.expr_fingerprint,
            context="selector-return-replay:decrement-switch",
        )
        return True
    pairs, _pair_source, refusal = _selector_pair_candidates_8616(
        project, codegen, callbacks, stats, debug, log
    )
    if refusal is not None:
        return _selector_refuse_8616(
            codegen, project, repairing_stale_projection, refusal, callbacks.expr_fingerprint
        )
    allowed_call_addrs = callbacks.selector_condition_call_addrs(
        pairs
    ) | callbacks.selector_condition_call_addrs_from_cfg(project, codegen)
    if callbacks.selector_function_has_unsafe_effects(project, codegen, allowed_call_addrs):
        stats["refused"] += 1
        if debug:
            _debug_unsafe_effects_8616(log, stats, allowed_call_addrs, pairs)
        return _selector_refuse_8616(
            codegen, project, repairing_stale_projection, "unsafe-effects", callbacks.expr_fingerprint
        )
    return _publish_selector_return_8616(project, codegen, callbacks, pairs, stats, debug, log)


@cython.ccall
def _selector_return_stats_8616(codegen: _ReturnChainCodegen8616) -> object:
    """Return the lazily initialized selector-return stats dict."""
    stats = codegen._inertia_cfg_selector_return_stats_8616
    if not isinstance(stats, dict):
        stats = {"candidates": 0, "materialized": 0, "refused": 0}
        codegen._inertia_cfg_selector_return_stats_8616 = stats
    return stats


def _debug_unsafe_effects_8616(
    log: logging.Logger,
    stats: object,
    allowed_call_addrs: object,
    pairs: object,
) -> None:
    """Emit the unsafe-effects refusal diagnostics."""
    log.warning(
        "[cfg-selector-return] refused unsafe-effects stats=%r allowed_call_addrs=%r pair_slots=%r",
        stats,
        tuple(sorted(allowed_call_addrs)),
        tuple(
            (_debug_cvar_slot_8616(cond.lhs), _debug_cvar_slot_8616(cond.rhs))
            for cond, _true_expr, _false_expr in iter(pairs)
            if isinstance(cond, CBinaryOp)
        ),
    )


@cython.ccall
def _selector_pair_statements_8616(
    pairs: object,
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnSelectorCallbacks8616,
    debug: object,
    log: logging.Logger,
) -> tuple[list[object], list[str]]:
    """Build the guarded return statements and collect return fingerprints."""
    cond: object
    false_expr: object
    true_expr: object
    statements: list[object] = []
    return_fingerprints: list[str] = []
    for cond, true_expr, false_expr in pairs:
        if debug:
            log.warning(
                "[cfg-selector-return] materialize pair cond_fp=%r lhs=%s rhs=%s true=%s false=%s",
                callbacks.expr_fingerprint(cond, project),
                _debug_cvar_slot_8616(getattr(cond, "lhs", None)),
                _debug_cvar_slot_8616(getattr(cond, "rhs", None)),
                _debug_cvar_slot_8616(true_expr),
                _debug_cvar_slot_8616(false_expr),
            )
        true_body = CStatements(
            statements=[CReturn(callbacks.clone_c_value_for_codegen_tree(true_expr), codegen=codegen)],
            codegen=codegen,
        )
        statements.append(
            CIfElse(
                [(callbacks.clone_c_value_for_codegen_tree(cond), true_body)],
                else_node=None,
                cstyle_ifs=True,
                codegen=codegen,
            )
        )
        return_fingerprints.append(callbacks.expr_fingerprint(true_expr, project))
    final_expr = pairs[-1][2]
    statements.append(CReturn(callbacks.clone_c_value_for_codegen_tree(final_expr), codegen=codegen))
    return_fingerprints.append(callbacks.expr_fingerprint(final_expr, project))
    return statements, return_fingerprints


@cython.ccall
def _debug_materialized_root_8616(
    log: logging.Logger,
    codegen: _ReturnChainCodegen8616,
    project: object,
    expr_fingerprint: Callable[[object, object], str],
) -> None:
    """Emit the materialized-root diagnostics for a selector return."""
    debug_root: object
    first_cond: object
    first_stmt: object
    debug_cfunc = codegen.cfunc
    debug_root = getattr(debug_cfunc, "statements", None)
    first_stmt = next(iter(getattr(debug_root, "statements", ()) or ()), None)
    first_cond = None
    if isinstance(first_stmt, CIfElse):
        cond_nodes = first_stmt.condition_and_nodes or ()
        if cond_nodes:
            first_cond = cond_nodes[0][0]
    log.warning(
        "[cfg-selector-return] materialized root cond_fp=%r lhs=%s rhs=%s returns=%r",
        expr_fingerprint(first_cond, project) if first_cond is not None else None,
        _debug_cvar_slot_8616(getattr(first_cond, "lhs", None)),
        _debug_cvar_slot_8616(getattr(first_cond, "rhs", None)),
        codegen._inertia_return_expr_chain_materialized_return_fingerprints_8616,
    )


@cython.ccall
def condition_branch_return_value_8616(
    project: object,
    cond: object,
    callbacks: ReturnChainProofCallbacks8616,
) -> int | None:
    """Return branch return constant from a dynamic boundary: third-party Capstone block."""
    target: object
    insn: object
    key = callbacks.condition_tags(cond)
    if not isinstance(key, tuple) or len(key) != 2:
        return None
    jcc_addr, block_addr = key
    if not isinstance(jcc_addr, int) or not isinstance(block_addr, int):
        return None
    try:
        block = project.factory.block(int(block_addr), opt_level=0)  # type: ignore[attr-defined]
    except Exception:
        return None
    for insn in tuple(getattr(getattr(block, "capstone", None), "insns", ()) or ()):
        if operator.ne(int(getattr(insn, "address", -1)), int(jcc_addr)):
            continue
        target = callbacks.branch_target_imm(insn)
        if target is None:
            return None
        return callbacks.branch_target_return_value(project, target)
    return None


@cython.ccall
def ordered_conditional_return_values_8616(
    project: object,
    codegen: object,
    callbacks: ReturnChainProofCallbacks8616,
) -> object:
    """Return CFG-proven JCC branch return constants in instruction order."""
    target: object
    value: object
    _block_addr: object
    insn: object
    values: list[cython.longlong] = []
    for _block_addr, insn in callbacks.linear_jcc_block_starts(project, codegen):
        target = callbacks.branch_target_imm(insn)
        if target is None:
            continue
        value = callbacks.branch_target_return_value(project, target)
        if value is not None:
            values.append(value)
    return values


@cython.ccall
def ordered_conditional_return_pairs_from_cfg_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnChainProofCallbacks8616,
) -> object:
    """Return condition/return pairs from a dynamic boundary: third-party Capstone JCC order."""
    condition_call_addr: object
    debug: object
    decoded: object
    expr: object
    target: object
    value: object
    block_addr: object
    insn: object
    pairs: list[tuple[CExpression, cython.longlong]] = []
    debug = os.environ.get("INERTIA_DEBUG_RETURN_BRANCH")
    log = logging.getLogger(__name__)
    jcc_count = 0
    return_target_count = 0
    decoded_count = 0
    selection_verdicts: list[str] = []
    structured_conditions = unique_tagged_conditions_8616(
        codegen.cfunc.statements,
        callbacks.iter_c_nodes_deep,
        callbacks.condition_tags,
    )
    for block_addr, insn in callbacks.linear_jcc_block_starts(project, codegen):
        jcc_count += 1
        target = callbacks.branch_target_imm(insn)
        if target is None:
            continue
        value = callbacks.branch_target_return_value(project, target)
        if value is None:
            continue
        return_target_count += 1
        insn_addr = int(getattr(insn, "address", 0) or 0)
        decoded = callbacks.translate_cmp_jcc_guard(project, codegen, int(block_addr), insn_addr)
        if decoded is None:
            continue
        decoded_count += 1
        condition_call_addr = callbacks.last_call_addr_before_jcc(project, codegen, insn_addr)
        expr = _selected_return_condition_8616(
            project,
            codegen,
            callbacks,
            structured_conditions,
            decoded,
            decoded_expr_tags={"ins_addr": insn_addr, "vex_block_addr": int(block_addr)},
            insn_addr=insn_addr,
            block_addr=int(block_addr),
            condition_call_addr=condition_call_addr,
            selection_verdicts=selection_verdicts,
        )
        if expr is None:
            continue
        if condition_call_addr is not None:
            expr.tags = {**dict(expr.tags or {}), "condition_call_ins_addr": int(condition_call_addr)}
        pairs.append((expr, int(value)))
    if debug:
        log.warning(
            "[cfg-return-chain] addr=%r jcc=%d return_targets=%d decoded=%d pairs=%d selections=%r",
            getattr(codegen.cfunc, "addr", None),
            jcc_count,
            return_target_count,
            decoded_count,
            len(pairs),
            tuple(selection_verdicts),
        )
    return pairs


@cython.ccall
def _selected_return_condition_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnChainProofCallbacks8616,
    structured_conditions: object,
    decoded: object,
    *,
    decoded_expr_tags: object,
    insn_addr: cython.longlong,
    block_addr: cython.longlong,
    condition_call_addr: object,
    selection_verdicts: object,
) -> CExpression | None:
    """Select the proven structured or decoded condition for one JCC."""
    decoded_expr: object
    expr: object
    decoded_expr = callbacks.decoded_condition_expr(project, codegen, decoded, decoded_expr_tags)
    expr = structured_conditions.get((insn_addr, int(block_addr)))
    if expr is not None and condition_call_addr is not None:
        call_addrs = selector_condition_call_addrs_8616(((expr,),), callbacks.iter_c_nodes_deep)
        if condition_call_addr not in call_addrs:
            expr = None
    if expr is None:
        return decoded_expr
    if decoded_expr is None:
        return expr
    branch_key = (insn_addr, int(block_addr))
    selection = select_cfg_return_condition_8616(
        codegen,
        expr,
        decoded_expr,
        same_branch_proven=(
            operator.eq(callbacks.condition_tags(expr), branch_key)
            and operator.eq(callbacks.condition_tags(decoded_expr), branch_key)
        ),
    )
    selection_verdicts.append(selection.verdict.value)
    return selection.condition


@cython.ccall
def single_if_return_8616(stmt: object) -> object:
    """Return condition and retval from a dynamic boundary: angr codegen C AST if-return."""
    cond_body: object
    if not isinstance(stmt, CIfElse):
        return None
    cond_nodes = stmt.condition_and_nodes or ()
    if len(cond_nodes) != 1:
        return None
    cond_body = next(iter(cond_nodes))
    if len(cond_body) != 2:
        return None
    cond, body = cond_body
    if isinstance(body, CStatements):
        body_statements = list(body.statements or ())
    elif isinstance(body, CReturn):
        body_statements = [body]
    else:
        return None
    if len(body_statements) != 1 or not isinstance(body_statements[0], CReturn):
        return None
    return cond, getattr(body_statements[0], "retval", None)


@cython.ccall
def const_return_value_8616(expr: object) -> int | None:
    """Return integer value from a dynamic boundary: angr codegen C constant."""
    if not isinstance(expr, CConstant):
        return None
    try:
        return int(expr.value)
    except Exception:
        return None


@cython.ccall
def is_empty_return_statement_8616(stmt: object) -> cython.bint:
    """Return whether a dynamic boundary: angr codegen C AST statement is empty return."""
    if isinstance(stmt, CReturn):
        return stmt.retval is None
    if isinstance(stmt, CStatements):
        nested = list(stmt.statements or ())
        return len(nested) == 1 and is_empty_return_statement_8616(nested[0])
    return False


def duplicate_empty_return_guard_prune_plan_8616(
    project: object,
    statements: Sequence[object],
    values: Sequence[cython.longlong],
    callbacks: ReturnChainFlattenCallbacks8616,
) -> DuplicateEmptyReturnGuardPrunePlan8616 | None:
    """Plan removal of a CFG-proven duplicate empty return guard before a return chain."""
    adjacent: object
    chain_index: object
    indexed_statements = tuple(statements)
    expected_values = tuple(int(value) for value in iter(values))
    if not expected_values or len(indexed_statements) <= len(expected_values):
        return None

    adjacent = _adjacent_duplicate_guard_8616(
        project, indexed_statements, expected_values, callbacks
    )
    if adjacent is not None:
        return adjacent

    chain_index = _return_chain_index_8616(indexed_statements, expected_values, callbacks)
    if chain_index is None or chain_index <= 0:
        return None

    previous_stmt = indexed_statements[chain_index - 1]
    if is_empty_return_statement_8616(previous_stmt):
        return DuplicateEmptyReturnGuardPrunePlan8616(
            index=chain_index - 1,
            reason=DuplicateEmptyReturnGuardPruneReason8616.EMPTY_PREFIX_BEFORE_CHAIN,
        )
    return _duplicate_prefix_plan_8616(
        project, indexed_statements, chain_index, callbacks
    )


@cython.ccall
def _adjacent_duplicate_guard_8616(
    project: object,
    indexed_statements: object,
    expected_values: object,
    callbacks: ReturnChainFlattenCallbacks8616,
) -> DuplicateEmptyReturnGuardPrunePlan8616 | None:
    """Find an adjacent identical-condition empty guard before a chain value."""
    following: object
    previous: object
    previous_retval: object
    for index in range(len(indexed_statements) - 1):
        previous = callbacks.single_if_return(indexed_statements[index])
        following = callbacks.single_if_return(indexed_statements[index + 1])
        if previous is None or following is None:
            continue
        previous_cond, previous_retval = previous
        following_cond, following_retval = following
        following_value = callbacks.const_return_value(following_retval)
        if previous_retval is not None or following_value not in expected_values:
            continue
        try:
            previous_fp = callbacks.expr_fingerprint(previous_cond, project)
            following_fp = callbacks.expr_fingerprint(following_cond, project)
        except Exception:
            continue
        if previous_fp != following_fp:
            continue
        return DuplicateEmptyReturnGuardPrunePlan8616(
            index=index,
            reason=DuplicateEmptyReturnGuardPruneReason8616.ADJACENT_DUPLICATE_EMPTY_GUARD,
            value=following_value,
        )
    return None


@cython.ccall
def _return_chain_index_8616(
    indexed_statements: object,
    expected_values: object,
    callbacks: ReturnChainFlattenCallbacks8616,
) -> int | None:
    """Locate the first consecutive if-return chain matching expected values."""
    item: object
    expected_value: object
    offset: object
    for index in range(len(indexed_statements) - len(expected_values) + 1):
        matched = True
        for offset, expected_value in enumerate(expected_values):
            item = callbacks.single_if_return(indexed_statements[index + offset])
            if item is None or operator.ne(callbacks.const_return_value(item[1]), expected_value):
                matched = False
                break
        if matched:
            return index
    return None


@cython.ccall
def _duplicate_prefix_plan_8616(
    project: object,
    indexed_statements: object,
    chain_index: cython.longlong,
    callbacks: ReturnChainFlattenCallbacks8616,
) -> DuplicateEmptyReturnGuardPrunePlan8616 | None:
    """Plan removal when the pre-chain statement duplicates the chain guard."""
    first: object
    previous: object
    previous_retval: object
    previous = callbacks.single_if_return(indexed_statements[chain_index - 1])
    first = callbacks.single_if_return(indexed_statements[chain_index])
    if previous is None or first is None:
        return None
    previous_cond, previous_retval = previous
    first_cond, _first_retval = first
    if previous_retval is not None:
        return None
    try:
        if operator.ne(callbacks.expr_fingerprint(previous_cond, project), callbacks.expr_fingerprint(first_cond, project)):
            return None
    except Exception:
        return None
    return DuplicateEmptyReturnGuardPrunePlan8616(
        index=chain_index - 1,
        reason=DuplicateEmptyReturnGuardPruneReason8616.DUPLICATE_PREFIX_BEFORE_CHAIN,
    )


def record_flattened_return_chain_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    cond_return_pairs: object,
    final_value: cython.longlong,
    callbacks: ReturnChainFlattenCallbacks8616,
) -> None:
    """Record the CFG return-chain evidence consumed by the flattened C AST."""
    codegen._inertia_return_chain_flattened_8616 = True
    codegen._inertia_return_chain_materialized_values_8616 = tuple(int(value) for _cond, value in iter(cond_return_pairs))
    codegen._inertia_return_chain_materialized_condition_fingerprints_8616 = tuple(
        callbacks.expr_fingerprint(cond, project) for cond, _value in iter(cond_return_pairs)
    )
    codegen._inertia_return_chain_final_value_8616 = int(final_value)


@cython.ccall
def root_matches_flattened_return_chain_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    cond_return_pairs: object,
    final_value: cython.longlong,
    callbacks: ReturnChainFlattenCallbacks8616,
) -> cython.bint:
    """Return true when a dynamic boundary: angr codegen C AST already matches CFG evidence."""
    existing: object
    root: object
    cond: object
    stmt: object
    value: object
    cfunc = codegen.cfunc
    root = getattr(cfunc, "statements", None)
    statements = list(getattr(root, "statements", ()) or ())
    if operator.ne(len(statements), len(cond_return_pairs) + 1):
        return False
    for stmt, (cond, value) in zip(statements[:-1], cond_return_pairs, strict=False):
        existing = callbacks.single_if_return(stmt)
        if existing is None:
            return False
        existing_cond, existing_retval = existing
        if operator.ne(callbacks.const_return_value(existing_retval), int(value)):
            return False
        try:
            if operator.ne(callbacks.expr_fingerprint(existing_cond, project), callbacks.expr_fingerprint(cond, project)):
                return False
        except Exception:
            return False
    return operator.eq(callbacks.const_return_value(getattr(statements[-1], "retval", None)), int(final_value))


def flatten_conditional_return_chain_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    cond_return_pairs: object,
    callbacks: ReturnChainFlattenCallbacks8616,
) -> cython.bint:
    """Flatten CFG-proven conditional returns, reporting changes only for real AST deltas."""
    cond: object
    final_value: object
    value: object
    if len(cond_return_pairs) < 2:
        return False
    final_value = callbacks.final_return_value(project, codegen)
    if final_value is None:
        return False
    if root_matches_flattened_return_chain_8616(project, codegen, cond_return_pairs, final_value, callbacks):
        record_flattened_return_chain_8616(project, codegen, cond_return_pairs, final_value, callbacks)
        return False
    statements: list[object] = []
    for cond, value in cond_return_pairs:
        if cond is None:
            return False
        body = CStatements(
            statements=[CReturn(CConstant(int(value), SimTypeShort(False), codegen=codegen), codegen=codegen)],
            codegen=codegen,
        )
        statements.append(CIfElse([(cast(CExpression, cond), body)], else_node=None, cstyle_ifs=True, codegen=codegen))
    statements.append(CReturn(CConstant(int(final_value), SimTypeShort(False), codegen=codegen), codegen=codegen))
    callbacks.set_cfunc_statements_root(codegen, CStatements(statements=statements, codegen=codegen))
    materialized_ifs = sum(
        1 for node in builtins.iter(callbacks.iter_c_nodes_deep(codegen.cfunc.statements)) if isinstance(node, CIfElse)
    )
    materialized_returns = sum(
        1 for node in builtins.iter(callbacks.iter_c_nodes_deep(codegen.cfunc.statements)) if isinstance(node, CReturn)
    )
    if os.environ.get("INERTIA_DEBUG_RETURN_BRANCH"):
        logging.getLogger(__name__).warning(
            "[empty-return-branch] flattened ifs=%d returns=%d expected_ifs=%d expected_returns=%d final=%r",
            materialized_ifs,
            materialized_returns,
            len(cond_return_pairs),
            len(cond_return_pairs) + 1,
            final_value,
        )
    if operator.ne(materialized_ifs, len(cond_return_pairs)) or operator.ne(materialized_returns, len(cond_return_pairs) + 1):
        return False
    record_flattened_return_chain_8616(project, codegen, cond_return_pairs, final_value, callbacks)
    return True


def node_contains_call_8616(node: object, callbacks: ReturnChainFlattenCallbacks8616) -> cython.bint:
    """Return whether a dynamic boundary: angr codegen C AST node contains a call."""
    return any(isinstance(child, CFunctionCall) for child in builtins.iter(callbacks.iter_c_nodes_deep(node)))


@cython.ccall
def calls_in_nodes_8616(
    nodes: Iterable[object], callbacks: ReturnChainFlattenCallbacks8616
) -> tuple[CFunctionCall, ...]:
    """Collect calls from a dynamic boundary: angr codegen C AST nodes."""
    child: object
    node: object
    calls: list[CFunctionCall] = []
    seen: set[cython.longlong] = set()
    for node in nodes:
        if isinstance(node, CFunctionCall):
            seen.add(id(node))
            calls.append(node)
        for child in callbacks.iter_c_nodes_deep(node):
            if id(child) in seen:
                continue
            if isinstance(child, CFunctionCall):
                seen.add(id(child))
                calls.append(child)
    return tuple(calls)


@cython.ccall
def materialize_void_tail_call_suffix_diamond_8616(
    *,
    stmt: CIfElse,
    statements: object,
    index: cython.longlong,
    cond: object,
    false_body: object,
    cond_keys: object,
    proofs: Iterable[tuple[frozenset[object], str]],
    codegen: object,
    callbacks: VoidTailCallSuffixDiamondCallbacks8616,
) -> VoidTailCallSuffixDiamondResult8616:
    """Materialize tail-call suffix from a dynamic boundary: angr codegen C AST statements."""
    prelude = _suffix_diamond_body_8616(stmt, statements, index, codegen, callbacks)
    if isinstance(prelude, VoidTailCallSuffixDiamondResult8616):
        return prelude
    suffix, suffix_from_else, true_body = prelude

    refusal = _suffix_diamond_match_refusal_8616(
        suffix,
        suffix_from_else,
        cond_keys,
        false_body,
        proofs,
        callbacks,
    )
    if isinstance(refusal, VoidTailCallSuffixDiamondResult8616):
        return refusal
    proven_true_fp = refusal

    _set_if_true_body_compat_8616(stmt, cond, true_body)
    stmt.else_node = false_body
    if not suffix_from_else:
        del statements[index + 1 :]
    return VoidTailCallSuffixDiamondResult8616(
        status=VoidTailCallSuffixDiamondStatus8616.MATERIALIZED,
        match_fingerprint=proven_true_fp,
        suffix_from_else=suffix_from_else,
    )


@cython.ccall
def _suffix_diamond_body_8616(
    stmt: CIfElse,
    statements: object,
    index: cython.longlong,
    codegen: object,
    callbacks: VoidTailCallSuffixDiamondCallbacks8616,
) -> object:
    """Resolve the suffix statements and build the new true body."""
    else_node: object
    suffix_from_else = False
    else_node = getattr(stmt, "else_node", None)
    if index + 1 >= len(statements):
        if else_node is not None and not callbacks.c_node_semantically_empty(else_node):
            suffix = [else_node]
            suffix_from_else = True
        else:
            return VoidTailCallSuffixDiamondResult8616(
                status=VoidTailCallSuffixDiamondStatus8616.NO_SUFFIX,
                suffix_from_else=suffix_from_else,
            )
    else:
        suffix = list(statements[index + 1 :])
    if not suffix:
        return VoidTailCallSuffixDiamondResult8616(
            status=VoidTailCallSuffixDiamondStatus8616.EMPTY_SUFFIX,
            suffix_from_else=suffix_from_else,
        )
    if suffix_from_else and len(suffix) == 1 and isinstance(suffix[0], CStatements):
        true_body = suffix[0]
    else:
        true_body = CStatements(statements=suffix, codegen=codegen)
    true_body_statements = list(getattr(true_body, "statements", ()) or ())
    if not true_body_statements:
        return VoidTailCallSuffixDiamondResult8616(
            status=VoidTailCallSuffixDiamondStatus8616.EMPTY_SUFFIX,
            suffix_from_else=suffix_from_else,
        )
    return suffix, suffix_from_else, true_body


def _suffix_diamond_match_refusal_8616(
    suffix: object,
    suffix_from_else: cython.bint,
    cond_keys: object,
    false_body: object,
    proofs: Iterable[tuple[frozenset[object], str]],
    callbacks: VoidTailCallSuffixDiamondCallbacks8616,
) -> object:
    """Return the proven true fingerprint or a typed refusal result."""
    suffix_stmt: object
    suffix_calls = callbacks.calls_in_nodes(suffix)
    exact_matches = [true_fp for proof_keys, true_fp in iter(proofs) if cond_keys & proof_keys]
    if len(set(exact_matches)) != 1:
        return VoidTailCallSuffixDiamondResult8616(
            status=VoidTailCallSuffixDiamondStatus8616.BRANCH_MATCH_MISSING_OR_AMBIGUOUS,
            match_count=len(set(exact_matches)),
            suffix_from_else=suffix_from_else,
        )
    proven_true_fp = exact_matches[0]
    false_fps = callbacks.node_component_fingerprints(false_body)
    suffix_fps: set[str] = set()
    for suffix_stmt in suffix:
        suffix_fps.update(callbacks.node_component_fingerprints(suffix_stmt))
    if proven_true_fp in false_fps:
        return VoidTailCallSuffixDiamondResult8616(
            status=VoidTailCallSuffixDiamondStatus8616.FALSE_ARM_MATCHES_TRUE,
            match_fingerprint=proven_true_fp,
            suffix_from_else=suffix_from_else,
        )
    if proven_true_fp not in suffix_fps:
        return VoidTailCallSuffixDiamondResult8616(
            status=VoidTailCallSuffixDiamondStatus8616.SUFFIX_MISSING_TRUE,
            match_fingerprint=proven_true_fp,
            suffix_types=tuple(type(item).__name__ for item in iter(suffix)),
            suffix_from_else=suffix_from_else,
        )
    matching_suffix_calls = [
        call for call in iter(suffix_calls) if proven_true_fp in callbacks.call_argument_component_fingerprints(call)
    ]
    if len(matching_suffix_calls) > 1:
        return VoidTailCallSuffixDiamondResult8616(
            status=VoidTailCallSuffixDiamondStatus8616.AMBIGUOUS_SUFFIX_CALL,
            match_fingerprint=proven_true_fp,
            match_count=len(matching_suffix_calls),
            suffix_from_else=suffix_from_else,
        )
    return proven_true_fp


@cython.ccall
def materialize_void_tail_call_guard_8616(
    *,
    stmt: CIfElse,
    statements: object,
    index: cython.longlong,
    proof: VoidTailCallGuardProof8616,
    tail_from_else: cython.bint,
    tail_payload: object,
    codegen: object,
) -> VoidTailCallGuardResult8616:
    """Materialize a tail call under the CFG-proven true branch condition."""
    _call, payload_stmt = tail_payload
    if not tail_from_else and index + 1 >= len(statements):
        return VoidTailCallGuardResult8616(
            status=VoidTailCallGuardStatus8616.MISSING_FOLLOWING_TAIL,
            payload_type=type(payload_stmt).__name__,
        )
    new_body = (
        payload_stmt
        if isinstance(payload_stmt, CStatements)
        else CStatements(statements=[payload_stmt], codegen=codegen)
    )
    _set_if_true_body_compat_8616(stmt, proof.condition, new_body)
    stmt.else_node = None
    removed_following_tail = False
    if not tail_from_else:
        del statements[index + 1]
        removed_following_tail = True
    return VoidTailCallGuardResult8616(
        status=VoidTailCallGuardStatus8616.MATERIALIZED,
        payload_type=type(payload_stmt).__name__,
        removed_following_tail=removed_following_tail,
    )


def c_node_semantically_empty_8616(node: object, callbacks: ReturnChainFlattenCallbacks8616) -> cython.bint:
    """Return whether a dynamic boundary: angr codegen C AST subtree has semantics."""
    if node is None:
        return True
    if isinstance(node, CStatements):
        return all(c_node_semantically_empty_8616(stmt, callbacks) for stmt in iter(node.statements or ()))
    if isinstance(node, CIfElse):
        if node_contains_call_8616(getattr(node, "condition", None), callbacks):
            return False
        cond_nodes = node.condition_and_nodes or ()
        if any(node_contains_call_8616(cond, callbacks) for cond, _body in iter(cond_nodes)):
            return False
        bodies_empty = all(c_node_semantically_empty_8616(body, callbacks) for _cond, body in iter(cond_nodes))
        return bodies_empty and c_node_semantically_empty_8616(node.else_node, callbacks)
    return False


@cython.ccall
def surplus_empty_guard_condition_8616(
    stmt: object,
    callbacks: ReturnChainFlattenCallbacks8616,
) -> object:
    """Return surplus empty-if guard from a dynamic boundary: angr codegen C AST."""
    cond_body: object
    if not isinstance(stmt, CIfElse):
        return None
    if not c_node_semantically_empty_8616(stmt.else_node, callbacks):
        return None
    cond_nodes = stmt.condition_and_nodes or ()
    if len(cond_nodes) != 1:
        return None
    cond_body = next(iter(cond_nodes))
    if len(cond_body) != 2:
        return None
    cond, body = cond_body
    if node_contains_call_8616(cond, callbacks):
        return None
    if not is_empty_return_statement_8616(body):
        if c_node_semantically_empty_8616(body, callbacks):
            return cond, SurplusIfGuardKind8616.EMPTY_NOOP
        return None
    return cond, SurplusIfGuardKind8616.EMPTY_RETURN


def identical_assignment_arm_condition_8616(
    stmt: object,
    project: object,
    callbacks: ExpressionFingerprintCallbacks8616,
) -> object:
    """Return a condition and one preserved arm when both arms assign identically."""
    cond_body: object
    if not isinstance(stmt, CIfElse):
        return None
    cond_nodes = stmt.condition_and_nodes or ()
    if len(cond_nodes) != 1:
        return None
    cond_body = next(iter(cond_nodes))
    if len(cond_body) != 2:
        return None
    cond, body = cond_body
    if any(
        isinstance(node, CFunctionCall)
        for node in iter((cond, ) + tuple(callbacks.iter_c_nodes_deep(cond)))
    ):
        return None
    if not isinstance(body, CStatements) or not isinstance(stmt.else_node, CStatements):
        return None
    body_statements = tuple(body.statements or ())
    else_statements = tuple(stmt.else_node.statements or ())
    if not body_statements or operator.ne(len(body_statements), len(else_statements)):
        return None
    if not all(
        isinstance(body_assignment, CAssignment)
        and isinstance(else_assignment, CAssignment)
        for body_assignment, else_assignment in builtins.iter(zip(
            body_statements,
            else_statements,
            strict=True,
        ))
    ):
        return None
    body_assignments = body_statements
    else_assignments = else_statements
    try:
        body_fingerprint = tuple(
            (
                callbacks.expr_fingerprint(body_assignment.lhs, project),
                callbacks.expr_fingerprint(body_assignment.rhs, project),
            )
            for body_assignment in iter(body_assignments)
        )
        else_fingerprint = tuple(
            (
                callbacks.expr_fingerprint(else_assignment.lhs, project),
                callbacks.expr_fingerprint(else_assignment.rhs, project),
            )
            for else_assignment in iter(else_assignments)
        )
    except Exception:
        return None
    if body_fingerprint != else_fingerprint:
        return None
    return cond, body_assignments


def _arm_collapse_candidates_8616(
    root: object,
    project: object,
    expression_callbacks: ExpressionFingerprintCallbacks8616,
    branch_callbacks: ConditionBranchTagCallbacks8616,
) -> tuple[list[tuple[CStatements, cython.longlong, tuple[object, ...]]], cython.longlong]:
    """Census eligible identical-arm diamonds and branch-backed refusals."""
    candidate: object
    block: object
    index: object
    statement: object
    candidates: list[tuple[CStatements, cython.longlong, tuple[object, ...]]] = []
    branch_backed_refusals = 0
    seen_blocks: set[cython.longlong] = set()
    blocks = (
        node
        for node in iter((root, ) + tuple(expression_callbacks.iter_c_nodes_deep(root)))
        if isinstance(node, CStatements)
    )
    for block in blocks:
        if id(block) in seen_blocks:
            continue
        seen_blocks.add(id(block))
        for index, statement in enumerate(tuple(block.statements or ())):
            candidate = identical_assignment_arm_condition_8616(
                statement,
                project,
                expression_callbacks,
            )
            if candidate is None:
                continue
            condition, replacement = candidate
            if condition_has_jcc_evidence_8616(condition, branch_callbacks):
                branch_backed_refusals += 1
                continue
            candidates.append((block, index, replacement))
    return candidates, branch_backed_refusals


@cython.ccall
def _apply_arm_collapse_8616(
    candidates: object,
    surplus: cython.longlong,
) -> cython.longlong:
    """Splice the selected replacement arms into their statement blocks."""
    replacement_for_index: object
    block: object
    index: object
    replacement: object
    replacements: object
    statement: object
    selected = candidates[: min(surplus, len(candidates))]
    replacements_by_block: dict[cython.longlong, tuple[CStatements, dict[cython.longlong, tuple[object, ...]]]] = {}
    for block, index, replacement in selected:
        block_entry = replacements_by_block.setdefault(id(block), (block, {}))
        block_entry[1][index] = replacement
    materialized = 0
    for block, replacements in replacements_by_block.values():
        rebuilt: list[object] = []
        for index, statement in enumerate(tuple(block.statements or ())):
            replacement_for_index = replacements.get(index)
            if replacement_for_index is None:
                rebuilt.append(statement)
                continue
            rebuilt.extend(replacement_for_index)
            materialized += 1
        block.statements = rebuilt
    return materialized


def collapse_surplus_identical_assignment_arms_8616(
    root: object,
    project: object,
    *,
    branch_count: object,
    expression_callbacks: ExpressionFingerprintCallbacks8616,
    branch_callbacks: ConditionBranchTagCallbacks8616,
) -> IdenticalAssignmentArmCollapseStats8616:
    """Collapse non-branch-backed identical diamonds within the machine branch budget."""
    total_if_count = sum(
        1
        for node in iter((root, ) + tuple(expression_callbacks.iter_c_nodes_deep(root)))
        if isinstance(node, CIfElse)
    )
    if branch_count is None:
        return IdenticalAssignmentArmCollapseStats8616(
            IdenticalAssignmentArmCollapseStatus8616.NO_BRANCH_PROOF,
            total_if_count,
            total_if_count,
            0,
            0,
            0,
            None,
            total_if_count,
            0,
        )
    surplus = total_if_count - branch_count
    if surplus <= 0:
        return IdenticalAssignmentArmCollapseStats8616(
            IdenticalAssignmentArmCollapseStatus8616.WITHIN_BRANCH_BUDGET,
            total_if_count,
            total_if_count,
            0,
            0,
            0,
            branch_count,
            total_if_count,
            0,
        )

    candidates, branch_backed_refusals = _arm_collapse_candidates_8616(
        root, project, expression_callbacks, branch_callbacks
    )

    if not candidates:
        return IdenticalAssignmentArmCollapseStats8616(
            IdenticalAssignmentArmCollapseStatus8616.NO_ELIGIBLE_CANDIDATE,
            total_if_count,
            total_if_count,
            0,
            0,
            0,
            branch_count,
            total_if_count,
            branch_backed_refusals,
        )

    materialized = _apply_arm_collapse_8616(candidates, surplus)

    return IdenticalAssignmentArmCollapseStats8616(
        IdenticalAssignmentArmCollapseStatus8616.MATERIALIZED,
        total_if_count,
        total_if_count,
        len(candidates),
        materialized,
        int(bool(candidates) and materialized == 0),
        branch_count,
        total_if_count,
        branch_backed_refusals,
    )


@cython.ccall
def is_register_call_assignment_8616(stmt: object, callbacks: ReturnChainFlattenCallbacks8616) -> cython.bint:
    """Return whether a dynamic boundary: angr codegen C AST assigns call to register."""
    if not isinstance(stmt, CAssignment):
        return False
    lhs = stmt.lhs
    if not isinstance(lhs, CVariable) or not isinstance(getattr(lhs, "variable", None), SimRegisterVariable):
        return False
    return node_contains_call_8616(stmt.rhs, callbacks)


def _suffix_semantic_prefix_8616(
    statements: object,
    cond_return_pairs: object,
    callbacks: ReturnChainFlattenCallbacks8616,
    debug: object,
    log: logging.Logger,
) -> object:
    """Cut the setup-statement prefix that precedes the return suffix."""
    cut_index: object
    cut_index = next(
        (index for index, stmt in builtins.iter(enumerate(statements)) if isinstance(stmt, (CIfElse, CReturn, CGoto))),
        None,
    )
    if cut_index is None:
        if debug:
            log.warning("[cfg-return-chain] suffix appending after setup statements=%d", len(statements))
        cut_index = len(statements)
    prefix: list[object] = list(statements[:cut_index])
    if (
        prefix
        and is_register_call_assignment_8616(prefix[-1], callbacks)
        and node_contains_call_8616(cond_return_pairs[0][0], callbacks)
    ):
        prefix.pop()
    if not prefix:
        if debug:
            log.warning("[cfg-return-chain] suffix refused empty semantic prefix cut=%d", cut_index)
        return None
    return prefix


@cython.ccall
def _suffix_rebuilt_statements_8616(
    prefix: object,
    cond_return_pairs: object,
    final_value: cython.longlong,
    codegen: _ReturnChainCodegen8616,
) -> object:
    """Append the guarded return chain and the final return to the prefix."""
    cond: object
    value: object
    rebuilt: list[object] = list(prefix)
    for cond, value in cond_return_pairs:
        body = CStatements(
            statements=[CReturn(CConstant(int(value), SimTypeShort(False), codegen=codegen), codegen=codegen)],
            codegen=codegen,
        )
        rebuilt.append(CIfElse([(cast(CExpression, cond), body)], else_node=None, cstyle_ifs=True, codegen=codegen))
    rebuilt.append(CReturn(CConstant(int(final_value), SimTypeShort(False), codegen=codegen), codegen=codegen))
    return rebuilt


def materialize_cfg_conditional_return_suffix_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    cond_return_pairs: object,
    callbacks: ReturnChainFlattenCallbacks8616,
) -> cython.bint:
    """Rebuild return suffix from a dynamic boundary: angr codegen C AST statements."""
    debug: object
    final_value: object
    prefix: object
    statements_node: object
    debug = os.environ.get("INERTIA_DEBUG_RETURN_BRANCH")
    log = logging.getLogger(__name__)
    if len(cond_return_pairs) < 2:
        if debug:
            log.warning("[cfg-return-chain] suffix refused pair_count=%d", len(cond_return_pairs))
        return False
    final_value = callbacks.final_return_value(project, codegen)
    if final_value is None:
        if debug:
            log.warning("[cfg-return-chain] suffix refused missing final return")
        return False
    statements_node = getattr(codegen.cfunc, "statements", None)
    statements: list[object] = list(getattr(statements_node, "statements", ()) or ())
    if not statements:
        if debug:
            log.warning("[cfg-return-chain] suffix refused missing statements")
        return False
    prefix = _suffix_semantic_prefix_8616(statements, cond_return_pairs, callbacks, debug, log)
    if prefix is None:
        return False
    rebuilt = _suffix_rebuilt_statements_8616(prefix, cond_return_pairs, int(final_value), codegen)
    callbacks.set_cfunc_statements_root(codegen, CStatements(statements=rebuilt, codegen=codegen))
    codegen._inertia_return_chain_suffix_materialized_8616 = True
    codegen._inertia_return_chain_materialized_values_8616 = tuple(int(value) for _cond, value in iter(cond_return_pairs))
    codegen._inertia_return_chain_materialized_condition_fingerprints_8616 = tuple(
        callbacks.expr_fingerprint(cond, project) for cond, _value in iter(cond_return_pairs)
    )
    codegen._inertia_return_chain_final_value_8616 = int(final_value)
    return True


@cython.ccall
def _empty_if_body_is_empty_8616(body: object) -> cython.bint:
    """Return whether a dynamic boundary: angr codegen C AST branch body is empty."""
    if isinstance(body, CStatements):
        return not tuple(body.statements or ())
    return body is None


def _empty_if_body_is_cfg_return_setup_only_8616(
    body: object,
    callbacks: ReturnChainEmptyIfCallbacks8616,
) -> cython.bint:
    """Return whether a dynamic boundary: angr codegen C AST body is CFG setup only."""
    stmt: object
    if _empty_if_body_is_empty_8616(body):
        return True
    if not isinstance(body, CStatements):
        return False
    statements = tuple(cast(Iterable[object], body.statements or ()))
    if not statements:
        return True
    for stmt in statements:
        if not isinstance(stmt, CAssignment):
            return False
        nodes = (stmt, *callbacks.iter_c_nodes_deep(stmt))
        if any(isinstance(node, CFunctionCall) for node in iter(nodes)):
            return False
        if any(
            isinstance(node, (CIfElse, CReturn, CGoto, CBreak, CWhileLoop, CDoWhileLoop, CForLoop)) for node in iter(nodes)
        ):
            return False
    return True


@cython.ccall
def _set_if_true_body_compat_8616(node: CIfElse, cond: object, body: CStatements) -> None:
    """Update true-branch aliases on a dynamic boundary: angr codegen CIfElse compatibility objects."""
    condition_and_nodes: list[tuple[CExpression, CStatement | None]] = [
        (cast(CExpression, cond), cast(CStatement, body))
    ]
    node.condition_and_nodes = condition_and_nodes
    # Dynamic angr/codegen compatibility aliases used by older structured-codegen trees.
    if hasattr(node, "iftrue"):
        typing.cast(typing.Any, node).iftrue = body
    if hasattr(node, "true_node"):
        typing.cast(typing.Any, node).true_node = body


@cython.dataclasses.dataclass
class _EmptyIfReturnScan8616:
    """Stateful scan/materialization for empty-if return branches."""

    project: object
    codegen: _ReturnChainCodegen8616
    callbacks: ReturnChainEmptyIfCallbacks8616
    cfunc: _ReturnChainCFunction8616
    debug: object
    log: logging.Logger
    stats: object
    ordered_return_values: object
    ordered_cfg_return_pairs: object
    ordered_32bit_cfg_return_pairs: object
    allowed_call_addrs: object
    unsafe_effects: cython.bint
    changed: cython.bint = False
    ordered_index: cython.longlong = 0
    cond_return_pairs: object = field(default_factory=list)
    empty_if_nodes: object = field(default_factory=list)

    @cython.ccall
    def _return_stmt(self, value: cython.longlong) -> CReturn:
        """Build a typed short return statement for the dynamic codegen tree."""
        return CReturn(
            CConstant(int(value), SimTypeShort(False), codegen=self.codegen),
            codegen=self.codegen,
        )

    def _debug_scan(self) -> None:
        """Emit the node/conditional census diagnostics."""
        try:
            nodes = tuple(self.callbacks.iter_c_nodes_deep(getattr(self.cfunc, "statements", None)))
            if_nodes = tuple(node for node in iter(nodes) if isinstance(node, CIfElse))
            self.log.warning(
                "[empty-return-branch] scan nodes=%d ifs=%d root_type=%s",
                len(nodes),
                len(if_nodes),
                type(getattr(self.cfunc, "statements", None)).__name__,
            )
        except Exception:
            pass

    def _debug_nonempty_body(self, body: object, cond: object) -> None:
        """Emit the refused nonempty-body diagnostics for one candidate."""
        body_statements: object
        child: object
        body_statements = getattr(body, "statements", None)
        if isinstance(body_statements, CStatements):
            body_count = len(tuple(body_statements.statements or ()))
        elif isinstance(body_statements, (list, tuple)):
            body_count = len(body_statements)
        else:
            body_count = -1
        child_types: tuple[str, ...] = ()
        if isinstance(body_statements, CStatements):
            child_items = tuple(body_statements.statements or ())
            child_types = tuple(type(child).__name__ for child in iter(child_items))
        elif isinstance(body_statements, (list, tuple)):
            child_items = tuple(body_statements)
            child_types = tuple(type(child).__name__ for child in iter(child_items))
        else:
            child_items = ()
        assignment_fps = []
        for child in child_items:
            if isinstance(child, CAssignment):
                assignment_fps.append(
                    (
                        self.callbacks.expr_fingerprint(child.lhs, self.project),
                        self.callbacks.expr_fingerprint(child.rhs, self.project),
                    )
                )
        self.log.warning(
            "[empty-return-branch] refused nonempty body_type=%s body_count=%d "
            "child_types=%r assignment_fps=%r cond_key=%r",
            type(body).__name__,
            body_count,
            child_types,
            tuple(assignment_fps),
            self.callbacks.condition_tags(cond),
        )

    @cython.ccall
    def _resolved_value(self, cond: object) -> int | None:
        """Resolve the CFG-proven or ordered return value for one condition."""
        value: object
        value = self.callbacks.condition_branch_return_value(self.project, cond)
        if value is None and self.callbacks.condition_branch_is_non_branch(self.project, cond):
            self.stats["refused"] += 1
            if self.debug:
                self.log.warning(
                    "[empty-return-branch] refused non-jcc condition tag cond_key=%r",
                    self.callbacks.condition_tags(cond),
                )
            return None
        if value is None and self.ordered_index < len(self.ordered_return_values):
            value = self.ordered_return_values[self.ordered_index]
            self.ordered_index += 1
        return value

    @cython.ccall
    def _process_empty_if(self, node: CIfElse) -> None:
        """Census one empty-if node and materialize its return when proven."""
        cond_pairs = node.condition_and_nodes
        if not isinstance(cond_pairs, (list, tuple)) or not cond_pairs:
            if self.debug:
                self.log.warning(
                    "[empty-return-branch] refused no-cond-pairs type=%s cond_pairs_type=%s",
                    type(node).__name__,
                    type(cond_pairs).__name__,
                )
            return
        cond, body = cond_pairs[0]
        else_body = node.else_node
        cfg_return_setup_candidate = _empty_if_body_is_cfg_return_setup_only_8616(
            body, self.callbacks
        ) and _empty_if_body_is_cfg_return_setup_only_8616(else_body, self.callbacks)
        if not _empty_if_body_is_empty_8616(body):
            if self.debug:
                self._debug_nonempty_body(body, cond)
            if not cfg_return_setup_candidate:
                return
        self.empty_if_nodes.append(node)
        self.stats["candidates"] += 1
        if not _empty_if_body_is_empty_8616(body):
            return
        if self.unsafe_effects:
            self.stats["refused"] += 1
            if self.debug:
                self.log.warning(
                    "[empty-return-branch] refused unsafe function effects cond_key=%r",
                    self.callbacks.condition_tags(cond),
                )
            return
        self._materialize_candidate(node, cond, body)

    @cython.ccall
    def _materialize_candidate(self, node: CIfElse, cond: object, body: object) -> None:
        """Resolve the candidate's return value and splice its true body."""
        value: object
        value = self._resolved_value(cond)
        if self.debug:
            self.log.warning(
                "[empty-return-branch] candidate cond_key=%r value=%r body_type=%s",
                self.callbacks.condition_tags(cond),
                value,
                type(body).__name__,
            )
        if value is None:
            self.stats["refused"] += 1
            return
        self.cond_return_pairs.append((cast(CExpression, cond), value))
        new_body = CStatements(statements=[self._return_stmt(value)], codegen=self.codegen)
        _set_if_true_body_compat_8616(node, cond, new_body)
        self.stats["materialized"] += 1
        self.changed = True

    def _cfg_expr_rebuild(self) -> None:
        """Rebuild the single-candidate empty-if root from CFG expression pairs."""
        cond: object
        false_expr: object
        node: object
        true_expr: object
        total_if_nodes = sum(
            1
            for current in builtins.iter(self.callbacks.iter_c_nodes_deep(getattr(self.cfunc, "statements", None)))
            if isinstance(current, CIfElse)
        )
        if len(self.empty_if_nodes) != 1 or total_if_nodes != 1:
            self.stats["refused"] += len(self.empty_if_nodes)
            if self.debug:
                self.log.warning(
                    "[empty-return-branch] cfg expr rebuild refused: candidates=%d total_ifs=%d",
                    len(self.empty_if_nodes),
                    total_if_nodes,
                )
            return
        if self.callbacks.selector_function_has_unsafe_effects(
            self.project, self.codegen, self.allowed_call_addrs
        ):
            self.stats["refused"] += len(self.empty_if_nodes)
            if self.debug:
                self.log.warning("[empty-return-branch] cfg expr rebuild refused: unsafe function effects")
            return
        cfg_expr_pairs = self.callbacks.ordered_return_expr_pairs(self.project, self.codegen)
        if len(cfg_expr_pairs) < len(self.empty_if_nodes):
            self.stats["refused"] += len(self.empty_if_nodes)
            if self.debug:
                self.log.warning(
                    "[empty-return-branch] cfg expr rebuild refused: pairs=%d candidates=%d",
                    len(cfg_expr_pairs),
                    len(self.empty_if_nodes),
                )
            return
        rebuilt_statements: list[CIfElse] = []
        for node, (cond, true_expr, false_expr) in zip(self.empty_if_nodes, cfg_expr_pairs, strict=False):
            true_body = CStatements(statements=[CReturn(true_expr, codegen=self.codegen)], codegen=self.codegen)
            false_body = CStatements(statements=[CReturn(false_expr, codegen=self.codegen)], codegen=self.codegen)
            _set_if_true_body_compat_8616(node, cond, true_body)
            node.else_node = false_body
            rebuilt_statements.append(node)
        if rebuilt_statements:
            self.cfunc.statements = CStatements(statements=rebuilt_statements, codegen=self.codegen)
            self.codegen._inertia_return_expr_chain_materialized_8616 = True
            self.codegen._inertia_return_chain_materialized_condition_fingerprints_8616 = tuple(
                self.callbacks.expr_fingerprint(cond, self.project)
                for cond, _true_expr, _false_expr in iter(cfg_expr_pairs[: len(self.empty_if_nodes)])
            )
            self.codegen._inertia_return_expr_chain_materialized_return_fingerprints_8616 = tuple(
                self.callbacks.expr_fingerprint(expr, self.project)
                for _cond, true_expr, false_expr in iter(cfg_expr_pairs[: len(self.empty_if_nodes)])
                for expr in iter((true_expr, false_expr))
            )
            self.stats["materialized"] += len(rebuilt_statements)
            self.changed = True

    @cython.ccall
    def _flatten_pairs_phase(self) -> None:
        """Flatten the collected or CFG-decoded pairs when two or more exist."""
        if len(self.cond_return_pairs) < 2:
            return
        cfg_return_pairs = self.ordered_cfg_return_pairs
        flatten_pairs = self.cond_return_pairs
        if len(cfg_return_pairs) >= len(self.cond_return_pairs):
            flatten_pairs = cfg_return_pairs[: len(self.cond_return_pairs)]
            if self.debug:
                self.log.warning(
                    "[empty-return-branch] using cfg decoded return-chain pairs count=%d",
                    len(flatten_pairs),
                )
        self.changed = (
            self.callbacks.flatten_conditional_return_chain(self.project, self.codegen, flatten_pairs)
            or self.changed
        )
        self.cond_return_pairs = flatten_pairs

    @cython.ccall
    def _flatten_32bit_phase(self) -> None:
        """Flatten the 32-bit decoded pairs when no pairs were collected."""
        if self.cond_return_pairs:
            return
        cfg_return_pairs = self.ordered_32bit_cfg_return_pairs
        if len(cfg_return_pairs) < 2:
            return
        if self.unsafe_effects:
            self.stats["refused"] += len(cfg_return_pairs)
            if self.debug:
                self.log.warning(
                    "[cfg-return-chain] 32-bit flatten refused unsafe effects pairs=%d",
                    len(cfg_return_pairs),
                )
            return
        self.changed = (
            self.callbacks.flatten_conditional_return_chain(self.project, self.codegen, cfg_return_pairs)
            or self.changed
        )
        self.cond_return_pairs = cfg_return_pairs

    @cython.ccall
    def _flatten_full_phase(self) -> None:
        """Flatten the full decoded pairs when earlier phases produced nothing."""
        if self.cond_return_pairs:
            return
        cfg_return_pairs = self.ordered_cfg_return_pairs
        if len(cfg_return_pairs) < 2:
            return
        if self.callbacks.selector_function_has_unsafe_effects(
            self.project, self.codegen, self.allowed_call_addrs
        ):
            self.stats["refused"] += len(cfg_return_pairs)
            if self.debug:
                self.log.warning(
                    "[cfg-return-chain] full flatten refused unsafe effects pairs=%d",
                    len(cfg_return_pairs),
                )
            return
        self.changed = (
            self.callbacks.flatten_conditional_return_chain(self.project, self.codegen, cfg_return_pairs)
            or self.changed
        )
        self.cond_return_pairs = cfg_return_pairs

    @cython.ccall
    def _suffix_phase(self) -> None:
        """Materialize the conditional return suffix when no pairs exist."""
        if self.cond_return_pairs or self.codegen._inertia_return_chain_suffix_materialized_8616:
            return
        cfg_return_pairs = self.ordered_cfg_return_pairs
        if self.unsafe_effects and cfg_return_pairs:
            self.stats["refused"] += len(cfg_return_pairs)
            if self.debug:
                self.log.warning(
                    "[cfg-return-chain] suffix materialization refused unsafe effects pairs=%d",
                    len(cfg_return_pairs),
                )
            return
        if self.callbacks.materialize_conditional_return_suffix(
            self.project, self.codegen, cfg_return_pairs
        ):
            self.stats["materialized"] += len(cfg_return_pairs)
            self.changed = True
            self.cond_return_pairs = cfg_return_pairs

    def run(self) -> cython.bint:
        """Run the scan and the ordered flatten/suffix phases."""
        node: object
        if self.debug:
            self._debug_scan()
        for node in self.callbacks.iter_c_nodes_deep(getattr(self.cfunc, "statements", None)):
            if not isinstance(node, CIfElse):
                continue
            self._process_empty_if(node)
        if not self.cond_return_pairs and self.empty_if_nodes:
            self._cfg_expr_rebuild()
        self._flatten_pairs_phase()
        self._flatten_32bit_phase()
        self._flatten_full_phase()
        self._suffix_phase()
        self.changed = (
            self.callbacks.prune_duplicate_empty_return_guard(self.project, self.codegen)
            or self.changed
        )
        if self.cond_return_pairs:
            self.codegen._inertia_empty_return_branch_values_8616 = tuple(
                int(value) for _cond, value in iter(self.cond_return_pairs)
            )
        if self.debug:
            self.log.warning("[empty-return-branch] stats=%r changed=%s", self.stats, self.changed)
        return self.changed


def materialize_empty_if_return_branches_8616(
    project: object,
    codegen: _ReturnChainCodegen8616,
    callbacks: ReturnChainEmptyIfCallbacks8616,
) -> cython.bint:
    """Materialize return chains from a dynamic boundary: angr codegen empty-if C AST."""
    debug: object
    cfunc = codegen.cfunc
    debug = os.environ.get("INERTIA_DEBUG_RETURN_BRANCH")
    log = logging.getLogger(__name__)
    stats = codegen._inertia_empty_return_branch_stats_8616
    if not isinstance(stats, dict):
        stats = {"candidates": 0, "materialized": 0, "refused": 0}
        codegen._inertia_empty_return_branch_stats_8616 = stats
    multi_arm_obligations = multi_arm_wide_return_obligation_count_8616(
        cfunc.statements
    )
    if multi_arm_obligations:
        stats["candidates"] += multi_arm_obligations
        stats["refused"] += multi_arm_obligations
        if debug:
            log.warning(
                "[empty-return-branch] refused existing multi-arm obligations=%d stats=%r",
                multi_arm_obligations,
                stats,
            )
        return False
    ordered_return_values = callbacks.ordered_return_values(project, codegen)
    ordered_cfg_return_pairs = callbacks.ordered_return_pairs(project, codegen)
    ordered_32bit_cfg_return_pairs = callbacks.ordered_32bit_return_pairs(project, codegen)
    allowed_call_addrs = callbacks.condition_call_addrs(
        cond for cond, _value in iter(tuple(ordered_cfg_return_pairs) + tuple(ordered_32bit_cfg_return_pairs))
    )
    unsafe_effects = callbacks.selector_function_has_unsafe_effects(project, codegen, allowed_call_addrs)
    if unsafe_effects:
        codegen._inertia_empty_return_branch_refused_unsafe_effects_8616 = (
            int(codegen._inertia_empty_return_branch_refused_unsafe_effects_8616) + 1
        )
    scan = _EmptyIfReturnScan8616(
        project=project,
        codegen=codegen,
        callbacks=callbacks,
        cfunc=cfunc,
        debug=debug,
        log=log,
        stats=stats,
        ordered_return_values=ordered_return_values,
        ordered_cfg_return_pairs=ordered_cfg_return_pairs,
        ordered_32bit_cfg_return_pairs=ordered_32bit_cfg_return_pairs,
        allowed_call_addrs=allowed_call_addrs,
        unsafe_effects=unsafe_effects,
    )
    return scan.run()


class LabelTerminalReturnRefusal8616(Enum):
    """Typed refusal reasons for label/goto terminal-return materialization."""

    NONE = "none"
    MISSING_ROOT = "missing_root"
    NO_LABEL_ADDRESS = "no_label_address"
    RETURN_PROOF_MISSING = "return_proof_missing"
    LABEL_VALUES_DISAGREE = "label_values_disagree"
    LABEL_HAS_CONTINUATION = "label_has_continuation"
    BRANCH_IDENTITY_UNPROVEN = "branch_identity_unproven"
    BRANCH_EDGE_UNPROVEN = "branch_edge_unproven"
    TAIL_STILL_REFERENCED = "tail_still_referenced"
    TAIL_REACHABLE = "tail_reachable"
    UNRESOLVED_LABEL_ADDRESS = "unresolved_label_address"


@cython.dataclasses.dataclass
class LabelTerminalReturnStats8616:
    """Closed evidence counters for label/goto terminal-return materialization."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    label_return_count: cython.longlong = 0
    goto_return_count: cython.longlong = 0
    else_return_count: cython.longlong = 0
    dead_tail_removal_count: cython.longlong = 0
    dead_label_count: cython.longlong = 0
    refusals: dict = field(default_factory=dict)

    def refuse(self, reason: LabelTerminalReturnRefusal8616) -> None:
        """Record one typed refusal in the closed evidence loop."""
        self.failure_count += 1
        self.refusals[reason.value] = int(self.refusals.get(reason.value, 0)) + 1


@dataclasses.dataclass(frozen=True)
class LabelTerminalReturnResult8616:
    """Immutable outcome published on the codegen boundary after one pass."""

    raw_fact_count: cython.longlong = 0
    normalized_fact_count: cython.longlong = 0
    classified_fact_count: cython.longlong = 0
    materialized_count: cython.longlong = 0
    failure_count: cython.longlong = 0
    label_return_count: cython.longlong = 0
    goto_return_count: cython.longlong = 0
    else_return_count: cython.longlong = 0
    dead_tail_removal_count: cython.longlong = 0
    dead_label_count: cython.longlong = 0
    refusals: tuple = ()

    @property
    def changed(self) -> cython.bint:
        """Return whether any structured statement was materialized or removed."""
        return bool(
            self.materialized_count
            + self.dead_tail_removal_count
            + self.dead_label_count
        )


@dataclasses.dataclass(frozen=True)
class LabelTerminalReturnCallbacks8616:
    """Dynamic adapters for CFG/branch/label proof at angr codegen boundaries."""

    typed_conditions: Callable[[], Iterable[ConditionIR]]
    recover_return_expr: Callable[[object, object, int], object | None]
    expressions_equivalent: Callable[[object, object], cython.bint]
    iter_c_nodes_deep: Callable[[object], Iterable[object]]


@cython.ccall
def _label_terminal_condition_tags_walk_8616(node: object, seen: object) -> object:
    """Walk one condition tree for the exact (jcc_addr, block_addr) tag pair."""
    if node is None:
        return None
    marker = id(node)
    if marker in seen:
        return None
    seen.add(marker)
    tags = getattr(node, "tags", None)
    if isinstance(tags, dict):
        ins_addr = tags.get("ins_addr")
        block_addr = tags.get("vex_block_addr")
        if isinstance(ins_addr, int) and isinstance(block_addr, int):
            return (int(ins_addr), int(block_addr))
    for attr in ("lhs", "rhs", "expr", "operand", "condition", "cond"):
        found = _label_terminal_condition_tags_walk_8616(
            getattr(node, attr, None), seen,
        )
        if found is not None:
            return found
    return None


@cython.ccall
def _label_terminal_condition_tags_8616(condition: object) -> object:
    """Extract the exact (jcc_addr, block_addr) tag pair from one condition."""
    return _label_terminal_condition_tags_walk_8616(
        condition, set()
    )


@cython.ccall
def _label_terminal_peel_once_8616(node: object) -> tuple[object, cython.bint, cython.bint]:
    """Peel one polarity-transparent wrapper off a structured condition.

    Returns ``(next_node, flip, advanced)`` where ``flip`` toggles the
    accumulated inversion flag and ``advanced`` reports whether a wrapper
    was actually removed.  Unrecognized nodes return ``advanced=False`` so
    the caller stops instead of guessing.
    """
    if isinstance(node, CTypeCast):
        return node.expr, False, True
    if isinstance(node, CUnaryOp) and node.op == "Not":
        return node.operand, True, True
    if isinstance(node, CITE):
        true_value = node.iftrue.value if isinstance(node.iftrue, CConstant) else None
        false_value = node.iffalse.value if isinstance(node.iffalse, CConstant) else None
        if (true_value, false_value) == (0, 1):
            return node.cond, True, True
        if (true_value, false_value) == (1, 0):
            return node.cond, False, True
    return node, False, False


@cython.ccall
def _label_terminal_leaf_orientation_8616(node: object) -> bool | None:
    """Return base true-on-equal polarity of a peeled condition leaf."""
    if isinstance(node, CBinaryOp):
        if node.op == "CmpEQ":
            return True
        if node.op == "CmpNE":
            return False
        return None
    if isinstance(node, CFunctionCall):
        # A bare call test is a nonzero (inequality) check.
        return False
    return None


@cython.ccall
def _label_terminal_equal_orientation_8616(expression: object) -> bool | None:
    """Return whether the structured true arm corresponds to an equality edge.

    ``True`` means the structured condition is true exactly when the compared
    values are equal (a ``je``/``jz`` machine edge), ``False`` means true on
    inequality (``jne``/``jnz``), and ``None`` means the shape is not
    orientable and must be refused instead of guessed.
    """
    node = expression
    inverted = False
    while True:
        node, flip, advanced = _label_terminal_peel_once_8616(node)
        if not advanced:
            break
        inverted = inverted != flip
    base = _label_terminal_leaf_orientation_8616(node)
    if base is None:
        return None
    return base != inverted


@cython.ccall
def _label_terminal_ir_equality_sense_8616(op: object) -> bool | None:
    """Return whether a typed condition's true edge means equality, or refuse.

    Only equality-sense operators participate in this pass's polarity proof;
    asymmetric comparisons (``slt``/``ult``/...) stay unproven here.
    """
    if op in ("eq", "zero"):
        return True
    if op in ("ne", "nonzero"):
        return False
    return None


@cython.ccall
def _label_terminal_condition_fact_8616(
    condition: object,
    typed_conditions: Iterable[ConditionIR],
) -> ConditionIR | None:
    """Return the unique typed ConditionIR this structured condition names.

    ``typed_conditions`` is the codegen boundary's census payload; each
    element is narrowed to the owned ``ConditionIR`` contract before field
    access — non-``ConditionIR`` members cannot carry typed identity and
    are excluded rather than read dynamically.

    Exact ``(src_insn, block_addr)`` tag identity wins; a tag naming the
    comparison producer matches a unique ``producer_insn`` instead, mirroring
    ``_semantic_arm_stamp_fact_8616``.  Absent, stale, or ambiguous identity
    refuses — including multiple ``src_insn`` facts: a unique producer
    candidate must not evade that ambiguity.  When the structured tag also
    carries the provenance ``condition_producer_insn``, a conflicting
    producer on the matched fact rejects the pair.
    """
    key = _label_terminal_condition_tags_8616(condition)
    if not isinstance(key, tuple) or len(key) != 2:
        return None
    ins_addr, block_addr = key
    conditions = tuple(
        [fact for fact in builtins.iter(typed_conditions or ())
         if isinstance(fact, ConditionIR)]
    )
    fact: ConditionIR | None = None
    exact = [
        item
        for item in conditions
        if isinstance(item.src_insn, int)
        and int(item.src_insn) == int(ins_addr)
        and isinstance(item.block_addr, int)
        and int(item.block_addr) == int(block_addr)
    ]
    if len(exact) == 1:
        fact = exact[0]
    elif len(exact) > 1:
        return None
    else:
        # The tag's block namespace may differ from the census block_addr;
        # a unique instruction-address match is still exact typed identity.
        by_insn = [
            item
            for item in conditions
            if isinstance(item.src_insn, int)
            and int(item.src_insn) == int(ins_addr)
        ]
        if len(by_insn) == 1:
            fact = by_insn[0]
        elif len(by_insn) > 1:
            return None
        else:
            produced = [
                item
                for item in conditions
                if isinstance(item.producer_insn, int)
                and int(item.producer_insn) == int(ins_addr)
            ]
            if len(produced) != 1:
                return None
            fact = produced[0]
    tagged_producer = _label_terminal_tagged_producer_8616(condition)
    if (
        isinstance(tagged_producer, int)
        and isinstance(fact.producer_insn, int)
        and int(fact.producer_insn) != int(tagged_producer)
    ):
        return None
    return fact


@cython.ccall
def _label_terminal_tagged_producer_walk_8616(node: object, seen: object) -> object:
    """Walk one condition tree for the ``condition_producer_insn`` tag."""
    if node is None:
        return None
    marker = id(node)
    if marker in seen:
        return None
    seen.add(marker)
    tags = getattr(node, "tags", None)
    if isinstance(tags, dict):
        producer = tags.get("condition_producer_insn")
        if isinstance(producer, int):
            return int(producer)
    for attr in ("lhs", "rhs", "expr", "operand", "condition", "cond"):
        found = _label_terminal_tagged_producer_walk_8616(
            getattr(node, attr, None), seen,
        )
        if found is not None:
            return found
    return None


@cython.ccall
def _label_terminal_tagged_producer_8616(condition: object) -> object:
    """Return the ``condition_producer_insn`` provenance tag when present."""
    return _label_terminal_tagged_producer_walk_8616(condition, set())


@cython.ccall
def _label_terminal_arm_edge_target_8616(
    condition: object,
    arm_is_true: cython.bint,
    callbacks: LabelTerminalReturnCallbacks8616,
) -> int | None:
    """Return the machine CFG edge a structured arm represents or refuse.

    Branch identity and machine edge sense come from the authoritative typed
    ``ConditionIR`` census (``taken_target``/``fallthrough_target``), matched
    by exact instruction/block provenance tags — never from raw decode or
    expression shape alone.  Structured polarity is proved from the
    expression tree and must reconcile with the typed fact's equality sense.
    """
    conditions = callbacks.typed_conditions()
    fact = _label_terminal_condition_fact_8616(condition, conditions)
    if fact is None:
        logging.getLogger(__name__).debug(
            "[label-terminal-return] edge refused key=%r census=%d",
            _label_terminal_condition_tags_8616(condition),
            len(tuple(conditions or ())),
        )
        if os.environ.get("INERTIA_DEBUG_LABEL_TERMINAL_RETURNS") == "1":
            keys = sorted(
                [
                    (
                        int(item.src_insn),
                        item.block_addr if isinstance(item.block_addr, int) else -1,
                    )
                    for item in builtins.iter(conditions or ())
                    if isinstance(item, ConditionIR)
                    and isinstance(item.src_insn, int)
                ]
            )[:40]
            logging.getLogger(__name__).warning(
                "[label-terminal-return] edge refused key=%r census=%d keys=%r",
                _label_terminal_condition_tags_8616(condition),
                len(conditions or ()),
                keys,
            )
        return None
    taken = fact.taken_target
    fallthrough = fact.fallthrough_target
    if not isinstance(taken, int) or not isinstance(fallthrough, int):
        return None
    ir_equal = _label_terminal_ir_equality_sense_8616(fact.op)
    if ir_equal is None:
        return None
    structured_equal = _label_terminal_equal_orientation_8616(condition)
    if structured_equal is None:
        return None
    same_sense = bool(operator.eq(structured_equal, ir_equal))
    arm_is_taken = same_sense if arm_is_true else not same_sense
    return int(taken) if arm_is_taken else int(fallthrough)


@cython.ccall
def _label_terminal_stmt_always_terminal_8616(statement: object) -> cython.bint:
    """Return whether control can never reach the statement following this one."""
    if isinstance(statement, (CReturn, CGoto, CBreak, CContinue)):
        return True
    if isinstance(statement, CStatements):
        nested = tuple(statement.statements or ())
        return bool(nested) and bool(
            _label_terminal_stmt_always_terminal_8616(nested[-1])
        )
    if isinstance(statement, CIfElse):
        pairs = tuple(statement.condition_and_nodes or ())
        else_node = statement.else_node
        if not pairs or else_node is None:
            return False
        return all(
            [_label_terminal_stmt_always_terminal_8616(body) for _cond, body in iter(pairs)]
        ) and bool(_label_terminal_stmt_always_terminal_8616(else_node))
    return False


@cython.dataclasses.dataclass
class _LabelTerminalReturnScan8616:
    """Stateful pass materializing label/goto terminal returns in one C AST."""

    project: object
    codegen: object
    callbacks: LabelTerminalReturnCallbacks8616
    stats: LabelTerminalReturnStats8616 = field(
        default_factory=LabelTerminalReturnStats8616
    )
    _seen_ifs: set = field(default_factory=set)
    _label_addrs: dict[int, int] = field(default_factory=dict)
    _continuations: set[int] = field(default_factory=set)

    def _label_addr(self, label: CLabel) -> int | None:
        """Resolve one CLabel's machine address from tags or the codegen map."""
        return self._label_addrs.get(id(label))

    def _index_codegen_labels(self) -> None:
        """Read the optional angr address map before applying direct label tags."""
        cfunc = getattr(self.codegen, "cfunc", None)
        mapping = getattr(cfunc, "map_addr_to_label", None) if cfunc is not None else None
        if isinstance(mapping, dict):
            for key, label in iter(mapping.items()):
                if not isinstance(key, tuple) or not key:
                    continue
                addr = key[0]
                if not isinstance(addr, int):
                    continue
                self._label_addrs.setdefault(id(label), int(addr))

    def _index_label_addrs(self, root: object) -> None:
        """Bind labels before checking for already represented target bodies."""
        self._index_codegen_labels()
        sequences: dict[int, CStatements] = {}
        nested: set[int] = set()
        for node in self.callbacks.iter_c_nodes_deep(root):
            if isinstance(node, CStatements):
                sequences[id(node)] = node
                nested.update(id(child) for child in (node.statements or ()) if isinstance(child, CStatements))
            elif isinstance(node, CLabel):
                tags = node.tags
                if isinstance(tags, dict) and isinstance(tags.get("ins_addr"), int):
                    self._label_addrs[id(node)] = int(tags["ins_addr"])
        if not self._label_addrs:
            return
        for sequence_id, container in sequences.items():
            if sequence_id not in nested:
                self._index_continuations(container)

    def _index_continuations(self, container: CStatements) -> None:
        """Mark labels whose target is already represented in a statement sequence.

        Nested statement lists are transparent to fallthrough. A label at
        the end of a child can precede a live assignment in its next sibling.
        Replacing either that label or a jump to it would bypass the assignment
        and any common epilogue. Do not cross a branch or loop boundary.
        """
        pending: list[object] = [container]
        continued = False
        while pending:
            node = pending.pop()
            if isinstance(node, CStatements):
                pending.extend(node.statements or ())
            elif isinstance(node, CLabel):
                addr = self._label_addr(node)
                if continued and addr is not None:
                    self._continuations.add(addr)
            else:
                continued = not (isinstance(node, CReturn) and node.retval is None)

    def _recover(self, target_addr: object) -> object:
        """Recover one proven return expression for one exact CFG address."""
        if not isinstance(target_addr, int):
            return None
        expr = self.callbacks.recover_return_expr(
            self.project, self.codegen, int(target_addr)
        )
        return expr if isinstance(expr, CExpression) else None

    def _return_stmt(self, expr: object) -> CReturn:
        """Build one typed return statement on the dynamic codegen boundary."""
        return CReturn(expr, codegen=self.codegen)

    def _analyze_label_tail(
        self, container: CStatements
    ) -> tuple[int, cython.bint, object] | None:
        """Locate a trailing run of CLabels and any bare CReturn behind it.

        Returns ``(run_end, bare_return, labels)`` or ``None`` when the
        container does not end with a label run. ``run_end`` indexes either
        the bare ``CReturn`` to replace or the append position.
        """
        statements = getattr(container, "statements", None)
        if not isinstance(statements, list) or not statements:
            return None
        index = len(statements)
        bare_return = False
        tail = statements[index - 1]
        if isinstance(tail, CReturn) and not isinstance(tail.retval, CExpression):
            bare_return = True
            index -= 1
        run_end = index
        while index > 0 and isinstance(statements[index - 1], CLabel):
            index -= 1
        labels = statements[index:run_end]
        if not labels:
            return None
        return run_end, bare_return, labels

    def _prove_label_exprs(
        self, labels: object
    ) -> tuple[object, LabelTerminalReturnRefusal8616]:
        """Return ``(exprs, refusal)`` — proven return exprs per label or refusal.

        Every label in the run must independently prove a return expression
        and all proven expressions must be equivalent; otherwise the run is
        refused with the most specific reason.
        """
        exprs = []
        for label in labels:
            addr = self._label_addr(label)
            if addr is None:
                return None, LabelTerminalReturnRefusal8616.NO_LABEL_ADDRESS
            if addr in self._continuations:
                return None, LabelTerminalReturnRefusal8616.LABEL_HAS_CONTINUATION
            expr = self._recover(addr)
            if expr is None:
                return None, LabelTerminalReturnRefusal8616.RETURN_PROOF_MISSING
            exprs.append(expr)
        if len(exprs) > 1:
            first = exprs[0]
            if not all(
                self.callbacks.expressions_equivalent(first, other)
                for other in exprs[1:]
            ):
                return None, LabelTerminalReturnRefusal8616.LABEL_VALUES_DISAGREE
        return exprs, LabelTerminalReturnRefusal8616.NONE

    def _materialize_label_tail(self, container: CStatements) -> None:
        """Append one proven CReturn behind a trailing run of CLabels.

        Every trailing label must independently prove the same return
        expression; disagreement or missing proof refuses the whole run.
        """
        scan = self._analyze_label_tail(container)
        if scan is None:
            return
        run_end, bare_return, labels = scan
        statements = getattr(container, "statements", None)
        self.stats.raw_fact_count += 1
        exprs, refused = self._prove_label_exprs(labels)
        if refused is not LabelTerminalReturnRefusal8616.NONE:
            self.stats.refuse(refused)
            return
        self.stats.normalized_fact_count += 1
        self.stats.classified_fact_count += 1
        self.stats.materialized_count += 1
        self.stats.label_return_count += len(labels)
        expr = exprs[0]
        if bare_return:
            statements[run_end] = self._return_stmt(expr)
        else:
            statements.insert(run_end, self._return_stmt(expr))

    def _splice_goto_return(
        self,
        goto: CGoto,
        container: object,
        index: cython.longlong,
        parent_if: object,
        arm_is_true: object,
        expr: object,
    ) -> cython.bint:
        """Splice the proven CReturn where the CGoto stood."""
        replacement = self._return_stmt(expr)
        if isinstance(container, CStatements):
            container.statements[index] = replacement
            return True
        if parent_if is None or arm_is_true is None:
            return False
        if arm_is_true:
            pairs = tuple(parent_if.condition_and_nodes or ())
            if len(pairs) == 1 and pairs[0][1] is goto:
                _set_if_true_body_compat_8616(
                    parent_if,
                    pairs[0][0],
                    CStatements(statements=[replacement], codegen=self.codegen),
                )
                return True
            return False
        if parent_if.else_node is goto:
            parent_if.else_node = replacement
            return True
        return False

    def _materialize_goto(
        self,
        goto: CGoto,
        container: object,
        index: cython.longlong,
        parent_if: object,
        arm_is_true: object,
    ) -> None:
        """Replace one CGoto by a proven CReturn when evidence allows.

        Primary proof is the goto target's own terminal-return region. When the
        target region is ambiguous (a shared epilogue), a sole-statement arm
        can still resolve its exact machine edge through the enclosing JCC.
        """
        self.stats.raw_fact_count += 1
        if isinstance(goto.target, int) and goto.target in self._continuations:
            self.stats.refuse(LabelTerminalReturnRefusal8616.LABEL_HAS_CONTINUATION)
            return
        expr = self._recover(goto.target)
        if expr is None:
            sole_arm = container is goto or (
                isinstance(container, CStatements)
                and len(tuple(container.statements or ())) == 1
            )
            if parent_if is None or arm_is_true is None or not sole_arm:
                self.stats.refuse(LabelTerminalReturnRefusal8616.RETURN_PROOF_MISSING)
                return
            pairs = tuple(getattr(parent_if, "condition_and_nodes", ()) or ())
            if len(pairs) != 1:
                self.stats.refuse(
                    LabelTerminalReturnRefusal8616.BRANCH_IDENTITY_UNPROVEN
                )
                return
            edge_target = _label_terminal_arm_edge_target_8616(
                pairs[0][0], bool(arm_is_true), self.callbacks
            )
            if edge_target in self._continuations:
                self.stats.refuse(LabelTerminalReturnRefusal8616.LABEL_HAS_CONTINUATION)
                return
            expr = self._recover(edge_target) if edge_target is not None else None
            if expr is None:
                self.stats.refuse(LabelTerminalReturnRefusal8616.BRANCH_EDGE_UNPROVEN)
                return
        if not self._splice_goto_return(
            goto, container, index, parent_if, arm_is_true, expr
        ):
            self.stats.refuse(LabelTerminalReturnRefusal8616.BRANCH_IDENTITY_UNPROVEN)
            return
        self.stats.normalized_fact_count += 1
        self.stats.classified_fact_count += 1
        self.stats.materialized_count += 1
        self.stats.goto_return_count += 1

    def _materialize_else(self, node: CIfElse) -> None:
        """Synthesize ``else: return expr`` when the unrepresented edge proves it.

        A CIfElse without an else arm means the other machine edge flows past
        the branch. When that edge is a proven terminal-return path the else is
        an explicit return, not a fallthrough.
        """
        else_node = node.else_node
        if else_node is not None:
            if isinstance(else_node, CStatements) and not tuple(
                else_node.statements or ()
            ):
                else_node = None
            else:
                return
        pairs = tuple(node.condition_and_nodes or ())
        if len(pairs) != 1:
            return
        self.stats.raw_fact_count += 1
        edge_target = _label_terminal_arm_edge_target_8616(
            pairs[0][0], False, self.callbacks
        )
        if edge_target is None:
            self.stats.refuse(LabelTerminalReturnRefusal8616.BRANCH_IDENTITY_UNPROVEN)
            return
        if edge_target in self._continuations:
            self.stats.refuse(LabelTerminalReturnRefusal8616.LABEL_HAS_CONTINUATION)
            return
        expr = self._recover(edge_target)
        if expr is None:
            self.stats.refuse(LabelTerminalReturnRefusal8616.BRANCH_EDGE_UNPROVEN)
            return
        self.stats.normalized_fact_count += 1
        self.stats.classified_fact_count += 1
        self.stats.materialized_count += 1
        self.stats.else_return_count += 1
        node.else_node = CStatements(
            statements=[self._return_stmt(expr)], codegen=self.codegen
        )

    def _process_body(self, body: object, parent_if: object, arm_is_true: object) -> None:
        """Walk one structured arm body with its branch-edge context."""
        if isinstance(body, CIfElse):
            self._process_ifelse(body)
            return
        if isinstance(body, CGoto):
            self._materialize_goto(body, body, -1, parent_if, arm_is_true)
            return
        if isinstance(body, CStatements):
            self._walk_container(body, parent_if, arm_is_true)
            return
        for child in self.callbacks.iter_c_nodes_deep(body):
            if isinstance(child, CIfElse) and id(child) not in self._seen_ifs:
                self._process_ifelse(child)

    def _process_ifelse(self, node: CIfElse) -> None:
        """Process one CIfElse's arms and its missing-else edge exactly once."""
        if id(node) in self._seen_ifs:
            return
        self._seen_ifs.add(id(node))
        pairs = tuple(node.condition_and_nodes or ())
        for _cond, body in iter(pairs):
            self._process_body(body, node, True)
        else_node = node.else_node
        if else_node is not None:
            self._process_body(else_node, node, False)
        self._materialize_else(node)

    def _walk_container(self, container: CStatements, parent_if: object, arm_is_true: object) -> None:
        """Walk one statement container; materialize tail labels and gotos."""
        self._materialize_label_tail(container)
        for index, statement in enumerate(tuple(container.statements or ())):
            if isinstance(statement, CGoto):
                self._materialize_goto(
                    statement, container, index, parent_if, arm_is_true
                )
            elif isinstance(statement, CIfElse):
                self._process_ifelse(statement)
            elif isinstance(statement, CStatements):
                self._walk_container(statement, None, None)
            else:
                for child in self.callbacks.iter_c_nodes_deep(statement):
                    if isinstance(child, CIfElse) and id(child) not in self._seen_ifs:
                        self._process_ifelse(child)

    def _goto_targets(self, root: object) -> frozenset:
        """Collect every remaining CGoto's integer target address."""
        targets: set[cython.longlong] = set()
        for node in self.callbacks.iter_c_nodes_deep(root):
            if isinstance(node, CGoto) and isinstance(node.target, int):
                targets.add(int(node.target))
        return frozenset(targets)

    def _sweep_unreferenced_labels(
        self, root: object, referenced: frozenset
    ) -> None:
        """Drop CLabel markers no remaining CGoto can target.

        A label marker is inert syntax: only a CGoto carrying its exact
        machine address can reach it, and fallthrough flow does not depend
        on the marker. Labels whose address cannot be resolved are refused
        and kept rather than guessed.
        """
        for container in self.callbacks.iter_c_nodes_deep(root):
            if not isinstance(container, CStatements):
                continue
            statements = getattr(container, "statements", None)
            if not isinstance(statements, list) or not statements:
                continue
            kept = []
            removed = 0
            for statement in statements:
                if not isinstance(statement, CLabel):
                    kept.append(statement)
                    continue
                addr = self._label_addr(statement)
                if addr is None:
                    self.stats.refuse(
                        LabelTerminalReturnRefusal8616.UNRESOLVED_LABEL_ADDRESS
                    )
                    kept.append(statement)
                    continue
                if int(addr) in referenced:
                    kept.append(statement)
                    continue
                removed += 1
            if removed:
                del statements[:]
                statements.extend(kept)
                self.stats.dead_label_count += removed

    def _sweep_dead_tails(self, root: object, referenced: frozenset) -> None:
        """Remove unreachable trailing label runs and bare returns.

        A tail of ``CLabel*`` plus an optional bare ``return;`` is dead only
        when no remaining CGoto targets any of its labels and the preceding
        statement terminates every path. Anything else refuses and stays.
        """
        for container in self.callbacks.iter_c_nodes_deep(root):
            if not isinstance(container, CStatements):
                continue
            statements = getattr(container, "statements", None)
            if not isinstance(statements, list) or not statements:
                continue
            index = len(statements)
            has_bare = isinstance(statements[index - 1], CReturn) and not isinstance(
                statements[index - 1].retval, CExpression
            )
            if has_bare:
                index -= 1
            run_end = index
            while index > 0 and isinstance(statements[index - 1], CLabel):
                index -= 1
            labels = statements[index:run_end]
            if not labels and not has_bare:
                continue
            self.stats.raw_fact_count += 1
            if index == 0 or not _label_terminal_stmt_always_terminal_8616(
                statements[index - 1]
            ):
                self.stats.refuse(LabelTerminalReturnRefusal8616.TAIL_REACHABLE)
                continue
            label_addrs = frozenset(
                addr
                for addr in iter(self._label_addr(label) for label in iter(labels))
                if addr is not None
            )
            if label_addrs & referenced:
                self.stats.refuse(
                    LabelTerminalReturnRefusal8616.TAIL_STILL_REFERENCED
                )
                continue
            del container.statements[index:len(statements)]
            self.stats.dead_tail_removal_count += len(labels) + (1 if has_bare else 0)

    def run(self, root: object) -> None:
        """Execute the materialization sweep then the dead-label/tail sweeps."""
        self._index_label_addrs(root)
        if isinstance(root, CStatements):
            self._walk_container(root, None, None)
        else:
            for node in self.callbacks.iter_c_nodes_deep(root):
                if isinstance(node, CIfElse) and id(node) not in self._seen_ifs:
                    self._process_ifelse(node)
                elif isinstance(node, CStatements):
                    self._walk_container(node, None, None)
        referenced = self._goto_targets(root)
        self._sweep_unreferenced_labels(root, referenced)
        self._sweep_dead_tails(root, referenced)


def materialize_label_terminal_return_chains_8616(
    project: object,
    codegen: object,
    callbacks: LabelTerminalReturnCallbacks8616,
) -> LabelTerminalReturnResult8616:
    """Materialize per-path terminal returns lost behind labels and gotos.

    When upstream analysis leaves a void return, terminal value blocks
    (``mov ax, N; jmp epilogue``) are dead-store-eliminated and the structured
    AST keeps only ``CLabel``/``CGoto`` markers. This pass re-proves each
    label's, goto's, and missing-else edge's terminal return expression from
    typed CFG block evidence and splices explicit ``CReturn`` statements.
    Label markers no remaining ``CGoto`` can target are dropped, and
    unreachable tails of unreferenced labels and bare returns are removed.
    Any unproven or ambiguous candidate is refused unchanged.
    """
    cfunc = getattr(codegen, "cfunc", None)
    root = getattr(cfunc, "statements", None) if cfunc is not None else None
    scan = _LabelTerminalReturnScan8616(project, codegen, callbacks)
    if root is not None:
        scan.run(root)
    else:
        scan.stats.refuse(LabelTerminalReturnRefusal8616.MISSING_ROOT)
    stats = scan.stats
    result = LabelTerminalReturnResult8616(
        raw_fact_count=stats.raw_fact_count,
        normalized_fact_count=stats.normalized_fact_count,
        classified_fact_count=stats.classified_fact_count,
        materialized_count=stats.materialized_count,
        failure_count=stats.failure_count,
        label_return_count=stats.label_return_count,
        goto_return_count=stats.goto_return_count,
        else_return_count=stats.else_return_count,
        dead_tail_removal_count=stats.dead_tail_removal_count,
        dead_label_count=stats.dead_label_count,
        refusals=tuple(
            (name, int(count)) for name, count in iter(stats.refusals.items())
        ),
    )
    codegen._inertia_label_terminal_return_result_8616 = result
    logging.getLogger(__name__).debug("[label-terminal-return] result=%r", result)
    if os.environ.get("INERTIA_DEBUG_LABEL_TERMINAL_RETURNS") == "1":
        logging.getLogger(__name__).warning(
            "[label-terminal-return] result=%r", result
        )
    return result
