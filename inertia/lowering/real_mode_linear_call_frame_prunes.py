# cython: language_level=3, infer_types=True
"""Instruction-address range queries and call-push and call-return frame prunes.

Layer: Types/Lowering.
Responsibility: answer instruction address ranges and maps, classify consumed push carriers and call
return frames, and prune the matching materialized stack assignments.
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
from collections.abc import Callable, Mapping
from typing import cast

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from capstone.x86_const import (
    X86_GRP_JUMP,
    X86_GRP_RET,
    X86_INS_CALL,
    X86_INS_LCALL,
    X86_INS_PUSH,
    X86_INS_RET,
    X86_REG_CS,
)

from inertia.ir.core import MemSpace
from inertia.lowering.c_ast_utils import _iter_c_nodes_deep_8616
from inertia.lowering.structured_tags import copy_structured_tags_8616
from inertia.pipeline.errors import PipelineHardError
from inertia.semantics.callsite_summary import callsite_summary_inventory_8616, structured_callsite_addr_8616

from .balanced_memory_stack_restore import rebind_balanced_memory_stack_restores_8616
from .call_argument_carrier_liveness import (
    CallArgumentCarrierLivenessVerdict8616,
    classify_call_argument_carrier_liveness_8616,
)
from .call_execution_frame_replay import prune_materialized_call_execution_frames_8616
from .call_return_frame import CallReturnFrameCarrierPrune8616, prune_exact_call_return_frame_projections_8616
from .consumed_call_push_evidence import ConsumedCallPushEvidenceStatus8616, normalize_consumed_call_push_evidence_8616
from .frame_carrier_liveness import prove_frame_carrier_uses_8616
from .frame_prologue_carriers import is_exact_bp_frame_setup_carrier_8616, is_exact_push_bp_carrier_8616
from .real_mode_linear_contracts import (
    AngrProjectValue,
    ConsumedCallPushCarrierPrune8616,
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    MaterializedCallCleanupReplay8616,
    MaterializedCallPushReplay8616,
    StructuredAstValue,
    StructuredCodegenValue,
    _boundary_tuple_8616,
    _record_semantic_lane_8616,
    log,
)
from .real_mode_linear_expressions import _iter_structured_c_nodes_8616, _strip_casts_8616
from .real_mode_linear_global_facts import (
    _capstone_insns_for_direct_global_update_8616,
    _direct_global_update_blocks_8616,
)
from .real_mode_linear_low_half import (
    _same_stack_move_rhs_8616,
    _semantic_cvar_identity_8616,
    _stack_cvar_identity_8616,
)
from .real_mode_linear_matchers import _expr_register_name_8616, _op_reg_id_8616
from .real_mode_linear_mov_exprs import (
    _direct_stack_move_source_expr_8616,
    _function_pointer_stack_slot_type_8616,
    _resolve_direct_stack_update_cvar_8616,
)
from .real_mode_linear_stack_cvars import _candidate_ins_addrs_8616
from .real_mode_linear_stack_offsets import _segment_base_name_8616
from .runtime_memory_helpers import memory_pointer_helper_8616, segmented_memory_read_helper_8616
from .runtime_push_carrier import RuntimePushCarrierVerdict8616, classify_runtime_push_carrier_8616
from .runtime_segment_access import runtime_segment_access_space_8616
from .segment_access_policy import instruction_addrs_from_node_8616


@cython.ccall
def _direct_stack_move_first_machine_control_addr_8616(
    function: StructuredAstValue, project: StructuredAstValue, ins_addr: cython.longlong
) -> int | None:
    address: object
    capstone: object
    first_control_addr: object
    insn: object
    block: object
    wrapped: object
    first_control_addr = None
    for block in _boundary_tuple_8616(getattr(function, "blocks", ()) or ()):
        capstone = getattr(block, "capstone", None)
        for wrapped in _boundary_tuple_8616(getattr(capstone, "insns", ()) or ()):
            insn = getattr(wrapped, "insn", wrapped)
            groups = frozenset(getattr(insn, "groups", ()) or ())
            if X86_GRP_JUMP not in groups and X86_GRP_RET not in groups and operator.ne(getattr(insn, "id", None), X86_INS_RET):
                continue
            address = getattr(insn, "address", None)
            if not isinstance(address, int):
                continue
            candidate = _comparable_instruction_addr_8616(project, address, ins_addr)
            if isinstance(candidate, int) and (first_control_addr is None or candidate < first_control_addr):
                first_control_addr = candidate
    return first_control_addr


@cython.ccall
def _signed_idiv_insert_statement_addr_8616(
    stmt: StructuredAstValue,
    project: AngrProjectValue,
    fact: DirectStackMoveFact8616,
    call_addr: cython.longlong,
) -> int | None:
    """Resolve the statement address inside the call-to-remainder window."""
    instruction_range: object
    statement_addr = _statement_instruction_addr_8616(stmt, project, fact.ins_addr)
    if not isinstance(statement_addr, int):
        instruction_range = _instruction_addr_range_in_node_8616(
            stmt,
            project,
            fact.ins_addr,
        )
        if (
            instruction_range is not None
            and call_addr < instruction_range[0]
            and instruction_range[1] < fact.ins_addr
        ):
            statement_addr = instruction_range[0]
    if (
        not isinstance(statement_addr, int)
        or not call_addr < statement_addr < fact.ins_addr
    ):
        return None
    return statement_addr


def _comparable_instruction_addr_8616(project: AngrProjectValue, tagged_addr: cython.longlong, ins_addr: cython.longlong) -> cython.longlong:
    delta: object
    variants = [tagged_addr]
    delta = getattr(project, "_inertia_original_linear_delta", None)
    if isinstance(delta, int) and delta:
        variants.extend([tagged_addr + delta, tagged_addr - delta])
    return min(variants, key=lambda candidate: abs(candidate - ins_addr))


@cython.ccall
def _statement_instruction_addr_8616(stmt: StructuredAstValue, project: AngrProjectValue, ins_addr: cython.longlong) -> int | None:
    tagged_addr: object
    tags: object
    tags = copy_structured_tags_8616(getattr(stmt, "tags", None))
    if tags is None:
        return None
    tagged_addr = tags.get("ins_addr")
    if not isinstance(tagged_addr, int):
        return None
    return _comparable_instruction_addr_8616(project, tagged_addr, ins_addr)


_NODE_RANGE_CHILD_ATTRS_8616 = (
    "statements",
    "lhs",
    "rhs",
    "operand",
    "expr",
    "args",
    "operands",
    "stmts",
    "init",
    "initializer",
    "condition",
    "cond",
    "iftrue",
    "iffalse",
    "iteration",
    "iterator",
    "body",
    "else_node",
)


@cython.ccall
def _extend_child_ranges_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    seen: object,
    candidates: object,
) -> None:
    """Extend candidates with instruction ranges from child attributes."""
    child_range: object
    attr: object
    for attr in _NODE_RANGE_CHILD_ATTRS_8616:
        if not hasattr(node, attr):
            continue
        with contextlib.suppress(Exception):
            child_range = _instruction_addr_range_in_node_8616(
                getattr(node, attr), project, ins_addr, seen
            )
        if child_range is not None:
            candidates.extend(child_range)


def _instruction_addr_range_in_node_8616(
    node: object, project: AngrProjectValue, ins_addr: cython.longlong, seen: object = None
) -> object:
    child_range: object
    condition_and_nodes: object
    if node is None:
        return None
    if seen is None:
        seen = set()
    if isinstance(node, (list, tuple)):
        ranges = [
            item_range
            for item in builtins.iter(tuple(node))
            if (item_range := _instruction_addr_range_in_node_8616(item, project, ins_addr, seen)) is not None
        ]
        if not ranges:
            return None
        return min(item[0] for item in iter(ranges)), max(item[1] for item in iter(ranges))
    node_id = id(node)
    if node_id in seen:
        return None
    seen.add(node_id)

    candidates: list[cython.longlong] = []
    direct_addr = _statement_instruction_addr_8616(node, project, ins_addr)
    if isinstance(direct_addr, int):
        candidates.append(direct_addr)
    if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
        return (min(candidates), max(candidates)) if candidates else None

    _extend_child_ranges_8616(node, project, ins_addr, seen, candidates)
    condition_and_nodes = getattr(node, "condition_and_nodes", None)
    if condition_and_nodes:
        child_range = _instruction_addr_range_in_node_8616(tuple(condition_and_nodes), project, ins_addr, seen)
        if child_range is not None:
            candidates.extend(child_range)
    return (min(candidates), max(candidates)) if candidates else None


@cython.ccall
def _extend_child_preceding_addrs_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    seen: object,
    candidates: object,
) -> None:
    """Extend candidates with preceding addresses from child attributes."""
    attr: object
    for attr in _NODE_RANGE_CHILD_ATTRS_8616:
        if not hasattr(node, attr):
            continue
        with contextlib.suppress(Exception):
            candidate = _preceding_instruction_addr_in_node_8616(
                getattr(node, attr), project, ins_addr, seen
            )
        if isinstance(candidate, int):
            candidates.append(candidate)


@cython.ccall
def _preceding_instruction_addr_in_node_8616(
    node: object, project: AngrProjectValue, ins_addr: cython.longlong, seen: object = None
) -> int | None:
    condition_and_nodes: object
    if node is None:
        return None
    if seen is None:
        seen = set()
    if isinstance(node, (list, tuple)):
        nested_candidates = [
            candidate
            for item in builtins.iter(tuple(node))
            if (candidate := _preceding_instruction_addr_in_node_8616(item, project, ins_addr, seen)) is not None
        ]
        return max(nested_candidates) if nested_candidates else None
    node_id = id(node)
    if node_id in seen:
        return None
    seen.add(node_id)

    candidates: list[cython.longlong] = []
    direct_addr = _statement_instruction_addr_8616(node, project, ins_addr)
    if isinstance(direct_addr, int) and direct_addr < ins_addr:
        candidates.append(direct_addr)
    if not type(node).__module__.startswith("angr.analyses.decompiler.structured_codegen"):
        return max(candidates) if candidates else None

    _extend_child_preceding_addrs_8616(node, project, ins_addr, seen, candidates)
    condition_and_nodes = getattr(node, "condition_and_nodes", None)
    if condition_and_nodes:
        candidate = _preceding_instruction_addr_in_node_8616(tuple(condition_and_nodes), project, ins_addr, seen)
        if isinstance(candidate, int):
            candidates.append(candidate)
    return max(candidates) if candidates else None


def _instruction_block_addr_map_8616(project: StructuredAstValue, function: StructuredAstValue) -> object:
    block_addr: object
    cached: object
    ins_addr: object
    insn: object
    project_cache: object
    block: object
    wrapper: object
    cached = getattr(function, "_inertia_instruction_block_addr_map_8616", None)
    if isinstance(cached, dict):
        return cached
    blocks = tuple(_direct_global_update_blocks_8616(project, function))
    cache_key = (
        int(getattr(function, "addr", 0) or 0),
        _boundary_tuple_8616(
            (int(getattr(block, "addr", 0) or 0), int(getattr(block, "size", 0) or 0)) for block in iter(blocks)
        ),
    )
    project_cache = getattr(project, "_inertia_instruction_block_addr_map_cache_8616", None)
    if not isinstance(project_cache, dict):
        project_cache = {}
        with contextlib.suppress(Exception):
            project._inertia_instruction_block_addr_map_cache_8616 = project_cache
    cached = project_cache.get(cache_key)
    if isinstance(cached, dict):
        return cached
    block_by_insn: dict[cython.longlong, cython.longlong] = {}
    for block in blocks:
        block_addr = getattr(block, "addr", None)
        if not isinstance(block_addr, int):
            continue
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block):
            insn = getattr(wrapper, "insn", wrapper)
            ins_addr = getattr(insn, "address", None)
            if isinstance(ins_addr, int):
                block_by_insn[int(ins_addr)] = int(block_addr)
    project_cache[cache_key] = block_by_insn
    with contextlib.suppress(Exception):
        function._inertia_instruction_block_addr_map_8616 = block_by_insn
    return block_by_insn


def _instruction_by_addr_map_8616(
    project: StructuredAstValue, function: StructuredAstValue
) -> object:
    cached: object
    ins_addr: object
    insn: object
    project_cache: object
    block: object
    wrapper: object
    cached = getattr(function, "_inertia_instruction_by_addr_map_8616", None)
    if isinstance(cached, dict):
        return cached
    blocks = tuple(_direct_global_update_blocks_8616(project, function))
    cache_key = (
        int(getattr(function, "addr", 0) or 0),
        _boundary_tuple_8616(
            (int(getattr(block, "addr", 0) or 0), int(getattr(block, "size", 0) or 0)) for block in iter(blocks)
        ),
    )
    project_cache = getattr(project, "_inertia_instruction_by_addr_map_cache_8616", None)
    if not isinstance(project_cache, dict):
        project_cache = {}
        with contextlib.suppress(Exception):
            project._inertia_instruction_by_addr_map_cache_8616 = project_cache
    cached = project_cache.get(cache_key)
    if isinstance(cached, dict):
        return cached
    insn_by_addr: dict[cython.longlong, StructuredAstValue] = {}
    for block in blocks:
        for wrapper in _capstone_insns_for_direct_global_update_8616(project, block):
            insn = getattr(wrapper, "insn", wrapper)
            ins_addr = getattr(insn, "address", None)
            if isinstance(ins_addr, int):
                insn_by_addr[int(ins_addr)] = insn
    project_cache[cache_key] = insn_by_addr
    with contextlib.suppress(Exception):
        function._inertia_instruction_by_addr_map_8616 = insn_by_addr
    return insn_by_addr


@cython.ccall
def _instruction_at_or_decode_8616(
    project: AngrProjectValue,
    ins_addr: cython.longlong,
    insn_by_addr: Mapping[cython.longlong, StructuredAstValue],
) -> StructuredAstValue:
    """Return one exact instruction, decoding beyond incomplete CFG block inventories."""
    candidate: object
    decoded_addr: object
    insn: object
    candidate_addr: object
    insn = insn_by_addr.get(ins_addr)
    if insn is not None:
        return insn
    for candidate_addr in _candidate_ins_addrs_8616(project, ins_addr):
        with contextlib.suppress(Exception):
            block = project.factory.block(candidate_addr, num_inst=1, opt_level=0)
            wrappers = _boundary_tuple_8616(block.capstone.insns)
            if not wrappers:
                continue
            candidate = getattr(wrappers[0], "insn", wrappers[0])
            decoded_addr = getattr(candidate, "address", None)
            if operator.eq(decoded_addr, candidate_addr):
                return candidate
    return None


def _pure_consumed_push_carrier_expression_8616(node: StructuredAstValue) -> cython.bint:
    """Return whether removing a false PUSH carrier drops no C-level side effect."""
    helper: object
    if isinstance(node, (structured_c.CConstant, structured_c.CVariable, structured_c.CDirtyExpression)):
        return True
    if isinstance(node, structured_c.CBinaryOp):
        return _pure_consumed_push_carrier_expression_8616(
            node.lhs
        ) and _pure_consumed_push_carrier_expression_8616(node.rhs)
    if isinstance(node, structured_c.CTypeCast):
        return _pure_consumed_push_carrier_expression_8616(node.expr)
    if isinstance(node, structured_c.CUnaryOp):
        return _pure_consumed_push_carrier_expression_8616(node.operand)
    if isinstance(node, structured_c.CFunctionCall):
        helper = memory_pointer_helper_8616(node) or segmented_memory_read_helper_8616(node)
        return helper is not None and all(
            _pure_consumed_push_carrier_expression_8616(argument)
            for argument in builtins.iter(_boundary_tuple_8616(node.args or ()))
        )
    return False


@cython.ccall
def _call_target_name_8616(call: structured_c.CFunctionCall) -> object:
    """Return a target name from the third-party angr call boundary."""
    callee: object
    if isinstance(call.callee_target, str) and call.callee_target:
        return call.callee_target
    callee = call.callee_func
    name = callee.name if callee is not None else None
    return name if isinstance(name, str) and name else None


@cython.ccall
def _is_indexed_ss_stack_store_lhs_8616(
    project: AngrProjectValue,
    lhs: StructuredAstValue,
) -> cython.bint:
    """Recognize ``(&BP-slot)[SS * 16]`` as a lowered SS stack lvalue."""
    if not isinstance(lhs, structured_c.CIndexedVariable):
        return False
    base = _strip_casts_8616(lhs.variable)
    if not isinstance(base, structured_c.CUnaryOp) or base.op != "Reference":
        return False
    stack_expr = _strip_casts_8616(base.operand)
    if not isinstance(stack_expr, structured_c.CVariable):
        return False
    stack_variable = stack_expr.variable
    return (
        isinstance(stack_variable, SimStackVariable)
        and stack_variable.base == "bp"
        and _segment_base_name_8616(lhs.index, project) == "ss"
    )


@cython.ccall
def _is_consumed_push_ss_store_lhs_8616(
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    lhs: StructuredAstValue,
) -> cython.bint:
    """Recognize a helper or indexed SS stack-store lvalue for one PUSH effect."""
    if isinstance(lhs, structured_c.CUnaryOp) and lhs.op == "Dereference":
        # Exact decoded PUSH provenance proves the unresolved dereference is
        # the instruction's SS:SP store, even after angr loses its segment.
        return _pure_consumed_push_carrier_expression_8616(lhs.operand)
    return _is_indexed_ss_stack_store_lhs_8616(
        project, lhs
    ) or runtime_segment_access_space_8616(
        project,
        codegen,
        lhs,
    ) is MemSpace.SS


@cython.ccall
def _is_consumed_push_stack_carrier_lhs_8616(
    project: AngrProjectValue,
    lhs: StructuredAstValue,
) -> cython.bint:
    """Recognize a side-effect-free stack carrier produced by a PUSH lift."""
    sp_register: object
    lhs = _strip_casts_8616(lhs)
    if isinstance(lhs, structured_c.CBinaryOp) and lhs.op == "Shr":
        shift = _strip_casts_8616(lhs.rhs)
        if isinstance(shift, structured_c.CConstant) and shift.value == 8:
            lhs = _strip_casts_8616(lhs.lhs)
    if isinstance(lhs, structured_c.CDirtyExpression):
        return True
    if not isinstance(lhs, structured_c.CVariable):
        return False
    variable = lhs.variable
    if isinstance(variable, SimStackVariable):
        return bool(variable.base == "bp")
    if not isinstance(variable, SimRegisterVariable):
        return False
    sp_register = project.arch.registers.get("sp")
    return (
        isinstance(sp_register, tuple)
        and len(sp_register) >= 1
        and operator.eq(variable.reg, sp_register[0])
    )


def prune_materialized_call_push_stack_assignments_8616(
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    *,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Replay exact consumed-PUSH lowering for current materialized calls.

    The authoritative callsite inventory owns physical PUSH provenance. A
    structured call participates only when its exact machine callsite identity
    survives AST cloning and it currently has materialized arguments.
    """
    node: object
    cfunc = codegen.cfunc
    root = cfunc.statements
    inventory = callsite_summary_inventory_8616(codegen)
    cleanup_summaries = {
        callsite_addr: summary
        for callsite_addr, summary in builtins.iter(inventory.items())
        if summary.stack_cleanup_instruction_addr is not None
    }
    normalized_cleanup_summaries = {
        callsite_addr: summary
        for callsite_addr, summary in builtins.iter(cleanup_summaries.items())
        if isinstance(summary.stack_cleanup_instruction_addr, int)
        and not isinstance(summary.stack_cleanup_instruction_addr, bool)
        and isinstance(summary.stack_cleanup, int)
        and not isinstance(summary.stack_cleanup, bool)
        and summary.stack_cleanup > 0
    }
    push_summaries = {
        callsite_addr: summary
        for callsite_addr, summary in builtins.iter(inventory.items())
        if summary.push_arg_instruction_addrs
    }
    raw_count = len(push_summaries)
    push_evidence_by_callsite = {
        callsite_addr: normalize_consumed_call_push_evidence_8616(summary)
        for callsite_addr, summary in builtins.iter(push_summaries.items())
    }
    normalized_summaries = {
        callsite_addr: summary
        for callsite_addr, summary in builtins.iter(push_summaries.items())
        if push_evidence_by_callsite[callsite_addr].status
        is ConsumedCallPushEvidenceStatus8616.NORMALIZED
    }
    normalized_count = len(normalized_summaries)
    classified_callsite_addrs: set[cython.longlong] = set()
    classified_cleanup_callsite_addrs: set[cython.longlong] = set()
    materialized_args_by_callsite: dict[cython.longlong, tuple[StructuredAstValue, ...]] = {}
    observed_calls: list[tuple[str | None, int | None, cython.longlong]] = []
    for node in _iter_structured_c_nodes_8616(root):
        if not isinstance(node, structured_c.CFunctionCall):
            continue
        callsite_addr = structured_callsite_addr_8616(node)
        observed_calls.append(
            (_call_target_name_8616(node), callsite_addr, len(node.args or ()))
        )
        if not _boundary_tuple_8616(node.args or ()):
            continue
        if callsite_addr in normalized_summaries:
            classified_callsite_addrs.add(callsite_addr)
            materialized_args_by_callsite[callsite_addr] = _boundary_tuple_8616(
                node.args or ()
            )
        if callsite_addr in normalized_cleanup_summaries:
            classified_cleanup_callsite_addrs.add(callsite_addr)
    if os.environ.get("INERTIA_DEBUG_CONSUMED_CALL_PUSH"):
        log.warning(
            "[materialized-call-push] observed_calls=%r classified_callsites=%r",
            tuple(observed_calls),
            tuple(hex(address) for address in builtins.iter(sorted(classified_callsite_addrs))),
        )

    consumed_push_instruction_addrs = frozenset(
        address
        for callsite_addr in iter(classified_callsite_addrs)
        for address in iter(push_evidence_by_callsite[callsite_addr].instruction_addrs)
    )
    materialized_args_by_push_instruction_addr = {
        address: materialized_args_by_callsite[callsite_addr]
        for callsite_addr in iter(classified_callsite_addrs)
        for address in iter(push_evidence_by_callsite[callsite_addr].instruction_addrs)
    }
    consumed_cleanup_instruction_addrs = frozenset(
        cast(
            int,
            normalized_cleanup_summaries[
                callsite_addr
            ].stack_cleanup_instruction_addr,
        )
        for callsite_addr in iter(classified_cleanup_callsite_addrs)
    )
    cleanup_result = MaterializedCallCleanupReplay8616(
        raw_fact_count=len(cleanup_summaries),
        normalized_fact_count=len(normalized_cleanup_summaries),
        classified_fact_count=len(classified_cleanup_callsite_addrs),
        materialized_count=len(classified_cleanup_callsite_addrs)
        if consumed_cleanup_instruction_addrs
        else 0,
        failure_count=max(
            len(cleanup_summaries) - len(normalized_cleanup_summaries),
            0,
        ),
        consumed_cleanup_instruction_count=len(
            consumed_cleanup_instruction_addrs
        ),
    )
    codegen._inertia_materialized_call_cleanup_replay_8616 = cleanup_result
    codegen._inertia_consumed_call_cleanup_carrier_ins_addrs_8616 = (
        consumed_cleanup_instruction_addrs
    )
    if os.environ.get("INERTIA_DEBUG_CONSUMED_CALL_PUSH"):
        log.warning(
            "[materialized-call-cleanup] consumed_addrs=%s raw=%d "
            "normalized=%d classified=%d materialized=%d failures=%d",
            tuple(
                hex(address)
                for address in builtins.iter(sorted(consumed_cleanup_instruction_addrs))
            ),
            cleanup_result.raw_fact_count,
            cleanup_result.normalized_fact_count,
            cleanup_result.classified_fact_count,
            cleanup_result.materialized_count,
            cleanup_result.failure_count,
        )
    if (
        cleanup_result.classified_fact_count > 0
        and cleanup_result.materialized_count == 0
    ):
        raise PipelineHardError(
            "materialized call cleanup replay classified callsites without "
            "materializing exact consumed cleanup addresses"
        )
    classified_count = len(classified_callsite_addrs)
    materialized_count = classified_count if consumed_push_instruction_addrs else 0
    result = MaterializedCallPushReplay8616(
        raw_fact_count=raw_count,
        normalized_fact_count=normalized_count,
        classified_fact_count=classified_count,
        materialized_count=materialized_count,
        failure_count=max(raw_count - normalized_count, 0)
        + max(classified_count - materialized_count, 0),
        consumed_push_instruction_count=len(consumed_push_instruction_addrs),
    )
    codegen._inertia_materialized_call_push_replay_8616 = result
    if classified_count > 0 and materialized_count == 0:
        raise PipelineHardError(
            "materialized call PUSH replay classified callsites without "
            "materializing exact consumed PUSH addresses"
        )
    push_changed = prune_consumed_call_push_stack_assignments_8616(
        project,
        codegen,
        consumed_push_instruction_addrs,
        materialized_args_by_push_instruction_addr=materialized_args_by_push_instruction_addr,
        function=function,
    )
    execution_frame_changed = prune_materialized_call_execution_frames_8616(
        codegen,
        (
            (node, inventory[callsite_addr])
            for node in builtins.iter(_iter_structured_c_nodes_8616(root))
            if isinstance(node, structured_c.CFunctionCall)
            and (callsite_addr := structured_callsite_addr_8616(node)) in inventory
        ),
    )
    return push_changed or execution_frame_changed


@cython.dataclasses.dataclass
class _PushCarrierClassifier8616:
    """Classify assignments against exact consumed PUSH evidence."""

    project: StructuredAstValue
    codegen: StructuredAstValue
    root: StructuredAstValue
    consumed_push_instruction_addrs: StructuredAstValue
    materialized_args_by_push_instruction_addr: StructuredAstValue
    insn_by_addr: StructuredAstValue
    debug: StructuredAstValue
    raw_count: cython.longlong = 0
    normalized_count: cython.longlong = 0
    classified_count: cython.longlong = 0
    preserved_live_definition_count: cython.longlong = 0
    liveness_refusal_count: cython.longlong = 0

    def is_false_push_carrier(self, statement: StructuredAstValue) -> cython.bint:
        """Classify one assignment against exact consumed PUSH evidence."""
        ins_addr: object
        tags: object
        if not isinstance(statement, structured_c.CAssignment):
            return False
        tags = copy_structured_tags_8616(statement.tags)
        statement_ins_addr = tags.get("ins_addr") if tags is not None else None
        lhs = statement.lhs
        candidate_addrs = self._candidate_addrs_8616(statement, lhs, statement_ins_addr)
        if not candidate_addrs:
            return False
        self.raw_count += 1
        if len(candidate_addrs) != 1:
            return False
        self.normalized_count += 1
        ins_addr = next(iter(candidate_addrs))
        insn = _instruction_at_or_decode_8616(self.project, ins_addr, self.insn_by_addr)
        if operator.ne(getattr(insn, "id", None), X86_INS_PUSH):
            return False
        materialized_args = (
            self.materialized_args_by_push_instruction_addr.get(ins_addr, ())
            if self.materialized_args_by_push_instruction_addr is not None
            else ()
        )
        if not self._carrier_lhs_gate_8616(statement, lhs, materialized_args):
            return False
        if not _pure_consumed_push_carrier_expression_8616(
            statement.rhs
        ) and not any(
            _same_stack_move_rhs_8616(statement.rhs, argument)
            for argument in iter(materialized_args)
        ):
            return False
        self.classified_count += 1
        return True

    def _candidate_addrs_8616(
        self,
        statement: StructuredAstValue,
        lhs: StructuredAstValue,
        statement_ins_addr: StructuredAstValue,
    ) -> StructuredAstValue:
        """Return the consumed PUSH addresses this statement may carry."""
        lhs_helper = (
            _call_target_name_8616(lhs)
            if isinstance(lhs, structured_c.CFunctionCall)
            else None
        )
        candidate_addrs = (
            instruction_addrs_from_node_8616(lhs) & self.consumed_push_instruction_addrs
        )
        if (
            isinstance(statement_ins_addr, int)
            and statement_ins_addr in self.consumed_push_instruction_addrs
        ):
            candidate_addrs |= frozenset({statement_ins_addr})
        if self.debug and (candidate_addrs or lhs_helper in {"SEG_U8", "SEG_U16", "SEG_U32"}):
            log.warning(
                "[consumed-call-push] statement_ins_addr=%r candidate_addrs=%s lhs_type=%s "
                "lhs_helper=%r rhs_type=%s rhs_pure=%s",
                None if not isinstance(statement_ins_addr, int) else hex(statement_ins_addr),
                tuple(hex(address) for address in builtins.iter(sorted(candidate_addrs))),
                type(lhs).__name__,
                lhs_helper,
                type(statement.rhs).__name__,
                _pure_consumed_push_carrier_expression_8616(statement.rhs),
            )
        return candidate_addrs

    @cython.ccall
    def _carrier_lhs_gate_8616(
        self,
        statement: StructuredAstValue,
        lhs: StructuredAstValue,
        materialized_args: StructuredAstValue,
    ) -> cython.bint:
        """Return whether the assignment's LHS is a proven consumed carrier."""
        dirty_verdict: object
        from .consumed_push_stack_liveness import (
            PushStackReadVerdict8616,
            consumed_push_stack_read_verdict_8616,
        )

        stack_read = consumed_push_stack_read_verdict_8616(self.root, statement, codegen=self.codegen)
        if stack_read in {PushStackReadVerdict8616.OBSERVED, PushStackReadVerdict8616.UNKNOWN_REFUSE}:
            self.liveness_refusal_count += 1
            return False
        runtime_verdict = classify_runtime_push_carrier_8616(
            self.root,
            statement,
            materialized_args,
            sp_offset=self.project.arch.registers["sp"][0],
        )
        if runtime_verdict in {
            RuntimePushCarrierVerdict8616.UNKNOWN_REFUSE,
            RuntimePushCarrierVerdict8616.OBSERVED,
        }:
            self.liveness_refusal_count += 1
            return False
        if not (
            runtime_verdict is RuntimePushCarrierVerdict8616.UNOBSERVED
            or _is_consumed_push_stack_carrier_lhs_8616(self.project, lhs)
            or _is_consumed_push_ss_store_lhs_8616(self.project, self.codegen, lhs)
        ):
            return False
        dirty_verdict = self._dirty_carrier_liveness_8616(lhs, materialized_args)
        return dirty_verdict if dirty_verdict is not None else True

    @cython.ccall
    def _dirty_carrier_liveness_8616(
        self,
        lhs: StructuredAstValue,
        materialized_args: StructuredAstValue,
    ) -> bool | None:
        """Classify dirty-carrier liveness; None means keep checking."""
        if not isinstance(
            lhs, structured_c.CDirtyExpression
        ) or self.materialized_args_by_push_instruction_addr is None:
            return None
        liveness = classify_call_argument_carrier_liveness_8616(
            lhs,
            materialized_args,
        )
        if liveness.verdict is CallArgumentCarrierLivenessVerdict8616.LIVE_ARGUMENT_DEFINITION:
            self.preserved_live_definition_count += 1
            return False
        if liveness.verdict is CallArgumentCarrierLivenessVerdict8616.UNKNOWN_REFUSE:
            self.liveness_refusal_count += 1
            return False
        return None


def prune_consumed_call_push_stack_assignments_8616(
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    consumed_push_instruction_addrs: object,
    *,
    materialized_args_by_push_instruction_addr: Mapping[
        int, tuple[StructuredAstValue, ...]
    ]
    | None = None,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Prune lowered stack effects for PUSH instructions consumed as call arguments.

    Exact machine instruction provenance is mandatory. The pass removes only
    BP-local aliases, SP/dirty carriers, and segmented SS stores whose PUSH
    value has already been materialized in the typed call argument.
    """
    cfunc: object
    func_addr: object
    root: object
    cfunc = getattr(codegen, "cfunc", None)
    root = getattr(cfunc, "statements", None)
    debug = bool(os.environ.get("INERTIA_DEBUG_CONSUMED_CALL_PUSH"))
    if root is None or not consumed_push_instruction_addrs:
        return False
    if function is None:
        func_addr = getattr(cfunc, "addr", None)
        with contextlib.suppress(Exception):
            function = project.kb.functions.function(addr=func_addr, create=False)
    if function is None:
        return False
    classifier = _PushCarrierClassifier8616(
        project=project,
        codegen=codegen,
        root=root,
        consumed_push_instruction_addrs=consumed_push_instruction_addrs,
        materialized_args_by_push_instruction_addr=materialized_args_by_push_instruction_addr,
        insn_by_addr=_instruction_by_addr_map_8616(project, function),
        debug=debug,
    )
    materialized_count = _prune_c_statement_lists_8616(root, classifier.is_false_push_carrier)

    result = ConsumedCallPushCarrierPrune8616(
        raw_fact_count=classifier.raw_count,
        normalized_fact_count=classifier.normalized_count,
        classified_fact_count=classifier.classified_count,
        materialized_count=materialized_count,
        failure_count=max(classifier.raw_count - classifier.classified_count, 0)
        + max(classifier.classified_count - materialized_count, 0),
        preserved_live_definition_count=classifier.preserved_live_definition_count,
        liveness_refusal_count=classifier.liveness_refusal_count,
    )
    codegen._inertia_consumed_call_push_carrier_prune_8616 = result
    if debug:
        log.warning(
            "[consumed-call-push] consumed_addrs=%s raw=%d normalized=%d "
            "classified=%d materialized=%d failures=%d",
            tuple(hex(address) for address in builtins.iter(sorted(consumed_push_instruction_addrs))),
            result.raw_fact_count,
            result.normalized_fact_count,
            result.classified_fact_count,
            result.materialized_count,
            result.failure_count,
        )
    return bool(materialized_count > 0)


@cython.ccall
def _is_far_call_cs_frame_value_8616(
    node: StructuredAstValue,
    project: AngrProjectValue,
) -> cython.bint:
    """Recognize the low or high byte of the current CS register."""
    node = _strip_casts_8616(node)
    if _expr_register_name_8616(node, project) == "cs":
        return True
    if not isinstance(node, structured_c.CBinaryOp) or node.op != "Shr":
        return False
    shift = _strip_casts_8616(node.rhs)
    return (
        isinstance(shift, structured_c.CConstant)
        and shift.value == 8
        and _expr_register_name_8616(node.lhs, project) == "cs"
    )


@cython.ccall
def _callsite_after_push_cs_8616(
    project: AngrProjectValue,
    push_ins_addr: cython.longlong,
    insn_by_addr: Mapping[cython.longlong, StructuredAstValue],
    return_addr_by_callsite: Mapping[cython.longlong, cython.longlong],
) -> int | None:
    """Prove a linked far-call ``PUSH CS; CALL`` return-segment prefix."""
    push_size: object
    push_insn = _instruction_at_or_decode_8616(project, push_ins_addr, insn_by_addr)
    if (
        operator.ne(getattr(push_insn, "id", None), X86_INS_PUSH)
        or operator.ne(_op_reg_id_8616(push_insn, 0), X86_REG_CS)
    ):
        return None
    push_size = getattr(push_insn, "size", None)
    if not isinstance(push_size, int) or push_size <= 0:
        return None
    callsite_addr = push_ins_addr + push_size
    if callsite_addr not in return_addr_by_callsite:
        return None
    call_insn = _instruction_at_or_decode_8616(project, callsite_addr, insn_by_addr)
    if getattr(call_insn, "id", None) not in {X86_INS_CALL, X86_INS_LCALL}:
        return None
    return callsite_addr


@cython.ccall
def _prune_c_statement_lists_8616(
    root: StructuredAstValue,
    drop: Callable[[StructuredAstValue], cython.bint],
) -> cython.longlong:
    """Drop statements matching the predicate from every CStatements list."""
    node: object
    statement: object
    materialized_count = 0
    for node in _iter_c_nodes_deep_8616(root):
        if isinstance(node, structured_c.CStatements):
            statements = node.statements
            retained: list[StructuredAstValue] = []
            for statement in tuple(statements):
                if drop(statement):
                    materialized_count += 1
                    continue
                retained.append(statement)
            statements[:] = retained
    return materialized_count


@cython.dataclasses.dataclass
class _CallReturnFrameClassifier8616:
    """Classify assignments against exact callsite return-frame evidence."""

    project: StructuredAstValue
    codegen: StructuredAstValue
    return_addr_by_callsite: StructuredAstValue
    insn_by_addr: StructuredAstValue
    debug_return_frame: StructuredAstValue
    raw_count: cython.longlong = 0
    normalized_count: cython.longlong = 0
    classified_count: cython.longlong = 0

    @cython.ccall
    def is_call_return_frame_carrier(self, statement: StructuredAstValue) -> cython.bint:
        """Classify one assignment against exact callsite return-frame evidence."""
        tags: object
        if not isinstance(statement, structured_c.CAssignment):
            return False
        lhs = statement.lhs
        tags = copy_structured_tags_8616(statement.tags)
        ins_addr = tags.get("ins_addr") if tags is not None else None
        rhs = statement.rhs
        self._debug_candidate_8616(ins_addr, lhs, rhs)
        if not (
            _is_consumed_push_stack_carrier_lhs_8616(self.project, lhs)
            or _is_consumed_push_ss_store_lhs_8616(self.project, self.codegen, lhs)
        ):
            return False
        if not isinstance(ins_addr, int):
            return False
        constant_return_value = (
            isinstance(rhs, structured_c.CConstant)
            and isinstance(rhs.value, int)
        )
        cs_frame_value = _is_far_call_cs_frame_value_8616(rhs, self.project)
        return self._classify_callsite_evidence_8616(
            rhs, ins_addr, constant_return_value, cs_frame_value
        )

    @cython.ccall
    def _debug_candidate_8616(
        self,
        ins_addr: StructuredAstValue,
        lhs: StructuredAstValue,
        rhs: StructuredAstValue,
    ) -> None:
        """Emit optional debug noise for a callsite-adjacent candidate."""
        if self.debug_return_frame and isinstance(ins_addr, int) and (
            ins_addr in self.return_addr_by_callsite
            or (ins_addr + 1) in self.return_addr_by_callsite
        ):
            log.warning(
                "[call-return-frame] candidate ins_addr=%#x lhs_type=%s "
                "rhs_type=%s indexed_ss_stack=%s",
                ins_addr,
                type(lhs).__name__,
                type(rhs).__name__,
                _is_indexed_ss_stack_store_lhs_8616(self.project, lhs),
            )

    @cython.ccall
    def _debug_reject_8616(
        self,
        ins_addr: cython.longlong,
        constant_return_value: cython.bint,
        cs_frame_value: cython.bint,
    ) -> None:
        """Emit optional debug noise for a rejected callsite."""
        if self.debug_return_frame:
            insn = _instruction_at_or_decode_8616(
                self.project,
                ins_addr,
                self.insn_by_addr,
            )
            log.warning(
                "[call-return-frame] reject ins_addr=%#x insn_id=%r "
                "insn_size=%r op0_reg=%r constant=%s cs=%s",
                ins_addr,
                getattr(insn, "id", None),
                getattr(insn, "size", None),
                _op_reg_id_8616(insn, 0),
                constant_return_value,
                cs_frame_value,
            )

    @cython.ccall
    def _classify_callsite_evidence_8616(
        self,
        rhs: StructuredAstValue,
        ins_addr: cython.longlong,
        constant_return_value: cython.bint,
        cs_frame_value: cython.bint,
    ) -> cython.bint:
        """Resolve the callsite and check the RHS against its return frame."""
        exact_callsite_addr: object
        prefixed_callsite_addr: object
        exact_callsite_addr = (
            ins_addr if ins_addr in self.return_addr_by_callsite else None
        )
        prefixed_callsite_addr = _callsite_after_push_cs_8616(
            self.project,
            ins_addr,
            self.insn_by_addr,
            self.return_addr_by_callsite,
        )
        if (
            not constant_return_value
            and not cs_frame_value
            and prefixed_callsite_addr is None
        ):
            return False
        if exact_callsite_addr is None and prefixed_callsite_addr is None:
            self._debug_reject_8616(ins_addr, constant_return_value, cs_frame_value)
            return False
        self.raw_count += 1
        self.normalized_count += 1
        insn = (
            _instruction_at_or_decode_8616(
                self.project,
                exact_callsite_addr,
                self.insn_by_addr,
            )
            if exact_callsite_addr is not None
            else None
        )
        if (
            exact_callsite_addr is not None
            and getattr(insn, "id", None) not in {X86_INS_CALL, X86_INS_LCALL}
        ):
            return False
        if not self._matches_return_frame_8616(
            rhs,
            insn,
            exact_callsite_addr,
            prefixed_callsite_addr,
            constant_return_value,
            cs_frame_value,
        ):
            return False
        self.classified_count += 1
        return True

    @cython.ccall
    def _matches_return_frame_8616(
        self,
        rhs: StructuredAstValue,
        insn: StructuredAstValue,
        exact_callsite_addr: object,
        prefixed_callsite_addr: object,
        constant_return_value: cython.bint,
        cs_frame_value: cython.bint,
    ) -> cython.bint:
        """Return whether the RHS is the callsite's return IP or CS part."""
        expected_return_addr: object
        expected_return_addr = (
            self.return_addr_by_callsite[exact_callsite_addr]
            if exact_callsite_addr is not None
            else None
        )
        is_return_ip = (
            expected_return_addr is not None
            and constant_return_value
            and operator.eq((int(rhs.value) & 0xFFFF), (int(expected_return_addr) & 0xFFFF))
        )
        is_return_cs = (
            cs_frame_value
            and operator.eq(getattr(insn, "id", None), X86_INS_LCALL)
        )
        is_return_cs |= prefixed_callsite_addr is not None
        return is_return_ip or is_return_cs


def prune_call_return_frame_stack_assignments_8616(
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    return_addr_by_callsite: Mapping[cython.longlong, cython.longlong],
    *,
    function: StructuredAstValue | None = None,
) -> cython.bint:
    """Prune stack writes proven to model a CALL's machine return frame.

    A candidate is removable only when its statement tag names an actual CALL
    instruction or the exact ``PUSH CS`` immediately before one. Its RHS must
    be that callsite's typed fall-through return IP or an exact CS projection
    for a far call. Source-level writes that merely resemble return-frame
    values remain.
    """
    cfunc: object
    func_addr: object
    root: object
    cfunc = getattr(codegen, "cfunc", None)
    root = getattr(cfunc, "statements", None)
    if root is None or not return_addr_by_callsite:
        return False
    debug_return_frame = bool(os.environ.get("INERTIA_DEBUG_CALL_RETURN_FRAME"))
    if debug_return_frame:
        log.warning(
            "[call-return-frame] callsites=%s",
            tuple(hex(address) for address in builtins.iter(sorted(return_addr_by_callsite))),
        )
    if function is None:
        func_addr = getattr(cfunc, "addr", None)
        with contextlib.suppress(Exception):
            function = project.kb.functions.function(addr=func_addr, create=False)
    if function is None:
        return False
    exact_result = prune_exact_call_return_frame_projections_8616(
        project,
        codegen,
        function,
        return_addr_by_callsite,
    )
    classifier = _CallReturnFrameClassifier8616(
        project=project,
        codegen=codegen,
        return_addr_by_callsite=return_addr_by_callsite,
        insn_by_addr=_instruction_by_addr_map_8616(project, function),
        debug_return_frame=debug_return_frame,
        raw_count=exact_result.raw_fact_count,
        normalized_count=exact_result.normalized_fact_count,
        classified_count=exact_result.classified_fact_count,
    )
    materialized_count = exact_result.materialized_count + _prune_c_statement_lists_8616(
        root, classifier.is_call_return_frame_carrier
    )

    result = CallReturnFrameCarrierPrune8616(
        raw_fact_count=classifier.raw_count,
        normalized_fact_count=classifier.normalized_count,
        classified_fact_count=classifier.classified_count,
        materialized_count=materialized_count,
        failure_count=max(classifier.classified_count - materialized_count, 0),
    )
    codegen._inertia_call_return_frame_carrier_prune_8616 = result
    _record_semantic_lane_8616(
        codegen,
        name="call-return-frame-carrier-prune",
        raw=classifier.raw_count,
        normalized=classifier.normalized_count,
        classified=classifier.classified_count,
        materialized=materialized_count,
        failures=result.failure_count,
    )
    restore_changed = rebind_balanced_memory_stack_restores_8616(
        codegen,
        function,
        project=project,
    )
    return bool(materialized_count > 0 or restore_changed)


@cython.ccall
def _frame_setup_addr_8616(
    project: AngrProjectValue,
    function_addr: cython.longlong,
    insn_by_addr: StructuredAstValue,
) -> int | None:
    """Decode the ``push bp`` / ``mov bp, sp`` entry pair addresses."""
    push_bp: object
    push_size: object
    setup: object
    setup_addr: int | None = None
    push_bp = _instruction_at_or_decode_8616(project, function_addr, insn_by_addr)
    if push_bp is not None:
        insn_by_addr[function_addr] = push_bp
        push_size = getattr(push_bp, "size", None)
        if isinstance(push_size, int) and push_size > 0:
            setup_addr = function_addr + push_size
            setup = _instruction_at_or_decode_8616(project, setup_addr, insn_by_addr)
            if setup is not None:
                insn_by_addr[setup_addr] = setup
    return setup_addr


def _prove_frame_entry_carrier_8616(
    root: StructuredAstValue,
    project: AngrProjectValue,
    codegen: StructuredCodegenValue,
    function_addr: cython.longlong,
    setup_addr: object,
    frame_instruction_addresses: StructuredAstValue,
    register_carriers: StructuredAstValue,
) -> cython.bint:
    """Prove the canonical BP frame entry carrier exists and its uses complete."""
    entry_carrier_proven = any(
        is_exact_push_bp_carrier_8616(
            node,
            root,
            project,
            function_addr,
            canonical_frame_proven=function_addr in frame_instruction_addresses,
            codegen=codegen,
            register_carriers=register_carriers,
        )
        for node in builtins.iter(_iter_c_nodes_deep_8616(root))
    )
    if (
        not entry_carrier_proven
        and setup_addr is not None
        and setup_addr in frame_instruction_addresses
    ):
        entry_carrier_proven = any(
            is_exact_bp_frame_setup_carrier_8616(
                node,
                project,
                setup_addr,
                register_carriers=register_carriers,
            )
            for node in builtins.iter(_iter_c_nodes_deep_8616(root))
        )
    return entry_carrier_proven and prove_frame_carrier_uses_8616(
        root, frozenset(frame_instruction_addresses),
    ).complete


@cython.ccall
def _instruction_block_addr_8616(
    project: StructuredAstValue, function: object, ins_addr: cython.longlong
) -> int | None:
    block_addr: object
    candidate: object
    if function is None:
        return None
    block_by_insn = _instruction_block_addr_map_8616(project, function)
    block_addrs = {int(block_addr) for block_addr in builtins.iter(block_by_insn.values()) if isinstance(block_addr, int)}
    for candidate in _candidate_ins_addrs_8616(project, ins_addr):
        block_addr = block_by_insn.get(int(candidate))
        if isinstance(block_addr, int):
            return block_addr
        if int(candidate) in block_addrs:
            return int(candidate)
    return None


@cython.ccall
def _instruction_at_addr_8616(
    project: AngrProjectValue, function: object, ins_addr: cython.longlong
) -> StructuredAstValue:
    insn: object
    candidate: object
    if function is None:
        return None
    insn_by_addr = _instruction_by_addr_map_8616(project, function)
    for candidate in _candidate_ins_addrs_8616(project, ins_addr):
        insn = insn_by_addr.get(int(candidate))
        if insn is not None:
            return insn
    return None


@cython.ccall
def _is_direct_call_fallthrough_predecessor_8616(
    project: AngrProjectValue, function: StructuredAstValue, left_addr: cython.longlong, right_addr: cython.longlong
) -> cython.bint:
    call_size: object
    call_insn = _instruction_at_addr_8616(project, function, left_addr)
    if getattr(call_insn, "id", None) not in {X86_INS_CALL, X86_INS_LCALL}:
        return False
    call_size = getattr(call_insn, "size", None)
    if not isinstance(call_size, int) or call_size <= 0:
        return False
    right_block = _instruction_block_addr_8616(project, function, right_addr)
    if not isinstance(right_block, int):
        return False
    return operator.eq(int(left_addr) + int(call_size), right_block)


@cython.ccall
def _has_callsite_fallthrough_between_8616(
    project: AngrProjectValue, function: StructuredAstValue, left_addr: cython.longlong, right_addr: cython.longlong
) -> cython.bint:
    call_addr: object
    insn_by_addr = _instruction_by_addr_map_8616(project, function)
    if not insn_by_addr:
        return False
    for call_addr in sorted(insn_by_addr):
        if not (int(left_addr) < int(call_addr) < int(right_addr)):
            continue
        call_insn = insn_by_addr[call_addr]
        if getattr(call_insn, "id", None) not in {X86_INS_CALL, X86_INS_LCALL}:
            continue
        if _is_direct_call_fallthrough_predecessor_8616(project, function, call_addr, right_addr):
            return True
    return False


@cython.ccall
def _same_instruction_block_8616(
    project: AngrProjectValue, function: object, left_addr: cython.longlong, right_addr: cython.longlong
) -> cython.bint:
    left_block: object
    right_block: object
    if function is None:
        return True
    if not _instruction_block_addr_map_8616(project, function):
        return True
    left_block = _instruction_block_addr_8616(project, function, left_addr)
    right_block = _instruction_block_addr_8616(project, function, right_addr)
    if left_block is None or right_block is None:
        return True
    if operator.eq(left_block, right_block):
        return True
    return _is_direct_call_fallthrough_predecessor_8616(
        project, function, left_addr, right_addr
    ) or _has_callsite_fallthrough_between_8616(project, function, left_addr, right_addr)


@cython.ccall
def _strict_same_instruction_block_8616(
    project: StructuredAstValue, function: object, left_addr: cython.longlong, right_addr: cython.longlong
) -> cython.bint:
    left_block: object
    right_block: object
    if function is None:
        if os.environ.get("INERTIA_DEBUG_STACK_NOISE"):
            log.warning("[direct-stack-update] function unavailable")
        return False
    if not _instruction_block_addr_map_8616(project, function):
        return False
    left_block = _instruction_block_addr_8616(project, function, left_addr)
    right_block = _instruction_block_addr_8616(project, function, right_addr)
    if left_block is None or right_block is None:
        return False
    if operator.eq(left_block, right_block):
        return True
    return _is_direct_call_fallthrough_predecessor_8616(
        project, function, left_addr, right_addr
    ) or _has_callsite_fallthrough_between_8616(project, function, left_addr, right_addr)


@cython.ccall
def _collect_function_pointer_allowed_sources_8616(
    codegen: StructuredAstValue,
    facts: object,
) -> tuple[
    dict[tuple[cython.longlong, int | None], list[StructuredAstValue]],
    dict[tuple[cython.longlong, int | None], set[cython.longlong]],
]:
    """Collect proven function-pointer stack writes per destination identity."""
    dst_identity: object
    source_identity: object
    fact: object
    allowed_sources: dict[tuple[cython.longlong, int | None], list[StructuredAstValue]] = {}
    direct_write_addrs: dict[tuple[cython.longlong, int | None], set[cython.longlong]] = {}
    for fact in facts:
        if fact.source_kind is not DirectStackMoveSourceKind8616.IMMEDIATE:
            continue
        dst_cvar = _resolve_direct_stack_update_cvar_8616(codegen, fact.dst_offset, fact.width)
        if _function_pointer_stack_slot_type_8616(dst_cvar) is None:
            continue
        source_expr = _direct_stack_move_source_expr_8616(codegen, fact, dst_cvar)
        source_identity = _semantic_cvar_identity_8616(source_expr)
        if source_identity is None or source_identity[0] != "mem":
            continue
        dst_identity = _stack_cvar_identity_8616(dst_cvar)
        if dst_identity is None:
            continue
        allowed_sources.setdefault(dst_identity, []).append(source_expr)
        direct_write_addrs.setdefault(dst_identity, set()).add(int(fact.ins_addr))
    return allowed_sources, direct_write_addrs
