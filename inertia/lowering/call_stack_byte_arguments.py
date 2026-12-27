"""Project proved low-byte call arguments before SP-context wrapping.

Layer: Lowering.
Responsibility: require matching physical call and stack slots, exact PUSH
definitions and complete callee reads. Leave physical word facts unchanged.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Protocol, cast

from angr import Project
from angr.analyses.decompiler.structured_codegen import c as cg
from angr.sim_type import SimTypeChar, SimTypeFunction, SimTypeShort
from angr.sim_variable import SimStackVariable

from inertia.alias.call_stack_positions import CallStackPosition8616, prove_call_stack_position_8616
from inertia.alias.callee_stack_input_prefix import prove_callee_stack_input_bytes_8616
from inertia.alias.pushed_byte_immediates import prove_pushed_bytes_8616
from inertia.ir.core import IRBlock, IRFunctionArtifact
from inertia.ir.function_ir_registry import registered_function_ir_artifact_8616
from inertia.semantics.callee_stack_effects import prove_direct_callee_stack_effect_8616
from inertia.semantics.callsite_summary import (
    CallsiteMachineFrameKind8616,
    CallsiteSummary8616,
    callsite_summary_inventory_8616,
    summarize_x86_16_callsite,
)

from .analysis_helpers import CallTargetKind8616
from .call_stack_input_contracts import call_stack_value_size_8616, current_call_stack_source_8616
from .call_stack_word_arguments import _stack_storage_is_current_8616
from .callee_argument_count_evidence import CalleeArgumentCountEvidence8616, CalleeArgumentCountVerdict8616

_LOG = logging.getLogger(__name__)


class _Codegen(Protocol):
    """The caller and architecture supplied by angr's code generator."""

    project: Project


def _physical_slots_match(
    summary: CallsiteSummary8616, position: CallStackPosition8616, count: int,
) -> bool:
    """Reject conflicting identities, stack merges and previously grouped slots."""
    return (
        summary.kind == CallTargetKind8616.DIRECT_NEAR_CALL and position.return_frame_bytes == 2
        and summary.callsite_addr == position.callsite_addr and summary.target_addr == position.target_addr
        and summary.return_addr == position.return_addr and summary.predecessor_stack_merge is None
        and not summary.stack_probe_helper and summary.arg_count == count and summary.arg_widths == (2,) * count
        and not summary.logical_arg_widths and not summary.logical_arg_classes
        and len(summary.push_arg_instruction_addrs) == count and summary.push_arg_sources == (None,) * count
    )


def _only_low_bytes_read(project: object, position: CallStackPosition8616, count: int) -> bool:
    """Check the registered callee, without importing over an in-flight body."""
    target = position.target_addr
    resolution = registered_function_ir_artifact_8616(project, target)
    if resolution.artifact is None:
        _LOG.debug("Byte arguments at %s need registered callee IR: %s", position, resolution.failure)
        return False
    proof = prove_direct_callee_stack_effect_8616(
        project, position.callsite_addr, position.return_addr, target, CallsiteMachineFrameKind8616.NEAR,
    )
    if not proof.complete or proof.body is None:
        _LOG.debug("Byte arguments at %s need a current callee proof: %s %s", position, proof.failure, proof.ir_refusals)
        return False
    expected = tuple(position.return_frame_bytes + 2 * index for index in range(count))
    access = prove_callee_stack_input_bytes_8616(proof.body, expected)
    if not access.complete:
        _LOG.debug("Byte arguments at %s require reads %s, observed %s", position, expected, access)
    return access.complete


def _outgoing_word(value: object, position: CallStackPosition8616, index: int) -> bool:
    """Match only the raw entry-SP coordinate of a word read at this call."""
    if not isinstance(value, cg.CVariable) or not isinstance(value.type, SimTypeShort):
        return False
    variable = value.variable
    if not isinstance(variable, SimStackVariable) or variable.base != "bp" or variable.region != position.function_addr:
        return False
    # angr labels entry-SP-relative frame slots "bp". No machine BP adjustment applies.
    return (
        variable.size == 2 and call_stack_value_size_8616(value.type) == 2
        and variable.offset == position.caller_before_offset + 2 * index
        and (value.tags or {}).get("ins_addr", position.callsite_addr) == position.callsite_addr
        and _stack_storage_is_current_8616(value, variable)
    )


def _matches_outgoing_slots(call: cg.CFunctionCall, position: CallStackPosition8616, count: int) -> bool:
    """Keep the whole argument list if any argument has independent semantics."""
    return not call.args or (
        len(call.args) == count
        and all(_outgoing_word(arg, position, index) for index, arg in enumerate(call.args))
    )


def project_call_stack_byte_arguments_8616(
    codegen: object, call: cg.CFunctionCall, block: IRBlock, position: CallStackPosition8616,
) -> tuple[cg.CConstant, ...]:
    """Project numeric bytes only when unknown upper halves are never observed."""
    if call.callee_func is None:
        return ()
    prototype = call.callee_func.prototype
    if not isinstance(prototype, SimTypeFunction) or prototype.variadic or not prototype.args:
        return ()
    if not all(isinstance(arg, (SimTypeChar, SimTypeShort)) for arg in prototype.args):
        return ()
    count = len(prototype.args)
    if not _matches_outgoing_slots(call, position, count):
        return ()
    owner = cast(_Codegen, codegen)
    summary = callsite_summary_inventory_8616(codegen).get(position.callsite_addr)
    if summary is None:
        # The first binding pass can precede publication on the code generator.
        # Dynamic angr boundary: a regenerated codegen can lack its caller.
        caller = getattr(codegen, "_func", None)
        if caller is None or caller.addr != position.function_addr:
            return ()
        summary = summarize_x86_16_callsite(caller, position.callsite_addr)
    if summary is None or not _physical_slots_match(summary, position, count):
        return ()
    lanes = prove_pushed_bytes_8616(
        block, position, summary.push_arg_instruction_addrs, summary.push_arg_address_break_evidence,
    )
    if not lanes.complete:
        _LOG.debug("Byte arguments refused: %s", lanes)
        return ()
    if not _only_low_bytes_read(owner.project, position, count):
        return ()
    byte = SimTypeChar(signed=False).with_arch(owner.project.arch)
    return tuple(cg.CConstant(value, byte, codegen=codegen) for value in lanes.values)


@dataclass(frozen=True)
class StackByteCensus8616:
    """All physical slots were proved to carry one observed byte per call."""

    sites: tuple[int, ...]
    slot_widths: tuple[int, ...]
    raw_fact_count: int
    normalized_fact_count: int
    classified_fact_count: int
    materialized_count: int
    failure_count: int


def _site_has_byte_slots(
    project: object, source: IRFunctionArtifact, summary: CallsiteSummary8616, count: int,
) -> bool:
    """Bind a single caller instruction and its cleanup to the same low-byte proof."""
    matches = [
        (block, index)
        for block in source.blocks
        for index, ins in enumerate(block.instrs)
        if ins.op == "CALL" and ins.addr == summary.callsite_addr
    ]
    if len(matches) != 1:
        return False
    block, index = matches[0]
    position = prove_call_stack_position_8616(source, block.addr, index).proof
    if position is None or not _physical_slots_match(summary, position, count):
        return False
    effect = block.instrs[index].call_stack_effect
    coordinates = None if effect is None else effect.stack_coordinates
    if (
        coordinates is None or coordinates.caller_cleanup_bytes != sum(summary.arg_widths)
        or coordinates.callee_purged_bytes != 0 or coordinates.callsite_addr != position.callsite_addr
    ):
        return False
    lanes = prove_pushed_bytes_8616(
        block, position, summary.push_arg_instruction_addrs, summary.push_arg_address_break_evidence,
    )
    return lanes.complete and _only_low_bytes_read(project, position, count)


def prove_stack_byte_census_8616(
    project: object, codegen: object, call: cg.CFunctionCall, summary: CallsiteSummary8616,
    census: CalleeArgumentCountEvidence8616,
) -> StackByteCensus8616 | None:
    """Refine an open scalar census only if every caller is in the current IR.

    The ordinary arity proof needs complete word values. For padded byte inputs
    AH has no definition. Recheck the exact PUSH effects and the callee reads
    at every site. A missing caller or conflicting arity keeps the census open.
    """
    arguments = call.args or ()
    if not arguments or not all(
        isinstance(arg, (cg.CVariable, cg.CConstant)) and isinstance(arg.type, SimTypeChar) for arg in arguments
    ):
        return None
    facts = census.callsite_facts
    if (
        census.verdict is not CalleeArgumentCountVerdict8616.UNKNOWN
        or census.target_addr != summary.target_addr or not facts
        or len(facts) != census.raw_fact_count or len(facts) != census.normalized_fact_count
    ):
        return None
    source = current_call_stack_source_8616(codegen)
    if source is None or cast(_Codegen, codegen).project is not project:
        return None
    sites: set[int] = set()
    for fact in facts:
        if (
            fact.evidence_project is not project or fact.caller_addr != source.function_addr
            or fact.evidence_target_addr != census.target_addr or fact.callsite_addr in sites
        ):
            return None
        candidate = fact.summary
        if (
            candidate is None or candidate.callsite_addr != fact.callsite_addr
            or candidate.target_addr != census.target_addr
            or (fact.callsite_addr == summary.callsite_addr and candidate != summary)
        ):
            return None
        if not _site_has_byte_slots(project, source, candidate, len(arguments)):
            return None
        sites.add(fact.callsite_addr)
    if summary.callsite_addr not in sites:
        return None
    return StackByteCensus8616(
        tuple(sorted(sites)), summary.arg_widths, census.raw_fact_count, census.normalized_fact_count,
        len(sites), len(sites), 0,
    )
