# cython: language_level=3, infer_types=True
"""Collector of direct stack MOV and reload instruction facts.

Layer: Types/Lowering.
Responsibility: collect per-instruction MOV facts and reload facts for one function.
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
from collections.abc import Mapping
from dataclasses import replace
from types import SimpleNamespace
from typing import cast

import cython
from capstone.x86_const import X86_INS_MOV, X86_OP_IMM, X86_OP_REG

from inertia.pipeline.errors import PipelineHardError
from inertia.semantics.callsite_summary import CallsiteSummary8616, callsite_summary_inventory_8616

from .call_return_stack_stores import recover_zero_arg_call_return_stack_store_8616
from .real_mode_linear_contracts import (
    DirectStackMoveExpressionOp8616,
    DirectStackMoveExtentEvidence8616,
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    DirectStackReloadFact8616,
    StructuredAstValue,
    _boundary_tuple_8616,
    _DirectStackMoveExtentEvidenceOwner8616,
    _DirectStackWriteInventoryOwner8616,
)
from .real_mode_linear_global_facts import (
    _capstone_insns_for_direct_global_update_8616,
    _dedup_sorted_capstone_insns_by_addr_8616,
    _direct_global_update_blocks_8616,
    _direct_stack_move_register_name_8616,
    _direct_stack_write_inventory_8616,
    _immediate_predecessor_index_source_8616,
    _indexed_stack_mem_operand_8616,
    _linear_capstone_function_block_8616,
    _stack_mem_operand_offset_width_8616,
)
from .real_mode_linear_mov_evidence import (
    _callee_name_for_direct_stack_move_8616,
    _direct_stack_move_segmented_source_for_register_8616,
    _direct_stack_update_instruction_facts_8616,
    _previous_binary_stack_expr_for_register_8616,
    _previous_global_load_with_adjust_for_register_8616,
    _previous_global_minus_segmented_source_for_register_8616,
    _previous_global_minus_stack_for_register_8616,
    _previous_global_signed_half_for_register_8616,
    _previous_indexed_stack_load_for_register_8616,
    _previous_shifted_stack_load_for_register_8616,
    _previous_signed_byte_stack_load_for_register_8616,
    _previous_signed_half_stack_load_for_register_8616,
    _previous_stack_index_for_register_8616,
    _previous_stack_load_for_register_8616,
    _previous_stack_load_with_adjust_for_register_8616,
    _previous_stack_signed_idiv_const_for_register_8616,
    _signed_idiv_remainder_stack_store_fact_at_8616,
    _wide_call_return_stack_arith_fact_at_8616,
)
from .register_variable_identity import capstone_register_name_8616 as _capstone_register_name_8616


@cython.dataclasses.dataclass
class _DirectStackMoveFactCollector8616:
    """Classify one MOV-to-stack instruction into a typed source fact."""

    project: StructuredAstValue
    callsite_inventory: StructuredAstValue
    insns: StructuredAstValue
    index: cython.longlong
    insn: StructuredAstValue
    operands: StructuredAstValue
    facts: object
    dst_offset: StructuredAstValue = None
    width: StructuredAstValue = None
    ins_addr: StructuredAstValue = None
    dst_index_global_displacement: StructuredAstValue = None
    dst_index_stack_offset: StructuredAstValue = None
    dst_index_immediate: StructuredAstValue = None
    dst_index_scale: cython.longlong = 1
    dst_index_byte_scale: cython.longlong = 1
    source_register_offset: int | None = None
    reg_id: StructuredAstValue = None

    @cython.ccall
    def append_destination_fact(self, fact: DirectStackMoveFact8616) -> None:
        """Attach the current MOV destination's typed index evidence."""
        self.facts.append(
            replace(
                fact,
                source_register_offset=self.source_register_offset,
                dst_index_global_displacement=self.dst_index_global_displacement,
                dst_index_stack_offset=self.dst_index_stack_offset,
                dst_index_immediate=self.dst_index_immediate,
                dst_index_scale=self.dst_index_scale,
                dst_index_byte_scale=self.dst_index_byte_scale,
            )
        )

    @cython.ccall
    def classify_destination_8616(self) -> cython.bint:
        """Resolve the destination offset/width and typed index evidence."""
        dst_slot: object
        index_source: object
        indexed_dst: object
        ins_addr: object
        stack_index: object
        dst_slot = _stack_mem_operand_offset_width_8616(self.operands[0])
        indexed_dst = _indexed_stack_mem_operand_8616(self.operands[0])
        if dst_slot is None and indexed_dst is None:
            return False
        if indexed_dst is not None:
            self.dst_offset, self.width, dst_index_reg, self.dst_index_scale = indexed_dst
            index_source = _immediate_predecessor_index_source_8616(self.insns, self.index, dst_index_reg)
            if index_source is None:
                stack_index = _previous_stack_index_for_register_8616(self.insns, self.index, dst_index_reg)
                if stack_index is None or stack_index.width != 2:
                    return False
                self.dst_index_stack_offset = stack_index.stack_offset
                self.dst_index_byte_scale = stack_index.byte_scale * self.dst_index_scale
            else:
                index_kind, index_value = index_source
                if index_kind == "global":
                    self.dst_index_global_displacement = index_value
                elif index_kind == "stack":
                    self.dst_index_stack_offset = index_value
                else:
                    self.dst_index_immediate = index_value
                self.dst_index_byte_scale = self.dst_index_scale
        else:
            assert dst_slot is not None
            self.dst_offset, self.width = dst_slot
        ins_addr = getattr(self.insn, "address", None)
        if not isinstance(ins_addr, int):
            return False
        self.ins_addr = ins_addr
        return True

    @cython.ccall
    def _emit_immediate_source_8616(self, src: StructuredAstValue) -> cython.bint:
        """Emit an IMMEDIATE fact for a constant source operand."""
        value: object
        value = getattr(src, "imm", None)
        if not isinstance(value, int):
            return True
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.IMMEDIATE,
                self.ins_addr,
                source_value=value,
            )
        )
        return True

    @cython.ccall
    def _try_call_return_store_8616(self, register_name: StructuredAstValue) -> cython.bint:
        """Emit a ZERO_ARG_CALL_RETURN fact when the source is a call result."""
        call_return_store: object
        call_return_store = recover_zero_arg_call_return_stack_store_8616(
            self.callsite_inventory,
            store_ins_addr=self.ins_addr,
            dst_offset=self.dst_offset,
            width=self.width,
            source_register_name=register_name,
        )
        if call_return_store is None:
            return False
        callee_name, _callee, resolved_target = _callee_name_for_direct_stack_move_8616(
            self.project,
            call_return_store.target_addr,
        )
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.ZERO_ARG_CALL_RETURN,
                self.ins_addr,
                source_call_target=resolved_target,
                source_call_name=callee_name,
                source_call_ins_addr=call_return_store.callsite_addr,
            )
        )
        return True

    @cython.ccall
    def _try_binary_stack_expr_8616(self) -> cython.bint:
        """Emit a STACK_SLOT_BINARY_EXPR fact for a proven register binop."""
        binary_stack_expr: object
        binary_stack_expr = _previous_binary_stack_expr_for_register_8616(
            self.insns, self.index, self.reg_id, self.width
        )
        if binary_stack_expr is None:
            return False
        source_offset, source_rhs_offset, source_op = binary_stack_expr
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.STACK_SLOT_BINARY_EXPR,
                self.ins_addr,
                source_offset=source_offset,
                source_rhs_offset=source_rhs_offset,
                source_op=source_op,
            )
        )
        return True

    @cython.ccall
    def _try_prev_load_8616(self) -> cython.bint:
        """Emit a STACK_SLOT fact for a same-width proven stack load."""
        prev_load: object
        prev_load = _previous_stack_load_for_register_8616(self.insns, self.index, self.reg_id)
        if prev_load is None:
            return False
        source_offset, source_width = prev_load
        if operator.ne(source_width, self.width):
            return True
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.STACK_SLOT,
                self.ins_addr,
                source_offset=source_offset,
            )
        )
        return True

    @cython.ccall
    def _try_signed_byte_load_8616(self) -> cython.bint:
        """Emit a sign-extended STACK_SLOT fact for a proven byte load."""
        signed_byte_load: object
        signed_byte_load = _previous_signed_byte_stack_load_for_register_8616(
            self.insns, self.index, self.reg_id, self.width
        )
        if signed_byte_load is None:
            return False
        source_offset, source_width = signed_byte_load
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.STACK_SLOT,
                self.ins_addr,
                source_offset=source_offset,
                source_access_width=source_width,
                source_sign_extend=True,
            )
        )
        return True

    @cython.ccall
    def _try_indexed_stack_load_8616(self) -> cython.bint:
        """Emit a STACK_AGGREGATE_ELEMENT fact for a proven indexed load."""
        indexed_stack_load: object
        indexed_stack_load = _previous_indexed_stack_load_for_register_8616(
            self.insns, self.index, self.reg_id
        )
        if indexed_stack_load is None or operator.ne(indexed_stack_load.access_width, self.width):
            return False
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.STACK_AGGREGATE_ELEMENT,
                self.ins_addr,
                source_aggregate_base_offset=indexed_stack_load.base_offset,
                source_index_offset=indexed_stack_load.index.stack_offset,
                source_index_byte_scale=indexed_stack_load.index.byte_scale,
                source_access_width=indexed_stack_load.access_width,
            )
        )
        return True

    @cython.ccall
    def _expr_load_8616(self) -> StructuredAstValue:
        """Resolve the stack-derived expression load evidence for the register."""
        adjusted_load: object
        expr_load: object
        expr_load = _previous_shifted_stack_load_for_register_8616(
            self.insns, self.index, self.reg_id, self.width
        )
        if expr_load is None:
            adjusted_load = _previous_stack_load_with_adjust_for_register_8616(
                self.insns, self.index, self.reg_id, self.width
            )
            if adjusted_load is not None:
                source_offset, adjustment, _load_index = adjusted_load
                if adjustment != 0:
                    expr_load = (source_offset, adjustment, DirectStackMoveExpressionOp8616.ADD)
        if expr_load is None:
            expr_load = _previous_signed_half_stack_load_for_register_8616(
                self.insns, self.index, self.reg_id, self.width
            )
        if expr_load is None:
            expr_load = _previous_stack_signed_idiv_const_for_register_8616(
                self.insns, self.index, self.reg_id, self.width
            )
        return expr_load

    @cython.ccall
    def _try_global_adjusted_8616(self) -> cython.bint:
        """Emit a GLOBAL_EXPR fact for an adjusted proven global load."""
        global_adjusted_load: object
        global_expr_load: object
        global_adjusted_load = _previous_global_load_with_adjust_for_register_8616(
            self.insns,
            self.index,
            self.reg_id,
            self.width,
        )
        if global_adjusted_load is not None:
            global_displacement, adjustment = global_adjusted_load
            self.append_destination_fact(
                DirectStackMoveFact8616(
                    self.dst_offset,
                    self.width,
                    DirectStackMoveSourceKind8616.GLOBAL_EXPR,
                    self.ins_addr,
                    source_global_displacement=global_displacement,
                    source_op=DirectStackMoveExpressionOp8616.ADD,
                    source_immediate=adjustment,
                )
            )
            return True
        global_expr_load = _previous_global_signed_half_for_register_8616(
            self.insns, self.index, self.reg_id, self.width
        )
        if global_expr_load is None:
            return False
        global_displacement, immediate, source_op = global_expr_load
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.GLOBAL_EXPR,
                self.ins_addr,
                source_global_displacement=global_displacement,
                source_op=source_op,
                source_immediate=immediate,
            )
        )
        return True

    @cython.ccall
    def _try_global_minus_8616(self) -> cython.bint:
        """Emit GLOBAL_MINUS_* facts for proven difference loads."""
        global_minus_segmented: object
        global_minus_stack: object
        global_minus_stack = _previous_global_minus_stack_for_register_8616(
            self.insns, self.index, self.reg_id, self.width
        )
        if global_minus_stack is not None:
            global_displacement, source_offset = global_minus_stack
            self.append_destination_fact(
                DirectStackMoveFact8616(
                    self.dst_offset,
                    self.width,
                    DirectStackMoveSourceKind8616.GLOBAL_MINUS_STACK_SLOT,
                    self.ins_addr,
                    source_global_displacement=global_displacement,
                    source_offset=source_offset,
                )
            )
            return True
        global_minus_segmented = _previous_global_minus_segmented_source_for_register_8616(
            self.insns,
            self.index,
            self.reg_id,
        )
        if global_minus_segmented is None:
            return False
        global_displacement, segmented_source = global_minus_segmented
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.GLOBAL_MINUS_SEGMENTED_MEMORY,
                self.ins_addr,
                source_segment_name=segmented_source.segment_name,
                source_global_displacement=global_displacement,
                source_displacement=segmented_source.displacement,
                source_index_offset=segmented_source.index_stack_offset,
                source_index_shift=segmented_source.index_shift,
                source_access_width=segmented_source.access_width,
                source_sign_extend=segmented_source.sign_extend,
            )
        )
        return True

    @cython.ccall
    def _try_segmented_source_8616(self) -> cython.bint:
        """Emit a SEGMENTED_MEMORY fact for a proven segmented register source."""
        register_segmented_source: object
        register_segmented_source = _direct_stack_move_segmented_source_for_register_8616(
            self.insns, self.index, self.reg_id
        )
        if register_segmented_source is None:
            return False
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.SEGMENTED_MEMORY,
                self.ins_addr,
                source_segment_name=register_segmented_source.segment_name,
                source_displacement=register_segmented_source.displacement,
                source_index_offset=register_segmented_source.index_stack_offset,
                source_index_shift=register_segmented_source.index_shift,
                source_access_width=register_segmented_source.access_width,
                source_sign_extend=register_segmented_source.sign_extend,
            )
        )
        return True

    @cython.ccall
    def _try_register_source_arms_8616(self, register_name: StructuredAstValue) -> cython.bint:
        """Run the ordered register-source arm sequence."""
        if self._try_call_return_store_8616(register_name):
            return True
        if self._try_binary_stack_expr_8616():
            return True
        if self._try_prev_load_8616():
            return True
        if self._try_signed_byte_load_8616():
            return True
        return self._try_indexed_stack_load_8616()

    @cython.ccall
    def collect_source_8616(self) -> None:
        """Classify the register source and emit the first matching fact."""
        expr_load: object
        reg_id: object
        register_name: object
        src_type: object
        src = self.operands[1]
        src_type = getattr(src, "type", None)
        if operator.eq(src_type, X86_OP_IMM):
            self._emit_immediate_source_8616(src)
            return
        if operator.ne(src_type, X86_OP_REG):
            return
        reg_id = getattr(src, "reg", None)
        if not isinstance(reg_id, int):
            return
        self.reg_id = reg_id
        register_name = _direct_stack_move_register_name_8616(self.insn, reg_id)
        register_info = self.project.arch.registers.get(register_name) if register_name is not None else None
        if isinstance(register_info, tuple) and len(register_info) == 2 and isinstance(register_info[0], int):
            self.source_register_offset = register_info[0]
        if self._try_register_source_arms_8616(register_name):
            return
        expr_load = self._expr_load_8616()
        if expr_load is None:
            if self._try_global_adjusted_8616():
                return
            if self._try_global_minus_8616():
                return
            self._try_segmented_source_8616()
            return
        source_offset, immediate, source_op = expr_load
        self.append_destination_fact(
            DirectStackMoveFact8616(
                self.dst_offset,
                self.width,
                DirectStackMoveSourceKind8616.STACK_SLOT_EXPR,
                self.ins_addr,
                source_offset=source_offset,
                source_op=source_op,
                source_immediate=immediate,
            )
        )


@cython.ccall
def _collect_block_mov_facts_8616(
    project: StructuredAstValue,
    block: StructuredAstValue,
    callsite_inventory: StructuredAstValue,
    facts: object,
) -> None:
    """Collect every MOV-to-stack fact in one block."""
    idiv_remainder_fact: object
    insn: object
    index: object
    wrapper: object
    insns = _capstone_insns_for_direct_global_update_8616(project, block)
    for index, wrapper in enumerate(insns):
        insn = getattr(wrapper, "insn", wrapper)
        if operator.ne(getattr(insn, "id", None), X86_INS_MOV):
            continue
        idiv_remainder_fact = _signed_idiv_remainder_stack_store_fact_at_8616(project, insns, index)
        if idiv_remainder_fact is not None:
            facts.append(idiv_remainder_fact)
            continue
        operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
        if len(operands) != 2:
            continue
        collector = _DirectStackMoveFactCollector8616(
            project=project,
            callsite_inventory=callsite_inventory,
            insns=insns,
            index=index,
            insn=insn,
            operands=operands,
            facts=facts,
        )
        if collector.classify_destination_8616():
            collector.collect_source_8616()


def _direct_stack_move_instruction_facts_8616(
    project: StructuredAstValue,
    function: StructuredAstValue,
    callsite_inventory: Mapping[int, CallsiteSummary8616] | None = None,
) -> object:
    """Collect binary-proven BP-relative stack MOV facts."""
    cached: object
    idiv_remainder_fact: object
    wide_fact: object
    block: object
    cached = getattr(function, "_inertia_direct_stack_move_instruction_facts_8616", None)
    if isinstance(cached, tuple) and not callsite_inventory:
        return cached
    facts: list[DirectStackMoveFact8616] = []
    blocks = tuple(_direct_global_update_blocks_8616(project, function))
    merged_insns = _dedup_sorted_capstone_insns_by_addr_8616(
        wrapper for block in iter(blocks) for wrapper in builtins.iter(_capstone_insns_for_direct_global_update_8616(project, block))
    )
    for index in range(len(merged_insns)):
        wide_fact = _wide_call_return_stack_arith_fact_at_8616(
            project,
            merged_insns,
            index,
            callsite_inventory,
        )
        if wide_fact is not None:
            facts.append(wide_fact)
        idiv_remainder_fact = _signed_idiv_remainder_stack_store_fact_at_8616(project, merged_insns, index)
        if idiv_remainder_fact is not None:
            facts.append(idiv_remainder_fact)
    for block in blocks:
        _collect_block_mov_facts_8616(project, block, callsite_inventory, facts)
    result = tuple(dict.fromkeys(facts))
    if not callsite_inventory:
        with contextlib.suppress(Exception):
            function._inertia_direct_stack_move_instruction_facts_8616 = result
    return result


def _direct_stack_move_instruction_facts_for_codegen_8616(
    codegen: StructuredAstValue,
    project: StructuredAstValue,
    function: StructuredAstValue,
) -> object:
    """Collect stack MOV facts through the exact extent proven by callsites.

    angr can expose a partial function size while Structuring is still
    converging. A typed callsite return address proves that the active function
    reaches at least that address, so Lowering may decode that exact prefix.
    The bounded extension changes evidence collection only; it does not mutate
    CFG ownership or guess a function end.
    """
    function_addr: object
    function_size: object
    inventory = _direct_stack_write_inventory_8616(project, function)
    cast(
        _DirectStackWriteInventoryOwner8616,
        codegen,
    )._inertia_direct_stack_write_inventory_8616 = inventory
    callsite_inventory = callsite_summary_inventory_8616(codegen)
    primary_facts = _direct_stack_move_instruction_facts_8616(
        project,
        function,
        callsite_inventory,
    )
    function_addr = getattr(function, "addr", None)
    function_size = getattr(function, "size", None)
    if not isinstance(function_addr, int):
        evidence = DirectStackMoveExtentEvidence8616(
            raw_fact_count=len(callsite_inventory),
            normalized_fact_count=0,
            classified_fact_count=0,
            materialized_count=0,
            failure_count=0,
            function_addr=None,
            original_end=None,
            proven_end=None,
            recovered_fact_count=0,
        )
        cast(
            _DirectStackMoveExtentEvidenceOwner8616,
            codegen,
        )._inertia_direct_stack_move_extent_evidence_8616 = evidence
        return primary_facts

    bounded_size = min(function_size, 0x600) if isinstance(function_size, int) and function_size > 0 else 0x300
    original_end = function_addr + bounded_size
    maximum_end = function_addr + 0x600
    exact_returns = tuple(
        summary.return_addr
        for summary in builtins.iter(callsite_inventory.values())
        if function_addr <= summary.callsite_addr < maximum_end
        and isinstance(summary.return_addr, int)
        and summary.callsite_addr < summary.return_addr <= maximum_end
    )
    proven_end = max(exact_returns, default=original_end)
    extension_required = proven_end > original_end
    if not extension_required:
        evidence = DirectStackMoveExtentEvidence8616(
            raw_fact_count=len(callsite_inventory),
            normalized_fact_count=len(exact_returns),
            classified_fact_count=0,
            materialized_count=0,
            failure_count=0,
            function_addr=function_addr,
            original_end=original_end,
            proven_end=proven_end,
            recovered_fact_count=0,
        )
        cast(
            _DirectStackMoveExtentEvidenceOwner8616,
            codegen,
        )._inertia_direct_stack_move_extent_evidence_8616 = evidence
        return primary_facts

    extended_function = SimpleNamespace(addr=function_addr, size=proven_end - function_addr)
    decoded_blocks = _linear_capstone_function_block_8616(project, extended_function)
    if not decoded_blocks:
        evidence = DirectStackMoveExtentEvidence8616(
            raw_fact_count=len(callsite_inventory),
            normalized_fact_count=len(exact_returns),
            classified_fact_count=1,
            materialized_count=0,
            failure_count=1,
            function_addr=function_addr,
            original_end=original_end,
            proven_end=proven_end,
            recovered_fact_count=0,
        )
        cast(
            _DirectStackMoveExtentEvidenceOwner8616,
            codegen,
        )._inertia_direct_stack_move_extent_evidence_8616 = evidence
        raise PipelineHardError(
            "callsite-proven function extent could not be decoded",
            layer="types_lowering:direct_stack_move_extent",
            function_addr=function_addr,
            details={
                "original_end": original_end,
                "proven_end": proven_end,
                "callsite_count": len(callsite_inventory),
            },
        )

    extended_function.blocks = decoded_blocks
    extended_inventory = _direct_stack_write_inventory_8616(project, extended_function)
    cast(
        _DirectStackWriteInventoryOwner8616,
        codegen,
    )._inertia_direct_stack_write_inventory_8616 = extended_inventory
    extended_facts = _direct_stack_move_instruction_facts_8616(
        project,
        extended_function,
        callsite_inventory,
    )
    merged_facts = tuple(dict.fromkeys(tuple(primary_facts) + tuple(extended_facts)))
    recovered_fact_count = len(merged_facts) - len(primary_facts)
    evidence = DirectStackMoveExtentEvidence8616(
        raw_fact_count=len(callsite_inventory),
        normalized_fact_count=len(exact_returns),
        classified_fact_count=1,
        materialized_count=1,
        failure_count=0,
        function_addr=function_addr,
        original_end=original_end,
        proven_end=proven_end,
        recovered_fact_count=recovered_fact_count,
    )
    cast(
        _DirectStackMoveExtentEvidenceOwner8616,
        codegen,
    )._inertia_direct_stack_move_extent_evidence_8616 = evidence
    return merged_facts


@cython.ccall
def _reload_fact_for_mov_insn_8616(
    insn: StructuredAstValue,
    source_by_slot: object,
) -> DirectStackReloadFact8616 | None:
    """Classify one instruction as a register reload of a materialized slot."""
    ins_addr: object
    reg_id: object
    reg_name: object
    src_slot: object
    if operator.ne(getattr(insn, "id", None), X86_INS_MOV):
        return None
    ins_addr = getattr(insn, "address", None)
    if not isinstance(ins_addr, int):
        return None
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    if len(operands) != 2:
        return None
    dst, src = operands
    if operator.ne(getattr(dst, "type", None), X86_OP_REG):
        return None
    src_slot = _stack_mem_operand_offset_width_8616(src)
    if src_slot is None:
        return None
    source_offset, width = src_slot
    reg_id = getattr(dst, "reg", None)
    if not isinstance(reg_id, int):
        return None
    reg_name = _capstone_register_name_8616(reg_id)
    if reg_name is None:
        return None
    prior_sources = [
        fact for fact in builtins.iter(source_by_slot.get((source_offset, width), ())) if int(fact.ins_addr) < int(ins_addr)
    ]
    if not prior_sources:
        return None
    source_fact = prior_sources[-1]
    return DirectStackReloadFact8616(
        source_offset,
        width,
        reg_id,
        reg_name,
        ins_addr,
        source_fact.ins_addr,
        source_fact.source_kind,
    )


def _direct_stack_reload_instruction_facts_8616(
    project: StructuredAstValue,
    function: StructuredAstValue,
    materialized_move_facts: object,
) -> tuple[DirectStackReloadFact8616, ...]:
    """Collect register reloads from previously materialized stack slots."""
    fact: object
    facts: object
    move_fact: object
    wrapper: object
    source_by_slot: dict[tuple[cython.longlong, cython.longlong], list[DirectStackMoveFact8616]] = {}
    for move_fact in materialized_move_facts:
        source_by_slot.setdefault((move_fact.dst_offset, move_fact.width), []).append(move_fact)
    if not source_by_slot:
        return ()

    for facts in source_by_slot.values():
        facts.sort(key=lambda fact: int(fact.ins_addr))

    blocks = tuple(_direct_global_update_blocks_8616(project, function))
    merged_insns = _dedup_sorted_capstone_insns_by_addr_8616(
        wrapper for block in iter(blocks) for wrapper in builtins.iter(_capstone_insns_for_direct_global_update_8616(project, block))
    )

    reload_facts: list[DirectStackReloadFact8616] = []
    for wrapper in merged_insns:
        fact = _reload_fact_for_mov_insn_8616(getattr(wrapper, "insn", wrapper), source_by_slot)
        if fact is not None:
            reload_facts.append(fact)
    return tuple(dict.fromkeys(reload_facts))


@cython.ccall
def _stack_slot_has_intervening_direct_update_8616(
    project: StructuredAstValue,
    function: StructuredAstValue,
    *,
    offset: cython.longlong,
    width: cython.longlong,
    start_ins_addr: cython.longlong,
    end_ins_addr: cython.longlong,
) -> cython.bint:
    """Return whether direct update evidence modifies a stack slot in a range."""
    update_addr: object
    update_width: object
    update_fact: object
    for update_fact in _direct_stack_update_instruction_facts_8616(project, function):
        if operator.ne(getattr(update_fact, "offset", None), offset):
            continue
        update_width = getattr(update_fact, "width", None)
        if isinstance(update_width, int) and operator.ne(update_width, width):
            continue
        update_addr = getattr(update_fact, "ins_addr", None)
        if isinstance(update_addr, int) and start_ins_addr < update_addr < end_ins_addr:
            return True
    return False
