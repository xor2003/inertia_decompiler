# cython: language_level=3, infer_types=True
"""Per-instruction evidence behind direct stack MOV and register update facts.

Layer: Types/Lowering.
Responsibility: trace segmented register sources, previous stack/global loads and register adjustments,
wide call-return and signed-idiv remainder stores.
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

import contextlib
import operator
import os
from collections.abc import Mapping
from dataclasses import field, replace

import cython
from angr.analyses.decompiler.structured_codegen import c as structured_c
from angr.sim_variable import SimStackVariable
from capstone.x86_const import (
    X86_INS_ADC,
    X86_INS_ADD,
    X86_INS_CALL,
    X86_INS_CBW,
    X86_INS_CDQ,
    X86_INS_CWD,
    X86_INS_CWDE,
    X86_INS_DEC,
    X86_INS_IDIV,
    X86_INS_INC,
    X86_INS_LCALL,
    X86_INS_MOV,
    X86_INS_NEG,
    X86_INS_OR,
    X86_INS_PUSH,
    X86_INS_SAL,
    X86_INS_SAR,
    X86_INS_SHL,
    X86_INS_SHR,
    X86_INS_SUB,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AL,
    X86_REG_AX,
    X86_REG_CX,
    X86_REG_DX,
    X86_REG_INVALID,
)

from inertia.lowering.analysis_helpers import canonicalize_x86_16_padding_call_target_8616
from inertia.semantics.binary_call_contracts import binary_call_return_contract_8616
from inertia.semantics.call_contracts import runtime_call_return_contract_8616
from inertia.semantics.callee_name_normalization import normalize_callee_name_8616
from inertia.semantics.callsite_summary import CallsiteSummary8616
from inertia.widening.stack_widening import prove_adjacent_storage_slices

from .c_runtime_header import LOWERED_ZERO_ARG_RUNTIME_HELPER_DECLARATIONS_8616
from .real_mode_linear_contracts import (
    AngrProjectValue,
    DirectStackFunctionTarget8616,
    DirectStackFunctionTargetEvidence8616,
    DirectStackIndexedLoadFact8616,
    DirectStackIndexFact8616,
    DirectStackMoveExpressionOp8616,
    DirectStackMoveFact8616,
    DirectStackMoveSourceKind8616,
    DirectStackRegisterValue8616,
    DirectStackRegisterValueKind8616,
    DirectStackUpdateFact8616,
    DirectStackUpdateOp8616,
    DirectStackUpdateSourceKind8616,
    StructuredAstValue,
    _boundary_tuple_8616,
    log,
)
from .real_mode_linear_global_facts import (
    _arith_immediate_update_fact_8616,
    _capstone_insns_for_direct_global_update_8616,
    _direct_global_update_blocks_8616,
    _direct_stack_move_register_name_8616,
    _direct_stack_move_segment_name_8616,
    _incdec_stack_update_fact_8616,
    _indexed_stack_mem_operand_8616,
    _stack_mem_operand_offset_width_8616,
)


@cython.ccall
def _mov_stack_update_fact_8616(
    insns: StructuredAstValue, index: cython.longlong, insn: StructuredAstValue, operands: StructuredAstValue
) -> DirectStackUpdateFact8616 | None:
    """Recover a read-modify-write update stored through a register MOV."""
    ins_addr: object
    reg_id: object
    slot: object
    update: object
    if operator.ne(getattr(insn, "id", None), X86_INS_MOV) or len(operands) != 2:
        return None
    slot = _stack_mem_operand_offset_width_8616(operands[0])
    if slot is None or operator.ne(getattr(operands[1], "type", None), X86_OP_REG):
        return None
    offset, width = slot
    reg_id = getattr(operands[1], "reg", None)
    if not isinstance(reg_id, int):
        return None
    update = _previous_register_stack_update_8616(insns, index, reg_id, int(width))
    if update is None:
        return None
    source_offset, delta = update
    # This collector owns read-modify-write updates.  When the
    # register was loaded from a different stack slot, the sequence
    # is an assignment expression and is already represented by a
    # DirectStackMoveFact8616.  Emitting both facts composes the
    # destination into its own initializer during replay.
    if source_offset != offset:
        return None
    ins_addr = getattr(insn, "address", None)
    if not isinstance(ins_addr, int):
        return None
    return DirectStackUpdateFact8616(
        offset,
        int(width),
        delta,
        ins_addr,
        DirectStackUpdateSourceKind8616.STACK_SLOT,
        None,
        source_offset,
    )


@cython.ccall
def _arith_reg_update_fact_8616(
    insns: StructuredAstValue,
    index: cython.longlong,
    reg_id: cython.longlong,
    offset: StructuredAstValue,
    width: StructuredAstValue,
    sign: cython.longlong,
    ins_addr: cython.longlong,
    operation: StructuredAstValue,
) -> DirectStackUpdateFact8616 | None:
    """Recover a register-operand stack arithmetic update."""
    immediate: object
    indexed_source: object
    source_slot: object
    if operation in {
        DirectStackUpdateOp8616.SHIFT_LEFT,
        DirectStackUpdateOp8616.SHIFT_RIGHT,
    }:
        immediate = _previous_register_immediate_8616(insns, index, reg_id)
        if immediate is not None:
            masked_immediate = immediate & 0x1F
            if masked_immediate:
                return DirectStackUpdateFact8616(
                    offset,
                    int(width),
                    0,
                    ins_addr,
                    DirectStackUpdateSourceKind8616.IMMEDIATE,
                    masked_immediate,
                    None,
                    operation,
                )
            return None
    source_slot = _previous_stack_load_for_register_8616(insns, index, reg_id)
    indexed_source = None
    if source_slot is None:
        indexed_source = _previous_indexed_pointer_load_for_register_8616(insns, index, reg_id)
    if source_slot is None and indexed_source is None:
        return None
    if indexed_source is not None:
        source_base_offset, source_index_offset, source_index_scale, source_width = indexed_source
        if source_width != width:
            return None
        return DirectStackUpdateFact8616(
            offset,
            int(width),
            sign,
            ins_addr,
            DirectStackUpdateSourceKind8616.INDEXED_POINTER,
            None,
            None,
            operation,
            source_base_offset,
            source_index_offset,
            source_index_scale,
        )
    assert source_slot is not None
    source_offset, source_width = source_slot
    if source_width != width:
        return None
    return DirectStackUpdateFact8616(
        offset,
        int(width),
        sign,
        ins_addr,
        DirectStackUpdateSourceKind8616.STACK_SLOT,
        None,
        source_offset,
        operation,
    )


@cython.ccall
def _arith_stack_update_fact_8616(
    insns: StructuredAstValue, index: cython.longlong, insn: StructuredAstValue, operands: StructuredAstValue
) -> DirectStackUpdateFact8616 | None:
    """Recover an ADD/SUB/OR/SAL/SHL/SHR stack arithmetic update."""
    ins_addr: object
    insn_id: object
    operation: object
    reg_id: object
    slot: object
    source_type: object
    insn_id = getattr(insn, "id", None)
    if insn_id not in {
        X86_INS_ADD,
        X86_INS_SUB,
        X86_INS_OR,
        X86_INS_SAL,
        X86_INS_SHL,
        X86_INS_SHR,
    } or len(operands) != 2:
        return None
    slot = _stack_mem_operand_offset_width_8616(operands[0])
    if slot is None:
        return None
    offset, width = slot
    ins_addr = getattr(insn, "address", None)
    if not isinstance(offset, int) or not isinstance(ins_addr, int):
        return None
    operation = {
        X86_INS_OR: DirectStackUpdateOp8616.OR,
        X86_INS_SAL: DirectStackUpdateOp8616.SHIFT_LEFT,
        X86_INS_SHL: DirectStackUpdateOp8616.SHIFT_LEFT,
        X86_INS_SHR: DirectStackUpdateOp8616.SHIFT_RIGHT,
    }.get(insn_id, DirectStackUpdateOp8616.ARITHMETIC)
    sign = -1 if operator.eq(insn_id, X86_INS_SUB) else 1
    source = operands[1]
    source_type = getattr(source, "type", None)
    if operator.eq(source_type, X86_OP_IMM):
        return _arith_immediate_update_fact_8616(source, offset, width, sign, ins_addr, operation)
    if operator.ne(source_type, X86_OP_REG):
        return None
    reg_id = getattr(source, "reg", None)
    if not isinstance(reg_id, int):
        return None
    return _arith_reg_update_fact_8616(insns, index, reg_id, offset, width, sign, ins_addr, operation)


@cython.ccall
def _stack_update_fact_at_8616(
    insns: StructuredAstValue, index: cython.longlong, insn: StructuredAstValue
) -> DirectStackUpdateFact8616 | None:
    """Collect the stack-update fact for one instruction, if any."""
    fact: object
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    fact = _mov_stack_update_fact_8616(insns, index, insn, operands)
    if fact is None:
        fact = _incdec_stack_update_fact_8616(insn, operands)
    if fact is None:
        fact = _arith_stack_update_fact_8616(insns, index, insn, operands)
    return fact


@cython.ccall
def _direct_stack_update_instruction_facts_8616(
    project: StructuredAstValue,
    function: StructuredAstValue,
) -> object:
    """Collect binary-proven BP-relative stack update facts."""
    cached: object
    fact: object
    insn: object
    block: object
    index: object
    wrapper: object
    cached = getattr(function, "_inertia_direct_stack_update_instruction_facts_8616", None)
    if isinstance(cached, tuple) and cached:
        return cached
    facts: list[DirectStackUpdateFact8616] = []
    for block in _direct_global_update_blocks_8616(project, function):
        insns = _capstone_insns_for_direct_global_update_8616(project, block)
        for index, wrapper in enumerate(insns):
            insn = getattr(wrapper, "insn", wrapper)
            fact = _stack_update_fact_at_8616(insns, index, insn)
            if fact is not None:
                facts.append(fact)
    result = tuple(dict.fromkeys(facts))
    with contextlib.suppress(Exception):
        function._inertia_direct_stack_update_instruction_facts_8616 = result
    return result


@cython.ccall
def _previous_incdec_stack_update_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
    width: cython.longlong,
    update_operands: StructuredAstValue,
    update_id: StructuredAstValue,
) -> object:
    """Recover the loaded-slot offset carried through a register INC/DEC."""
    loaded: object
    if len(update_operands) != 1:
        return None
    target = update_operands[0]
    if operator.ne(getattr(target, "type", None), X86_OP_REG) or operator.ne(getattr(target, "reg", None), reg_id):
        return None
    loaded = _previous_stack_load_for_register_8616(insns, index - 1, reg_id)
    if loaded is None:
        return None
    source_offset, source_width = loaded
    if source_width != width:
        return None
    return source_offset, 1 if update_id == X86_INS_INC else -1


@cython.ccall
def _previous_register_stack_update_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
    width: cython.longlong,
) -> object:
    """Recover stack-slot arithmetic carried through a register before a store."""
    loaded: object
    update: object
    update_id: object
    value: object
    if index < 2 or width not in {1, 2}:
        return None
    update = getattr(insns[index - 1], "insn", insns[index - 1])
    update_operands = _boundary_tuple_8616(getattr(update, "operands", ()) or ())
    update_id = getattr(update, "id", None)
    if update_id in {X86_INS_INC, X86_INS_DEC}:
        return _previous_incdec_stack_update_8616(insns, index, reg_id, width, update_operands, update_id)
    if update_id not in {X86_INS_ADD, X86_INS_SUB} or len(update_operands) != 2:
        return None
    target, source = update_operands
    if operator.ne(getattr(target, "type", None), X86_OP_REG) or operator.ne(getattr(target, "reg", None), reg_id):
        return None
    if operator.ne(getattr(source, "type", None), X86_OP_IMM):
        return None
    value = getattr(source, "imm", None)
    if not isinstance(value, int):
        return None
    loaded = _previous_stack_load_for_register_8616(insns, index - 1, reg_id)
    if loaded is None:
        return None
    source_offset, source_width = loaded
    if source_width != width:
        return None
    delta = abs(int(value))
    if operator.eq(update_id, X86_INS_SUB):
        delta = -delta
    return source_offset, delta


@cython.ccall
def proven_wide_stack_pair_low_offset_8616(high_expr: object, low_expr: object) -> int | None:
    """Return the low stack offset only when widening proves one logical pair."""
    if not isinstance(high_expr, structured_c.CVariable) or not isinstance(low_expr, structured_c.CVariable):
        return None
    high_variable = high_expr.variable
    low_variable = low_expr.variable
    if not isinstance(high_variable, SimStackVariable) or not isinstance(low_variable, SimStackVariable):
        return None
    low_offset = low_variable.offset
    if not isinstance(low_offset, int):
        return None
    proof = prove_adjacent_storage_slices(low_expr, high_expr)
    return low_offset if proof.ok else None


@cython.ccall
def _direct_stack_move_forget_register_8616(
    reg_state: object,
    reg_name: object,
) -> None:
    if not isinstance(reg_name, str) or not reg_name:
        return
    reg_state.pop(reg_name, None)
    if reg_name == "al":
        reg_state.pop("ax", None)
        reg_state.pop("eax", None)
    elif reg_name in {"ax", "eax"}:
        reg_state.pop("al", None)


@cython.dataclasses.dataclass
class _SegmentedRegTrace8616:
    """Replay one block's register provenance for segmented-memory sources."""

    insns: object
    index: cython.longlong
    reg_id: cython.longlong
    reg_state: object = field(default_factory=dict)
    target_reg_name: object = None

    @cython.ccall
    def _mov_mem_base_value_8616(
        self, insn: StructuredAstValue, src: StructuredAstValue, dst_name: object
    ) -> object:
        """Resolve the index offset/shift proven by the memory base register."""
        base_name: object
        base_value: object
        mem: object
        mem = getattr(src, "mem", None)
        if mem is None:
            return None
        base_name = _direct_stack_move_register_name_8616(insn, getattr(mem, "base", None))
        if base_name is None:
            return None
        base_value = self.reg_state.get(base_name)
        if base_value is None:
            return None
        if base_value.kind is DirectStackRegisterValueKind8616.STACK_SLOT:
            return base_value.stack_offset, 0
        if (
            base_value.kind is DirectStackRegisterValueKind8616.STACK_SLOT_EXPR
            and base_value.source_op is DirectStackMoveExpressionOp8616.SHL
        ):
            if base_value.source_immediate is None:
                return None
            return base_value.stack_offset, base_value.source_immediate
        return None

    @cython.ccall
    def _mov_mem_src_8616(
        self, insn: StructuredAstValue, dst: StructuredAstValue, src: StructuredAstValue, dst_name: object
    ) -> None:
        """Track a memory load into a register: stack slot or segmented access."""
        access_width: object
        base_ref: object
        displacement: object
        mem: object
        segment_name: object
        stack_slot: object
        stack_slot = _stack_mem_operand_offset_width_8616(src)
        if stack_slot is not None:
            source_offset, source_width = stack_slot
            self.reg_state[dst_name] = DirectStackRegisterValue8616(
                DirectStackRegisterValueKind8616.STACK_SLOT,
                stack_offset=source_offset,
                width=source_width,
            )
            return
        base_ref = self._mov_mem_base_value_8616(insn, src, dst_name)
        if base_ref is None:
            _direct_stack_move_forget_register_8616(self.reg_state, dst_name)
            return
        index_offset, index_shift = base_ref
        mem = getattr(src, "mem", None)
        segment_name = _direct_stack_move_segment_name_8616(insn, getattr(mem, "segment", None))
        displacement = getattr(mem, "disp", None)
        access_width = getattr(src, "size", None)
        if (
            segment_name is None
            or not isinstance(displacement, int)
            or not isinstance(index_offset, int)
            or not isinstance(index_shift, int)
            or access_width not in {1, 2}
        ):
            _direct_stack_move_forget_register_8616(self.reg_state, dst_name)
            return
        self.reg_state[dst_name] = DirectStackRegisterValue8616(
            DirectStackRegisterValueKind8616.SEGMENTED_MEMORY,
            width=int(getattr(dst, "size", 0) or access_width),
            segment_name=segment_name,
            displacement=int(displacement),
            index_stack_offset=int(index_offset),
            index_shift=int(index_shift),
            access_width=int(access_width),
        )

    @cython.ccall
    def _mov_insn_8616(self, pos: cython.longlong, insn: StructuredAstValue, operands: StructuredAstValue) -> cython.bint:
        """Track one MOV's register destination; False when not a reg-dst MOV."""
        dst_name: object
        src_name: object
        src_value: object
        if operator.ne(getattr(insn, "id", None), X86_INS_MOV) or len(operands) != 2:
            return False
        dst, src = operands
        if operator.ne(getattr(dst, "type", None), X86_OP_REG):
            return True
        dst_name = _direct_stack_move_register_name_8616(insn, getattr(dst, "reg", None))
        if dst_name is None:
            return True
        if operator.eq(pos, self.index - 1) and operator.eq(getattr(dst, "reg", None), self.reg_id):
            self.target_reg_name = dst_name
        if operator.eq(getattr(src, "type", None), X86_OP_MEM):
            self._mov_mem_src_8616(insn, dst, src, dst_name)
            return True
        if operator.eq(getattr(src, "type", None), X86_OP_REG):
            src_name = _direct_stack_move_register_name_8616(insn, getattr(src, "reg", None))
            if src_name is None:
                _direct_stack_move_forget_register_8616(self.reg_state, dst_name)
                return True
            src_value = self.reg_state.get(src_name)
            if src_value is not None:
                self.reg_state[dst_name] = src_value
            else:
                _direct_stack_move_forget_register_8616(self.reg_state, dst_name)
            return True
        _direct_stack_move_forget_register_8616(self.reg_state, dst_name)
        return True

    @cython.ccall
    def _shift_insn_8616(self, insn: StructuredAstValue, operands: StructuredAstValue) -> cython.bint:
        """Track a SHL/SAL applied to a stack-slot-proven register."""
        immediate: object
        previous: object
        reg_name: object
        if getattr(insn, "id", None) not in {X86_INS_SHL, X86_INS_SAL} or len(operands) != 2:
            return False
        dst, amount = operands
        if operator.ne(getattr(dst, "type", None), X86_OP_REG) or operator.ne(getattr(amount, "type", None), X86_OP_IMM):
            return True
        reg_name = _direct_stack_move_register_name_8616(insn, getattr(dst, "reg", None))
        if reg_name is None:
            return True
        immediate = getattr(amount, "imm", None)
        previous = self.reg_state.get(reg_name)
        if (
            previous is not None
            and previous.kind is DirectStackRegisterValueKind8616.STACK_SLOT
            and isinstance(immediate, int)
            and immediate >= 0
        ):
            self.reg_state[reg_name] = DirectStackRegisterValue8616(
                DirectStackRegisterValueKind8616.STACK_SLOT_EXPR,
                stack_offset=previous.stack_offset,
                width=previous.width,
                source_op=DirectStackMoveExpressionOp8616.SHL,
                source_immediate=int(immediate),
            )
        else:
            _direct_stack_move_forget_register_8616(self.reg_state, reg_name)
        return True

    @cython.ccall
    def _cbw_insn_8616(self, insn: StructuredAstValue) -> cython.bint:
        """Promote a segmented al value through CBW/CWDE sign extension."""
        al_value: object
        if getattr(insn, "id", None) not in {X86_INS_CBW, X86_INS_CWDE}:
            return False
        al_value = self.reg_state.get("al")
        if al_value is not None and al_value.kind is DirectStackRegisterValueKind8616.SEGMENTED_MEMORY:
            promoted = DirectStackRegisterValue8616(
                DirectStackRegisterValueKind8616.SEGMENTED_MEMORY,
                width=2,
                segment_name=al_value.segment_name,
                displacement=al_value.displacement,
                index_stack_offset=al_value.index_stack_offset,
                index_shift=al_value.index_shift,
                access_width=al_value.access_width,
                sign_extend=True,
            )
            self.reg_state["ax"] = promoted
            self.reg_state["eax"] = promoted
        else:
            self.reg_state.pop("ax", None)
            self.reg_state.pop("eax", None)
        return True

    @cython.ccall
    def scan_8616(self) -> DirectStackRegisterValue8616 | None:
        """Replay the block prefix and return the segmented source value."""
        insn: object
        last: object
        value: object
        for pos in range(self.index):
            insn = getattr(self.insns[pos], "insn", self.insns[pos])
            operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
            if self._mov_insn_8616(pos, insn, operands):
                continue
            if self._shift_insn_8616(insn, operands):
                continue
            if self._cbw_insn_8616(insn):
                continue
            if operands and operator.eq(getattr(operands[0], "type", None), X86_OP_REG):
                reg_name = _direct_stack_move_register_name_8616(insn, getattr(operands[0], "reg", None))
                _direct_stack_move_forget_register_8616(self.reg_state, reg_name)
        if self.target_reg_name is None:
            last = getattr(self.insns[self.index], "insn", self.insns[self.index])
            self.target_reg_name = _direct_stack_move_register_name_8616(last, self.reg_id)
        if self.target_reg_name is None:
            return None
        value = self.reg_state.get(self.target_reg_name)
        if value is None or value.kind is not DirectStackRegisterValueKind8616.SEGMENTED_MEMORY:
            return None
        return value


@cython.ccall
def _direct_stack_move_segmented_source_for_register_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
) -> DirectStackRegisterValue8616 | None:
    """Recover a register value proven by prior instructions in the same block.

    This deliberately tracks a narrow set of pure register transfers used by
    MS C real-mode code:
    stack slot -> index register -> shifted index -> DS/ES/SS memory byte/word
    load -> optional sign extension -> BP-relative stack store.
    Unknown writes erase provenance instead of guessing.
    """
    if index <= 0:
        return None
    return _SegmentedRegTrace8616(insns=insns, index=index, reg_id=reg_id).scan_8616()


@cython.ccall
def _direct_global_mem_operand_offset_width_8616(operand: StructuredAstValue) -> object:
    """Return global displacement/width for a direct memory operand."""
    base: object
    displacement: object
    index: object
    mem: object
    width: object
    if operator.ne(getattr(operand, "type", None), X86_OP_MEM):
        return None
    mem = getattr(operand, "mem", None)
    if mem is None:
        return None
    base = getattr(mem, "base", X86_REG_INVALID)
    index = getattr(mem, "index", X86_REG_INVALID)
    displacement = getattr(mem, "disp", None)
    width = getattr(operand, "size", None)
    if base not in {0, X86_REG_INVALID} or index not in {0, X86_REG_INVALID}:
        return None
    if not isinstance(displacement, int) or width not in {1, 2, 4}:
        return None
    return displacement & 0xFFFF, int(width)


@cython.ccall
def _neg_sub_ax_global_displacement_8616(
    neg_insn: StructuredAstValue, sub_insn: StructuredAstValue
) -> int | None:
    """Return the global displacement for a ``sub ax, [global]; neg ax`` pair."""
    global_slot: object
    if operator.ne(getattr(neg_insn, "id", None), X86_INS_NEG):
        return None
    neg_operands = _boundary_tuple_8616(getattr(neg_insn, "operands", ()) or ())
    if len(neg_operands) != 1 or _direct_stack_move_register_name_8616(
        neg_insn, getattr(neg_operands[0], "reg", None)
    ) not in {"ax", "eax"}:
        return None
    if operator.ne(getattr(sub_insn, "id", None), X86_INS_SUB):
        return None
    sub_operands = _boundary_tuple_8616(getattr(sub_insn, "operands", ()) or ())
    if len(sub_operands) != 2:
        return None
    if _direct_stack_move_register_name_8616(sub_insn, getattr(sub_operands[0], "reg", None)) not in {"ax", "eax"}:
        return None
    global_slot = _direct_global_mem_operand_offset_width_8616(sub_operands[1])
    if global_slot is None:
        return None
    global_displacement, global_width = global_slot
    return global_displacement if global_width == 2 else None


@cython.ccall
def _previous_global_minus_segmented_source_for_register_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
) -> object:
    """Recover AX = global - signext(indexed byte global) before a BP store."""
    cbw_insn: object
    global_displacement: object
    neg_insn: object
    segmented_source: object
    store: object
    sub_insn: object
    if index < 4:
        return None
    store = getattr(insns[index], "insn", insns[index])
    target_reg_name = _direct_stack_move_register_name_8616(store, reg_id)
    if target_reg_name not in {"ax", "eax"}:
        return None

    neg_insn = getattr(insns[index - 1], "insn", insns[index - 1])
    sub_insn = getattr(insns[index - 2], "insn", insns[index - 2])
    cbw_insn = getattr(insns[index - 3], "insn", insns[index - 3])
    global_displacement = _neg_sub_ax_global_displacement_8616(neg_insn, sub_insn)
    if global_displacement is None:
        return None
    if getattr(cbw_insn, "id", None) not in {X86_INS_CBW, X86_INS_CWDE}:
        return None

    segmented_source = _direct_stack_move_segmented_source_for_register_8616(insns, index - 2, reg_id)
    if segmented_source is None or segmented_source.access_width != 1:
        return None
    return global_displacement, segmented_source


@cython.ccall
def _previous_stack_load_for_register_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong
) -> object:
    prev: object
    if index <= 0:
        return None
    prev = getattr(insns[index - 1], "insn", insns[index - 1])
    if operator.ne(getattr(prev, "id", None), X86_INS_MOV):
        return None
    operands = _boundary_tuple_8616(getattr(prev, "operands", ()) or ())
    if len(operands) != 2:
        return None
    dst, src = operands
    if operator.ne(getattr(dst, "type", None), X86_OP_REG) or operator.ne(getattr(dst, "reg", None), reg_id):
        return None
    return _stack_mem_operand_offset_width_8616(src)


@cython.ccall
def _previous_register_immediate_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong
) -> int | None:
    """Return an immediate moved into ``reg_id`` immediately before ``index``."""
    previous: object
    if index <= 0:
        return None
    previous = getattr(insns[index - 1], "insn", insns[index - 1])
    if operator.ne(getattr(previous, "id", None), X86_INS_MOV):
        return None
    operands = _boundary_tuple_8616(getattr(previous, "operands", ()) or ())
    if len(operands) != 2:
        return None
    destination, source = operands
    if operator.ne(getattr(destination, "type", None), X86_OP_REG) or operator.ne(getattr(destination, "reg", None), reg_id):
        return None
    immediate = getattr(source, "imm", None) if operator.eq(getattr(source, "type", None), X86_OP_IMM) else None
    return int(immediate) if isinstance(immediate, int) else None


@cython.ccall
def _previous_binary_stack_expr_for_register_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
    width: cython.longlong,
) -> object:
    """Recover a directly preceding stack-load plus stack arithmetic value."""
    arithmetic: object
    arithmetic_id: object
    lhs_slot: object
    rhs_slot: object
    if index < 2:
        return None
    arithmetic = getattr(insns[index - 1], "insn", insns[index - 1])
    arithmetic_id = getattr(arithmetic, "id", None)
    if arithmetic_id not in {X86_INS_ADD, X86_INS_SUB}:
        return None
    arithmetic_operands = _boundary_tuple_8616(getattr(arithmetic, "operands", ()) or ())
    if len(arithmetic_operands) != 2 or not _register_operand_is_8616(arithmetic_operands[0], reg_id):
        return None
    rhs_slot = _stack_mem_operand_offset_width_8616(arithmetic_operands[1])
    lhs_slot = _previous_stack_load_for_register_8616(insns, index - 1, reg_id)
    if lhs_slot is None or rhs_slot is None:
        return None
    lhs_offset, lhs_width = lhs_slot
    rhs_offset, rhs_width = rhs_slot
    if lhs_width != width or rhs_width != width:
        return None
    operation = (
        DirectStackMoveExpressionOp8616.ADD
        if operator.eq(arithmetic_id, X86_INS_ADD)
        else DirectStackMoveExpressionOp8616.SUB
    )
    return lhs_offset, rhs_offset, operation


@cython.ccall
def _previous_signed_byte_stack_load_for_register_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong, width: cython.longlong
) -> object:
    load: object
    loaded: object
    sign_extend: object
    if reg_id != X86_REG_AX or width != 2 or index <= 1:
        return None
    sign_extend = getattr(insns[index - 1], "insn", insns[index - 1])
    if getattr(sign_extend, "id", None) not in {X86_INS_CBW, X86_INS_CWDE}:
        return None
    load = getattr(insns[index - 2], "insn", insns[index - 2])
    if operator.ne(getattr(load, "id", None), X86_INS_MOV):
        return None
    operands = _boundary_tuple_8616(getattr(load, "operands", ()) or ())
    if len(operands) != 2:
        return None
    dst, src = operands
    if not _register_operand_is_8616(dst, X86_REG_AL):
        return None
    loaded = _stack_mem_operand_offset_width_8616(src)
    if loaded is None:
        return None
    source_offset, source_width = loaded
    if source_width != 1:
        return None
    return source_offset, source_width


@cython.ccall
def _previous_stack_index_for_register_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
) -> DirectStackIndexFact8616 | None:
    """Recover a stack-backed logical index and its proven byte scale."""
    insn: object
    insn_id: object
    loaded: object
    previous_loaded: object
    cursor = index - 1
    while cursor >= 0:
        insn = getattr(insns[cursor], "insn", insns[cursor])
        operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
        if not operands:
            cursor -= 1
            continue
        dst = operands[0]
        if operator.ne(getattr(dst, "type", None), X86_OP_REG) or operator.ne(getattr(dst, "reg", None), reg_id):
            cursor -= 1
            continue
        insn_id = getattr(insn, "id", None)
        if operator.eq(insn_id, X86_INS_MOV) and len(operands) == 2:
            loaded = _stack_mem_operand_offset_width_8616(operands[1])
            if loaded is None:
                return None
            offset, width = loaded
            return DirectStackIndexFact8616(offset, width, 1)
        if insn_id in {X86_INS_SAL, X86_INS_SHL} and len(operands) == 2:
            amount = operands[1]
            if operator.ne(getattr(amount, "type", None), X86_OP_IMM) or getattr(amount, "imm", None) != 1:
                return None
            previous_loaded = _previous_stack_index_for_register_8616(insns, cursor, reg_id)
            if previous_loaded is None:
                return None
            return replace(previous_loaded, byte_scale=previous_loaded.byte_scale * 2)
        return None
    return None


@cython.ccall
def _previous_indexed_stack_load_for_register_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
) -> DirectStackIndexedLoadFact8616 | None:
    """Recover the nearest unmodified register load from a BP-indexed stack object."""
    index_fact: object
    indexed_load: object
    insn: object
    cursor = index - 1
    while cursor >= 0:
        insn = getattr(insns[cursor], "insn", insns[cursor])
        operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
        if not operands or not _register_operand_is_8616(operands[0], reg_id):
            cursor -= 1
            continue
        if operator.ne(getattr(insn, "id", None), X86_INS_MOV) or len(operands) != 2:
            return None
        indexed_load = _indexed_stack_mem_operand_8616(operands[1])
        if indexed_load is None:
            return None
        base_offset, access_width, index_reg, memory_scale = indexed_load
        index_fact = _previous_stack_index_for_register_8616(insns, cursor, index_reg)
        if index_fact is None:
            return None
        return DirectStackIndexedLoadFact8616(
            base_offset=base_offset,
            access_width=access_width,
            index=replace(
                index_fact,
                byte_scale=index_fact.byte_scale * memory_scale,
            ),
        )
    return None


@cython.ccall
def _signed_halving_insns_match_8616(
    sign_extend: StructuredAstValue, subtract: StructuredAstValue, shift: StructuredAstValue
) -> cython.bint:
    """Check the ``cwd; sub ax,dx; sar ax,1`` signed-halving idiom."""
    if getattr(sign_extend, "id", None) not in {X86_INS_CWD, X86_INS_CDQ}:
        return False
    if operator.ne(getattr(subtract, "id", None), X86_INS_SUB):
        return False
    sub_operands = _boundary_tuple_8616(getattr(subtract, "operands", ()) or ())
    if len(sub_operands) != 2:
        return False
    if not _register_operand_is_8616(sub_operands[0], X86_REG_AX):
        return False
    if not _register_operand_is_8616(sub_operands[1], X86_REG_DX):
        return False
    if operator.ne(getattr(shift, "id", None), X86_INS_SAR):
        return False
    shift_operands = _boundary_tuple_8616(getattr(shift, "operands", ()) or ())
    if len(shift_operands) != 2:
        return False
    dst, amount = shift_operands
    if not _register_operand_is_8616(dst, X86_REG_AX):
        return False
    return operator.eq(getattr(amount, "type", None), X86_OP_IMM) and getattr(amount, "imm", None) == 1


def _indexed_mem_base_index_regs_8616(src: StructuredAstValue) -> object:
    """Return (base, index) register ids for a disp-less ``[base+index]`` operand."""
    mem: object
    mem = getattr(src, "mem", None)
    if mem is None:
        return None
    regs = _boundary_tuple_8616(
        reg
        for reg in iter((getattr(mem, "base", X86_REG_INVALID), getattr(mem, "index", X86_REG_INVALID)))
        if isinstance(reg, int) and reg not in {0, X86_REG_INVALID}
    )
    if len(regs) != 2 or getattr(mem, "disp", 0) not in {0, None}:
        return None
    return regs


@cython.ccall
def _mov_cx_immediate_8616(insn: StructuredAstValue) -> int | None:
    """Return the nonzero immediate loaded into CX, or None."""
    imm: object
    if operator.ne(getattr(insn, "id", None), X86_INS_MOV):
        return None
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    if len(operands) != 2 or not _register_operand_is_8616(operands[0], X86_REG_CX):
        return None
    if operator.ne(getattr(operands[1], "type", None), X86_OP_IMM):
        return None
    imm = getattr(operands[1], "imm", None)
    return imm if isinstance(imm, int) and imm != 0 else None


@cython.ccall
def _mov_ax_stack_source_8616(insn: StructuredAstValue, width: cython.longlong) -> int | None:
    """Return the BP stack source offset for ``mov ax, [bp+off]``, or None."""
    source: object
    if operator.ne(getattr(insn, "id", None), X86_INS_MOV):
        return None
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    if len(operands) != 2 or not _register_operand_is_8616(operands[0], X86_REG_AX):
        return None
    source = _stack_mem_operand_offset_width_8616(operands[1])
    if source is None:
        return None
    source_offset, source_width = source
    return source_offset if source_width == width else None


@cython.ccall
def _indexed_pointer_reg_facts_8616(
    insns: object, index: cython.longlong, regs: StructuredAstValue
) -> object:
    """Resolve stack-index facts for both [base+index] registers."""
    fact: object
    mem_reg: object
    reg_facts: list[tuple[cython.longlong, cython.longlong, cython.longlong, cython.longlong]] = []
    for mem_reg in regs:
        fact = _previous_stack_index_for_register_8616(insns, index - 1, mem_reg)
        if fact is None:
            return None
        reg_facts.append((mem_reg, fact.stack_offset, fact.width, fact.byte_scale))
    return reg_facts


@cython.ccall
def _previous_indexed_pointer_load_for_register_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
) -> object:
    access_width: object
    prev: object
    reg_facts: object
    regs: object
    if index <= 0:
        return None
    prev = getattr(insns[index - 1], "insn", insns[index - 1])
    if operator.ne(getattr(prev, "id", None), X86_INS_MOV):
        return None
    operands = _boundary_tuple_8616(getattr(prev, "operands", ()) or ())
    if len(operands) != 2:
        return None
    dst, src = operands
    if operator.ne(getattr(dst, "type", None), X86_OP_REG) or operator.ne(getattr(dst, "reg", None), reg_id):
        return None
    if operator.ne(getattr(src, "type", None), X86_OP_MEM):
        return None
    access_width = getattr(src, "size", None)
    if access_width not in {1, 2}:
        return None
    regs = _indexed_mem_base_index_regs_8616(src)
    if regs is None:
        return None
    reg_facts = _indexed_pointer_reg_facts_8616(insns, index, regs)
    if reg_facts is None:
        return None
    pointer_candidates = [item for item in iter(reg_facts) if item[1] > 0 and item[3] == 1]
    index_candidates = [item for item in iter(reg_facts) if item[1] < 0 and operator.eq(item[3], access_width)]
    if len(pointer_candidates) != 1 or len(index_candidates) != 1:
        return None
    _ptr_reg, pointer_offset, _pointer_width, _pointer_scale = pointer_candidates[0]
    _idx_reg, index_offset, _index_width, index_scale = index_candidates[0]
    return pointer_offset, index_offset, int(index_scale), int(access_width)


@cython.ccall
def _previous_shifted_stack_load_for_register_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong, width: cython.longlong
) -> object:
    immediate: object
    shift: object
    source: object
    if index <= 1:
        return None
    shift = getattr(insns[index - 1], "insn", insns[index - 1])
    if getattr(shift, "id", None) not in {X86_INS_SAL, X86_INS_SHL}:
        return None
    operands = _boundary_tuple_8616(getattr(shift, "operands", ()) or ())
    if len(operands) != 2:
        return None
    dst, amount = operands
    if operator.ne(getattr(dst, "type", None), X86_OP_REG) or operator.ne(getattr(dst, "reg", None), reg_id):
        return None
    if operator.ne(getattr(amount, "type", None), X86_OP_IMM):
        return None
    immediate = getattr(amount, "imm", None)
    if not isinstance(immediate, int) or immediate < 0 or immediate >= width * 8:
        return None
    source = _previous_stack_load_for_register_8616(insns, index - 1, reg_id)
    if source is None:
        return None
    source_offset, source_width = source
    if source_width != width:
        return None
    return source_offset, immediate, DirectStackMoveExpressionOp8616.SHL


@cython.ccall
def _previous_signed_half_stack_load_for_register_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong, width: cython.longlong
) -> object:
    """Recover MS C signed /2 lowering feeding a direct stack store.

    MS C emits signed division by two as:
    ``mov ax, [bp+off]; cwd/cdq; sub ax, dx; sar ax, 1; mov [bp+dst], ax``.
    The store is a semantic stack-slot assignment and must be materialized
    before later uses of the destination local.
    """
    source: object
    if reg_id != X86_REG_AX or width != 2 or index <= 3:
        return None
    if not _signed_halving_insns_match_8616(
        getattr(insns[index - 3], "insn", insns[index - 3]),
        getattr(insns[index - 2], "insn", insns[index - 2]),
        getattr(insns[index - 1], "insn", insns[index - 1]),
    ):
        return None
    source = _previous_stack_load_for_register_8616(insns, index - 3, X86_REG_AX)
    if source is None:
        return None
    source_offset, source_width = source
    if source_width != width:
        return None
    return source_offset, 2, DirectStackMoveExpressionOp8616.SIGNED_DIV2


@cython.ccall
def _previous_stack_signed_idiv_const_for_register_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong, width: cython.longlong
) -> object:
    """Recover ``mov cx,K; mov ax,[bp+off]; cwd; idiv cx`` before a BP store."""
    const_load: object
    divide: object
    divisor: object
    sign_extend: object
    source_offset: object
    stack_load: object
    if reg_id != X86_REG_AX or width != 2 or index <= 3:
        return None
    const_load = getattr(insns[index - 4], "insn", insns[index - 4])
    stack_load = getattr(insns[index - 3], "insn", insns[index - 3])
    sign_extend = getattr(insns[index - 2], "insn", insns[index - 2])
    divide = getattr(insns[index - 1], "insn", insns[index - 1])
    divisor = _mov_cx_immediate_8616(const_load)
    if divisor is None:
        return None
    source_offset = _mov_ax_stack_source_8616(stack_load, width)
    if source_offset is None:
        return None
    if getattr(sign_extend, "id", None) not in {X86_INS_CWD, X86_INS_CDQ}:
        return None
    if operator.ne(getattr(divide, "id", None), X86_INS_IDIV):
        return None
    divide_operands = _boundary_tuple_8616(getattr(divide, "operands", ()) or ())
    if len(divide_operands) != 1 or not _register_operand_is_8616(divide_operands[0], X86_REG_CX):
        return None
    return source_offset, int(divisor), DirectStackMoveExpressionOp8616.SIGNED_DIV2


@cython.ccall
def _previous_global_signed_half_for_register_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong, width: cython.longlong
) -> object:
    """Recover ``mov ax, global; cwd; sub ax,dx; sar ax,1`` before a BP store."""
    global_slot: object
    load: object
    shift: object
    sign_extend: object
    subtract: object
    if reg_id != X86_REG_AX or width != 2 or index <= 3:
        return None
    load = getattr(insns[index - 4], "insn", insns[index - 4])
    sign_extend = getattr(insns[index - 3], "insn", insns[index - 3])
    subtract = getattr(insns[index - 2], "insn", insns[index - 2])
    shift = getattr(insns[index - 1], "insn", insns[index - 1])
    if operator.ne(getattr(load, "id", None), X86_INS_MOV):
        return None
    load_operands = _boundary_tuple_8616(getattr(load, "operands", ()) or ())
    if len(load_operands) != 2 or not _register_operand_is_8616(load_operands[0], X86_REG_AX):
        return None
    global_slot = _direct_global_mem_operand_offset_width_8616(load_operands[1])
    if global_slot is None:
        return None
    global_displacement, global_width = global_slot
    if global_width != width:
        return None
    if not _signed_halving_insns_match_8616(sign_extend, subtract, shift):
        return None
    return global_displacement, 2, DirectStackMoveExpressionOp8616.SIGNED_DIV2


@cython.ccall
def _previous_global_minus_stack_for_register_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong, width: cython.longlong
) -> object:
    """Recover ``mov ax, global; sub ax, [bp+off]`` before a BP store."""
    global_slot: object
    load: object
    source_slot: object
    subtract: object
    if reg_id != X86_REG_AX or width != 2 or index <= 1:
        return None
    subtract = getattr(insns[index - 1], "insn", insns[index - 1])
    load = getattr(insns[index - 2], "insn", insns[index - 2])
    if operator.ne(getattr(subtract, "id", None), X86_INS_SUB):
        return None
    sub_operands = _boundary_tuple_8616(getattr(subtract, "operands", ()) or ())
    if len(sub_operands) != 2 or not _register_operand_is_8616(sub_operands[0], X86_REG_AX):
        return None
    source_slot = _stack_mem_operand_offset_width_8616(sub_operands[1])
    if source_slot is None:
        return None
    source_offset, source_width = source_slot
    if source_width != width:
        return None
    if operator.ne(getattr(load, "id", None), X86_INS_MOV):
        return None
    load_operands = _boundary_tuple_8616(getattr(load, "operands", ()) or ())
    if len(load_operands) != 2 or not _register_operand_is_8616(load_operands[0], X86_REG_AX):
        return None
    global_slot = _direct_global_mem_operand_offset_width_8616(load_operands[1])
    if global_slot is None:
        return None
    global_displacement, global_width = global_slot
    if global_width != width:
        return None
    return global_displacement, source_offset


@cython.ccall
def _register_adjustment_before_8616(insn: StructuredAstValue, reg_id: cython.longlong) -> int | None:
    immediate: object
    insn_id: object
    insn_id = getattr(insn, "id", None)
    operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
    if operator.eq(insn_id, X86_INS_INC) and len(operands) == 1 and _register_operand_is_8616(operands[0], reg_id):
        return 1
    if operator.eq(insn_id, X86_INS_DEC) and len(operands) == 1 and _register_operand_is_8616(operands[0], reg_id):
        return -1
    if insn_id not in {X86_INS_ADD, X86_INS_SUB} or len(operands) != 2:
        return None
    if not _register_operand_is_8616(operands[0], reg_id):
        return None
    if operator.ne(getattr(operands[1], "type", None), X86_OP_IMM):
        return None
    immediate = getattr(operands[1], "imm", None)
    if not isinstance(immediate, int):
        return None
    return immediate if operator.eq(insn_id, X86_INS_ADD) else -immediate


@cython.ccall
def _previous_stack_load_with_adjust_for_register_8616(
    insns: object, index: cython.longlong, reg_id: cython.longlong, width: cython.longlong
) -> object:
    """Recover a stack load plus one adjustment across unrelated register setup."""
    adjusted: object
    adjustment: object
    direct: object
    insn: object
    insn_id: object
    if index <= 0:
        return None
    for cursor in range(index - 1, max(index - 9, -1), -1):
        insn = getattr(insns[cursor], "insn", insns[cursor])
        insn_id = getattr(insn, "id", None)
        if insn_id in {
            X86_INS_CALL,
            X86_INS_LCALL,
            X86_INS_IDIV,
            X86_INS_CBW,
            X86_INS_CWDE,
            X86_INS_CWD,
            X86_INS_CDQ,
        }:
            return None
        operands = _boundary_tuple_8616(getattr(insn, "operands", ()) or ())
        if not operands:
            continue
        if not _register_operand_is_8616(operands[0], reg_id):
            continue
        adjustment = _register_adjustment_before_8616(insn, reg_id)
        if adjustment is None:
            direct = _stack_mem_operand_offset_width_8616(operands[1]) if len(operands) == 2 else None
            if operator.ne(insn_id, X86_INS_MOV) or direct is None:
                return None
            source_offset, source_width = direct
            return (source_offset, 0, cursor) if source_width == width else None
        adjusted = _previous_stack_load_for_register_8616(insns, cursor, reg_id)
        if adjusted is None:
            return None
        source_offset, source_width = adjusted
        if source_width != width:
            return None
        return source_offset, adjustment, cursor - 1
    return None


@cython.ccall
def _previous_global_load_with_adjust_for_register_8616(
    insns: object,
    index: cython.longlong,
    reg_id: cython.longlong,
    width: cython.longlong,
) -> object:
    """Recover a direct global load with an optional register adjustment."""
    adjust_insn: object
    global_slot: object
    load_insn: object
    proven_adjustment: object
    if index <= 0:
        return None
    load_index = index - 1
    adjustment = 0
    if index > 1:
        adjust_insn = getattr(insns[index - 1], "insn", insns[index - 1])
        proven_adjustment = _register_adjustment_before_8616(adjust_insn, reg_id)
        if proven_adjustment is not None:
            adjustment = proven_adjustment
            load_index -= 1
    load_insn = getattr(insns[load_index], "insn", insns[load_index])
    operands = _boundary_tuple_8616(getattr(load_insn, "operands", ()) or ())
    if (
        operator.ne(getattr(load_insn, "id", None), X86_INS_MOV)
        or len(operands) != 2
        or not _register_operand_is_8616(operands[0], reg_id)
    ):
        return None
    global_slot = _direct_global_mem_operand_offset_width_8616(operands[1])
    if global_slot is None:
        return None
    displacement, source_width = global_slot
    return (displacement, adjustment) if source_width == width else None


@cython.ccall
def _register_operand_is_8616(operand: StructuredAstValue, reg_id: cython.longlong) -> cython.bint:
    return operator.eq(getattr(operand, "type", None), X86_OP_REG) and operator.eq(getattr(operand, "reg", None), reg_id)


@cython.ccall
def _direct_call_target_from_operand_8616(operand: StructuredAstValue) -> int | None:
    target: object
    if operator.ne(getattr(operand, "type", None), X86_OP_IMM):
        return None
    target = getattr(operand, "imm", None)
    return target if isinstance(target, int) else None


@cython.ccall
def _project_main_object_min_addr_8616(project: StructuredAstValue) -> int | None:
    loader: object
    main_object: object
    min_addr: object
    loader = getattr(project, "loader", None)
    main_object = getattr(loader, "main_object", None)
    min_addr = getattr(main_object, "min_addr", None)
    return int(min_addr) if isinstance(min_addr, int) else None


@cython.ccall
def _raw_call_target_candidates_8616(
    project: StructuredAstValue, target: cython.longlong
) -> object:
    """Build raw (project, address) candidates across coordinate spaces."""
    delta: object
    original_project: object
    candidate_project: object
    candidates: list[tuple[StructuredAstValue, cython.longlong]] = [(project, target)]
    delta = getattr(project, "_inertia_original_linear_delta", None)
    original_project = getattr(project, "_inertia_original_project", None)
    projects: list[StructuredAstValue] = [project]
    if original_project is not None:
        projects.append(original_project)
        candidates.append((original_project, target))
        if isinstance(delta, int) and delta:
            candidates.append((original_project, target + delta))
            rebased = target - delta
            if rebased >= 0:
                candidates.append((project, rebased))
    if 0 <= target <= 0xFFFF:
        for candidate_project in projects:
            image_base = _project_main_object_min_addr_8616(candidate_project)
            if isinstance(image_base, int):
                candidates.append((candidate_project, image_base + target))
    return candidates


@cython.ccall
def _dedup_call_target_candidates_8616(
    candidates: object, include_padding_aliases: cython.bint
) -> tuple[tuple[StructuredAstValue, cython.longlong], ...]:
    """Canonicalize padding aliases and deduplicate by (project, address)."""
    candidate_project: object
    candidate_target: object
    canonicalized_candidates: list[tuple[StructuredAstValue, cython.longlong]] = []
    for candidate_project, candidate_target in candidates:
        if include_padding_aliases:
            canonical_target = canonicalize_x86_16_padding_call_target_8616(
                candidate_project,
                candidate_target,
            )
            if (
                isinstance(canonical_target, int)
                and canonical_target != candidate_target
            ):
                canonicalized_candidates.append((candidate_project, canonical_target))
        canonicalized_candidates.append((candidate_project, candidate_target))
    deduped: list[tuple[StructuredAstValue, cython.longlong]] = []
    seen: set[tuple[cython.longlong, cython.longlong]] = set()
    for candidate_project, candidate_target in canonicalized_candidates:
        key = (id(candidate_project), int(candidate_target))
        if key in seen:
            continue
        seen.add(key)
        deduped.append((candidate_project, int(candidate_target)))
    return tuple(deduped)


@cython.ccall
def _direct_stack_move_call_target_candidates_8616(
    project: StructuredAstValue,
    target: cython.longlong,
    *,
    include_padding_aliases: cython.bint = True,
) -> object:
    """Return coordinate-space candidates for a direct stack code offset."""
    candidates = _raw_call_target_candidates_8616(project, int(target))
    return _dedup_call_target_candidates_8616(candidates, include_padding_aliases)


@cython.ccall
def _normalize_direct_stack_function_name_8616(raw_name: object) -> object:
    if not isinstance(raw_name, str):
        return None
    stripped = raw_name.strip()
    if not stripped:
        return None
    normalized = normalize_callee_name_8616(stripped.lstrip("_"))
    return normalized or stripped.lstrip("_")


@cython.ccall
def _direct_stack_function_target_8616(
    project: AngrProjectValue,
    target: cython.longlong,
    *,
    include_padding_aliases: cython.bint = True,
) -> DirectStackFunctionTarget8616 | None:
    """Resolve a direct stack code offset to typed function identity evidence."""
    functions: object
    label: object
    labels: object
    synthetic: object
    synthetic_globals: object
    candidate_project: object
    candidate_target: object
    for candidate_project, candidate_target in _direct_stack_move_call_target_candidates_8616(
        project,
        target,
        include_padding_aliases=include_padding_aliases,
    ):
        synthetic_globals = getattr(candidate_project, "_inertia_synthetic_globals", None)
        if isinstance(synthetic_globals, dict):
            synthetic = synthetic_globals.get(int(candidate_target))
            if isinstance(synthetic, tuple) and synthetic:
                name = _normalize_direct_stack_function_name_8616(
                    synthetic[0] if isinstance(synthetic[0], str) else None
                )
                if name:
                    return DirectStackFunctionTarget8616(
                        name=name,
                        addr=int(candidate_target),
                        evidence=DirectStackFunctionTargetEvidence8616.SYNTHETIC_GLOBAL,
                    )

        for labels in (
            getattr(getattr(candidate_project, "kb", None), "labels", None),
            getattr(getattr(candidate_project, "_inertia_lst_metadata", None), "code_labels", None),
        ):
            if labels is None:
                continue
            label = None
            with contextlib.suppress(Exception):
                label = labels.get(int(candidate_target))
            name = _normalize_direct_stack_function_name_8616(label if isinstance(label, str) else None)
            if name:
                return DirectStackFunctionTarget8616(
                    name=name,
                    addr=int(candidate_target),
                    evidence=DirectStackFunctionTargetEvidence8616.LABEL,
                )

        functions = getattr(getattr(candidate_project, "kb", None), "functions", None)
        callee = None
        if functions is not None:
            with contextlib.suppress(Exception):
                callee = functions.function(addr=int(candidate_target), create=False)
        name = _normalize_direct_stack_function_name_8616(getattr(callee, "name", None))
        if name:
            return DirectStackFunctionTarget8616(
                name=name,
                addr=int(candidate_target),
                evidence=DirectStackFunctionTargetEvidence8616.FUNCTION,
            )
    return None


@cython.ccall
def _callee_name_for_direct_stack_move_8616(
    project: AngrProjectValue, target: cython.longlong
) -> tuple[str, StructuredAstValue | None, cython.longlong]:
    functions: object
    label: object
    labels: object
    name: object
    resolved: object
    candidate_project: object
    candidate_target: object
    resolved = _direct_stack_function_target_8616(project, target)
    if resolved is not None:
        return resolved.name, None, resolved.addr
    for candidate_project, candidate_target in _direct_stack_move_call_target_candidates_8616(project, target):
        functions = getattr(getattr(candidate_project, "kb", None), "functions", None)
        callee = None
        if functions is not None:
            with contextlib.suppress(Exception):
                callee = functions.function(addr=int(candidate_target), create=False)
        name = getattr(callee, "name", None)
        if isinstance(name, str) and name:
            return name, callee, int(candidate_target)
        for labels in (
            getattr(getattr(candidate_project, "kb", None), "labels", None),
            getattr(getattr(candidate_project, "_inertia_lst_metadata", None), "code_labels", None),
        ):
            if labels is None:
                continue
            with contextlib.suppress(Exception):
                label = labels.get(int(candidate_target))
                if isinstance(label, str) and label.strip():
                    return label.lstrip("_"), callee, int(candidate_target)
    return f"sub_{int(target):x}", None, int(target)


@cython.ccall
def _is_stack_probe_helper_name_for_linear_lowering_8616(name: object) -> cython.bint:
    if not isinstance(name, str):
        return False
    lowered = name.strip().lower().lstrip("_")
    return lowered in {"anchkstk", "chkstk"}


@cython.ccall
def _callee_has_zero_args_8616(callee: StructuredAstValue, callee_name: object) -> cython.bint:
    """Return whether typed callee evidence proves an empty argument list."""
    args: object
    prototype: object
    prototype = getattr(callee, "prototype", None)
    args = getattr(prototype, "args", None)
    if isinstance(args, (list, tuple)):
        return len(args) == 0
    return callee_name.lstrip("_") in LOWERED_ZERO_ARG_RUNTIME_HELPER_DECLARATIONS_8616


@cython.ccall
def _call_has_nearby_stack_arg_setup_8616(insns: object, call_index: cython.longlong) -> cython.bint:
    insn: object
    for scan_index in range(max(0, call_index - 8), call_index):
        insn = getattr(insns[scan_index], "insn", insns[scan_index])
        if operator.eq(getattr(insn, "id", None), X86_INS_PUSH):
            return True
    return False


@cython.ccall
def _direct_zero_arg_call_before_8616(
    project: AngrProjectValue, insns: object, index: cython.longlong
) -> StructuredAstValue:
    call_addr: object
    call_insn: object
    call_target: object
    if index <= 0:
        return None
    call_index = index - 1
    call_insn = getattr(insns[call_index], "insn", insns[call_index])
    if getattr(call_insn, "id", None) not in {X86_INS_CALL, X86_INS_LCALL}:
        return None
    call_operands = _boundary_tuple_8616(getattr(call_insn, "operands", ()) or ())
    if len(call_operands) != 1:
        return None
    call_target = _direct_call_target_from_operand_8616(call_operands[0])
    if call_target is None:
        return None
    callee_name, callee, resolved_call_target = _callee_name_for_direct_stack_move_8616(project, call_target)
    if not _callee_has_zero_args_8616(callee, callee_name) and _call_has_nearby_stack_arg_setup_8616(
        insns,
        call_index,
    ):
        return None
    call_addr = getattr(call_insn, "address", None)
    if not isinstance(call_addr, int):
        return None
    return callee_name, resolved_call_target, call_addr


@cython.ccall
def _dx_stack_store_offset_8616(store: StructuredAstValue) -> int | None:
    """Return the destination offset of a ``mov [bp+dst], dx`` store."""
    dst_slot: object
    store_operands = _boundary_tuple_8616(getattr(store, "operands", ()) or ())
    if len(store_operands) != 2:
        return None
    dst_slot = _stack_mem_operand_offset_width_8616(store_operands[0])
    if dst_slot is None or not _register_operand_is_8616(store_operands[1], X86_REG_DX):
        return None
    dst_offset, dst_width = dst_slot
    return dst_offset if dst_width == 2 else None


@cython.ccall
def _idiv_divisor_reg_8616(idiv_insn: StructuredAstValue, sign_extend: StructuredAstValue) -> int | None:
    """Return the divisor register of a ``cwd; idiv r`` pair, or None."""
    divisor_reg: object
    if operator.ne(getattr(idiv_insn, "id", None), X86_INS_IDIV) or getattr(sign_extend, "id", None) not in {
        X86_INS_CWD,
        X86_INS_CDQ,
    }:
        return None
    idiv_operands = _boundary_tuple_8616(getattr(idiv_insn, "operands", ()) or ())
    if len(idiv_operands) != 1 or operator.ne(getattr(idiv_operands[0], "type", None), X86_OP_REG):
        return None
    divisor_reg = getattr(idiv_operands[0], "reg", None)
    return divisor_reg if isinstance(divisor_reg, int) else None


@cython.ccall
def _signed_idiv_remainder_stack_store_fact_at_8616(
    project: AngrProjectValue,
    insns: object,
    index: cython.longlong,
) -> DirectStackMoveFact8616 | None:
    call: object
    call_return_contract: object
    divisor: object
    divisor_reg: object
    dst_offset: object
    ins_addr: object
    store: object
    if index <= 3:
        return None
    store = getattr(insns[index], "insn", insns[index])
    dst_offset = _dx_stack_store_offset_8616(store)
    if dst_offset is None:
        return None

    divisor_reg = _idiv_divisor_reg_8616(
        getattr(insns[index - 1], "insn", insns[index - 1]),
        getattr(insns[index - 2], "insn", insns[index - 2]),
    )
    if divisor_reg is None:
        return None
    divisor = _previous_stack_load_with_adjust_for_register_8616(insns, index - 2, divisor_reg, 2)
    if divisor is None:
        return None
    divisor_offset, divisor_adjust, divisor_load_index = divisor
    call = _direct_zero_arg_call_before_8616(project, insns, divisor_load_index)
    if call is None:
        return None
    call_name, call_target, call_ins_addr = call
    ins_addr = getattr(store, "address", None)
    if not isinstance(ins_addr, int):
        return None
    call_return_contract = runtime_call_return_contract_8616(call_name)
    if call_return_contract is None:
        call_return_contract = binary_call_return_contract_8616(
            project,
            call_target,
        )
    return DirectStackMoveFact8616(
        dst_offset,
        2,
        DirectStackMoveSourceKind8616.SIGNED_IDIV_REMAINDER,
        ins_addr,
        source_offset=divisor_offset,
        source_op=DirectStackMoveExpressionOp8616.MOD,
        source_immediate=divisor_adjust,
        source_call_target=call_target,
        source_call_name=call_name,
        source_call_ins_addr=call_ins_addr,
        source_call_return_contract=call_return_contract,
    )


@cython.ccall
def _callsite_proves_zero_args_8616(
    callsite_inventory: object,
    call_ins_addr: StructuredAstValue,
    resolved_call_target: StructuredAstValue,
) -> cython.bint:
    """Check whether the callsite summary proves a zero-argument callee."""
    callsite_summary = (
        callsite_inventory.get(call_ins_addr)
        if isinstance(call_ins_addr, int) and callsite_inventory is not None
        else None
    )
    return (
        isinstance(callsite_summary, CallsiteSummary8616)
        and operator.eq(callsite_summary.callsite_addr, call_ins_addr)
        and operator.eq(callsite_summary.target_addr, resolved_call_target)
        and callsite_summary.arg_count == 0
        and not callsite_summary.arg_widths
        and callsite_summary.stack_cleanup == 0
    )


@cython.ccall
def _wide_call_arith_call_gate_8616(
    project: StructuredAstValue,
    insns: object,
    index: cython.longlong,
    callsite_inventory: Mapping[int, CallsiteSummary8616] | None,
) -> object:
    """Validate the call arm, returning (callee_name, call_target, call_addr) or a reason."""
    call_ins_addr: object
    call_insn: object
    call_target: object
    if index + 4 >= len(insns):
        return None
    call_insn = getattr(insns[index], "insn", insns[index])
    if getattr(call_insn, "id", None) not in {X86_INS_CALL, X86_INS_LCALL}:
        return None
    call_operands = _boundary_tuple_8616(getattr(call_insn, "operands", ()) or ())
    if len(call_operands) != 1:
        return "call_operand_count"
    call_target = _direct_call_target_from_operand_8616(call_operands[0])
    if call_target is None:
        return "call_target"
    callee_name, callee, resolved_call_target = _callee_name_for_direct_stack_move_8616(project, call_target)
    call_ins_addr = getattr(call_insn, "address", None)
    if not _callee_has_zero_args_8616(callee, callee_name) and not _callsite_proves_zero_args_8616(
        callsite_inventory, call_ins_addr, resolved_call_target
    ):
        return f"callee_not_zero_args:{callee_name}"
    return (callee_name, resolved_call_target, call_ins_addr)


@cython.ccall
def _wide_call_arith_gate_8616(
    insns: object, index: cython.longlong
) -> object:
    """Validate the ADD/ADC arm, returning (arg_offset, add_addr, adc_addr) or a reason."""
    adc_insn: object
    add_insn: object
    arg_hi: object
    arg_lo: object
    add_insn = getattr(insns[index + 1], "insn", insns[index + 1])
    adc_insn = getattr(insns[index + 2], "insn", insns[index + 2])
    if operator.ne(getattr(add_insn, "id", None), X86_INS_ADD) or operator.ne(getattr(adc_insn, "id", None), X86_INS_ADC):
        return "not_add_adc"
    add_operands = _boundary_tuple_8616(getattr(add_insn, "operands", ()) or ())
    adc_operands = _boundary_tuple_8616(getattr(adc_insn, "operands", ()) or ())
    if len(add_operands) != 2 or len(adc_operands) != 2:
        return "arith_operand_count"
    if not _register_operand_is_8616(add_operands[0], X86_REG_AX):
        return "add_dst_not_ax"
    if not _register_operand_is_8616(adc_operands[0], X86_REG_DX):
        return "adc_dst_not_dx"
    arg_lo = _stack_mem_operand_offset_width_8616(add_operands[1])
    arg_hi = _stack_mem_operand_offset_width_8616(adc_operands[1])
    if arg_lo is None or arg_hi is None:
        return "arg_not_stack"
    arg_offset, arg_width = arg_lo
    arg_hi_offset, arg_hi_width = arg_hi
    if arg_width != 2 or arg_hi_width != 2 or operator.ne(arg_hi_offset, arg_offset + 2):
        return "arg_not_wide_pair"
    return (arg_offset, getattr(add_insn, "address", None), getattr(adc_insn, "address", None))


@cython.ccall
def _wide_call_mov_gate_8616(
    insns: object, index: cython.longlong
) -> object:
    """Validate the MOV pair arm, returning (dst_offset, lo_addr, hi_addr) or a reason."""
    dst_hi: object
    dst_lo: object
    mov_hi: object
    mov_lo: object
    mov_lo = getattr(insns[index + 3], "insn", insns[index + 3])
    mov_hi = getattr(insns[index + 4], "insn", insns[index + 4])
    if operator.ne(getattr(mov_lo, "id", None), X86_INS_MOV) or operator.ne(getattr(mov_hi, "id", None), X86_INS_MOV):
        return "not_mov_pair"
    mov_lo_operands = _boundary_tuple_8616(getattr(mov_lo, "operands", ()) or ())
    mov_hi_operands = _boundary_tuple_8616(getattr(mov_hi, "operands", ()) or ())
    if len(mov_lo_operands) != 2 or len(mov_hi_operands) != 2:
        return "mov_operand_count"
    if not _register_operand_is_8616(mov_lo_operands[1], X86_REG_AX):
        return "mov_lo_src_not_ax"
    if not _register_operand_is_8616(mov_hi_operands[1], X86_REG_DX):
        return "mov_hi_src_not_dx"
    dst_lo = _stack_mem_operand_offset_width_8616(mov_lo_operands[0])
    dst_hi = _stack_mem_operand_offset_width_8616(mov_hi_operands[0])
    if dst_lo is None or dst_hi is None:
        return "dst_not_stack"
    dst_offset, dst_width = dst_lo
    dst_hi_offset, dst_hi_width = dst_hi
    if dst_width != 2 or dst_hi_width != 2 or operator.ne(dst_hi_offset, dst_offset + 2):
        return "dst_not_wide_pair"
    return (dst_offset, getattr(mov_lo, "address", None), getattr(mov_hi, "address", None))


def _wide_call_return_stack_arith_fact_at_8616(
    project: StructuredAstValue,
    insns: object,
    index: cython.longlong,
    callsite_inventory: Mapping[int, CallsiteSummary8616] | None = None,
) -> DirectStackMoveFact8616 | None:
    """Recover a stack-store fact for wide call-return arithmetic."""
    call_gate: object
    debug_stack_noise = bool(os.environ.get("INERTIA_DEBUG_STACK_NOISE"))

    def _debug_reject(reason: object) -> None:
        insn: object
        wrapper: object
        if not debug_stack_noise:
            return
        window = []
        for wrapper in insns[index : min(index + 5, len(insns))]:
            insn = getattr(wrapper, "insn", wrapper)
            window.append(
                (
                    getattr(insn, "address", None),
                    getattr(insn, "mnemonic", None),
                    getattr(insn, "op_str", None),
                )
            )
        log.warning("[wide-call-return-stack-arith] reject reason=%s index=%d window=%r", reason, index, tuple(window))

    call_gate = _wide_call_arith_call_gate_8616(project, insns, index, callsite_inventory)
    if not isinstance(call_gate, tuple):
        if call_gate is not None:
            _debug_reject(call_gate)
        return None
    callee_name, resolved_call_target, call_ins_addr = call_gate
    arith = _wide_call_arith_gate_8616(insns, index)
    if not isinstance(arith, tuple):
        _debug_reject(arith)
        return None
    arg_offset, add_ins_addr, adc_ins_addr = arith
    mov = _wide_call_mov_gate_8616(insns, index)
    if not isinstance(mov, tuple):
        _debug_reject(mov)
        return None
    dst_offset, ins_addr, dst_high_ins_addr = mov
    if not all(
        isinstance(value, int)
        for value in iter((ins_addr, call_ins_addr, add_ins_addr, adc_ins_addr, dst_high_ins_addr))
    ):
        return None
    return DirectStackMoveFact8616(
        dst_offset,
        4,
        DirectStackMoveSourceKind8616.WIDE_CALL_RETURN_STACK_ARITH,
        ins_addr,
        source_offset=arg_offset,
        source_op=DirectStackMoveExpressionOp8616.ADD,
        source_call_target=resolved_call_target,
        source_call_name=callee_name,
        source_call_ins_addr=call_ins_addr,
        source_low_arith_ins_addr=add_ins_addr,
        source_high_arith_ins_addr=adc_ins_addr,
        dst_high_ins_addr=dst_high_ins_addr,
    )
