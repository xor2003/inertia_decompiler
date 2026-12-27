"""Layer: x86-16 frontend.
Responsibility: recover complete indexed word comparisons from decoded blocks.

A lift of a single instruction need not carry both reaching register values.
Use only the contiguous suffix whose effects are known, and keep every load
in machine BP coordinates for subsequent Alias-backed binding.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, cast

from capstone import CsInsn
from capstone.x86 import X86Op
from capstone.x86_const import (
    X86_INS_CMP,
    X86_INS_MOV,
    X86_INS_NOP,
    X86_INS_SHL,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_AX,
    X86_REG_BP,
    X86_REG_BX,
    X86_REG_CX,
    X86_REG_DI,
    X86_REG_DS,
    X86_REG_DX,
    X86_REG_SI,
    X86_REG_SS,
)

from inertia.ir.condition_ir import ConditionIR, build_condition_from_cmp_8616
from inertia.ir.core import IRBinaryValue, IRValue, MemSpace

_WORD_REGISTERS = (X86_REG_AX, X86_REG_BX, X86_REG_CX, X86_REG_DX, X86_REG_SI, X86_REG_DI)


class _Instruction(Protocol):
    """Boundary shared by angr and direct Capstone instruction views."""

    insn: CsInsn


class IndexedComparisonRefusal8616(StrEnum):
    """Missing proof at an indexed compare site."""

    DECODE = "missing_decoded_comparison"
    ADDRESS = "unsupported_segment_or_address"
    VALUE = "unproved_reaching_value"
    PREDICATE = "unproved_comparison_predicate"
    STORAGE = "missing_stack_projection"


@dataclass(frozen=True)
class IndexedComparisonEvidence8616:
    """A decoded CMP/Jcc fact or the first unsatisfied proof obligation."""

    producer: int
    condition: ConditionIR | None
    refusal: IndexedComparisonRefusal8616 | None


def _raw(instruction: object) -> CsInsn | None:
    """Require detailed Capstone evidence at the third-party decoder boundary."""
    if isinstance(instruction, CsInsn):
        return instruction
    try:
        raw = cast(_Instruction, instruction).insn
    except AttributeError:
        return None
    return raw if isinstance(raw, CsInsn) else None


def _stack_read(instruction: CsInsn, source: X86Op) -> IRValue | None:
    """Read a machine word from one stable SS:BP slot, including its origin."""
    if source.type != X86_OP_MEM or source.size != 2:
        return None
    mem = source.mem
    if mem.base != X86_REG_BP or mem.index or mem.segment not in (0, X86_REG_SS):
        return None
    return IRValue(
        MemSpace.SS, name="bp", offset=int(mem.disp), size=2,
        memory_access_insn=instruction.address, memory_access_size=2,
    )


def _apply_register_effect(
    instruction: CsInsn, state: dict[int, IRValue | IRBinaryValue],
) -> bool:
    """Accept only explicit word definitions that cannot change a prior stack read."""
    if instruction.id == X86_INS_NOP:
        return True
    if len(instruction.operands) != 2:
        return False
    dst, src = instruction.operands
    if dst.type != X86_OP_REG or dst.size != 2 or dst.reg not in _WORD_REGISTERS:
        return False
    if instruction.id == X86_INS_MOV:
        value = _stack_read(instruction, src)
        if value is None:
            return False
        state[dst.reg] = value
        return True
    if instruction.id != X86_INS_SHL or src.type != X86_OP_IMM:
        return False
    previous = state.get(dst.reg)
    if previous is None or not 0 < src.imm < 16:
        return False
    count = IRValue(MemSpace.CONST, const=int(src.imm), size=1)
    state[dst.reg] = IRBinaryValue("shl", previous, count, size=2)
    return True


def _reaching_words(
    prefix: Sequence[object], compare_addr: int,
) -> dict[int, IRValue | IRBinaryValue]:
    """Discard all state across unknown effects, gaps, calls and partial writes."""
    state: dict[int, IRValue | IRBinaryValue] = {}
    expected = None
    for item in prefix:
        instruction = _raw(item)
        if instruction is None:
            state.clear()
            expected = None
            continue
        if instruction.address != expected:
            state.clear()
        if not _apply_register_effect(instruction, state):
            state.clear()
        expected = instruction.address + instruction.size
    return state if expected == compare_addr else {}


def _supported_operands(memory: X86Op, register: X86Op) -> bool:
    """Keep the 16-bit DS:[BX+SI/DI+disp] form separate from SS and overrides."""
    if memory.type != X86_OP_MEM or register.type != X86_OP_REG or (memory.size, register.size) != (2, 2):
        return False
    mem = memory.mem
    return (
        mem.base == X86_REG_BX and mem.index in (X86_REG_SI, X86_REG_DI)
        and mem.scale == 1 and mem.segment in (0, X86_REG_DS)
    )


def decode_indexed_word_comparison_8616(
    instructions: Sequence[object], branch_index: int, producer: int, block_addr: int,
) -> IndexedComparisonEvidence8616:
    """Bind both effective-address terms and the peer operand to the same CMP."""
    def refuse(reason: IndexedComparisonRefusal8616) -> IndexedComparisonEvidence8616:
        return IndexedComparisonEvidence8616(producer, None, reason)

    if not 0 < branch_index < len(instructions):
        return refuse(IndexedComparisonRefusal8616.DECODE)
    compare = _raw(instructions[branch_index - 1])
    branch = _raw(instructions[branch_index])
    if compare is None or branch is None or compare.id != X86_INS_CMP:
        return refuse(IndexedComparisonRefusal8616.DECODE)
    if compare.address != producer or producer + compare.size != branch.address:
        return refuse(IndexedComparisonRefusal8616.DECODE)
    first, second = compare.operands
    memory_first = first.type == X86_OP_MEM
    memory, register = (first, second) if memory_first else (second, first)
    if not _supported_operands(memory, register):
        return refuse(IndexedComparisonRefusal8616.ADDRESS)
    state = _reaching_words(instructions[:branch_index - 1], producer)
    base, index = state.get(memory.mem.base), state.get(memory.mem.index)
    peer = state.get(register.reg)
    if base is None or index is None or peer is None:
        return refuse(IndexedComparisonRefusal8616.VALUE)
    load = IRValue(
        MemSpace.DS, offset=int(memory.mem.disp) & 0xFFFF, size=2,
        index=IRBinaryValue("add", base, index, size=2),
        memory_access_insn=producer, memory_access_size=2,
    )
    lhs, rhs = (load, peer) if memory_first else (peer, load)
    condition = build_condition_from_cmp_8616(
        lhs, rhs, branch.mnemonic, width_bits=16, block_addr=block_addr,
        producer_insn=producer, src_insn=branch.address,
    )
    if not isinstance(condition, ConditionIR) or not condition.is_comparison:
        return refuse(IndexedComparisonRefusal8616.PREDICATE)
    return IndexedComparisonEvidence8616(producer, condition, None)
