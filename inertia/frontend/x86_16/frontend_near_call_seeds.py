"""Layer: 16-bit frontend.
Responsibility: distinguish raw near-call candidates from decoded operand bytes.
"""

from __future__ import annotations

from dataclasses import dataclass

from capstone import (
    CS_ARCH_X86,
    CS_GRP_BRANCH_RELATIVE,
    CS_GRP_IRET,
    CS_GRP_RET,
    CS_MODE_16,
    Cs,
    CsInsn,
)
from capstone.x86_const import X86_INS_CALL, X86_INS_HLT, X86_INS_JMP, X86_INS_LJMP, X86_INS_UD2

_MAX_INSTRUCTION_BYTES = 15
_NEAR_CALL = 0xE8
_STOPS = frozenset((X86_INS_JMP, X86_INS_LJMP, X86_INS_HLT, X86_INS_UD2))


@dataclass(frozen=True)
class NearCallSeedEvidence8616:
    """Image offsets of E8 bytes with direct entry-path ownership evidence."""

    operands: frozenset[int]
    starts: frozenset[int]

    @property
    def excluded(self) -> frozenset[int]:
        """Reject only operand bytes with no independently reached CALL."""
        return self.operands - self.starts


def _relative_destination(instruction: CsInsn) -> int | None:
    """Follow only direct short and word edges within the current image."""
    if not instruction.group(CS_GRP_BRANCH_RELATIVE) or instruction.imm_size not in (1, 2):
        return None
    start = instruction.imm_offset
    displacement = instruction.bytes[start : start + instruction.imm_size]
    return instruction.address + instruction.size + int.from_bytes(displacement, "little", signed=True)


def _collect_call_bytes(instruction: CsInsn, operands: set[int], starts: set[int]) -> None:
    """Keep an actual CALL opcode even behind an instruction prefix."""
    raw = instruction.bytes
    if _NEAR_CALL not in raw:
        return
    if instruction.id == X86_INS_CALL and instruction.imm_size == 2:
        opcode = instruction.imm_offset - 1
        if opcode >= 0 and raw[opcode] == _NEAR_CALL:
            starts.add(instruction.address + opcode)
    for offset, size in (
        (instruction.disp_offset, instruction.disp_size),
        (instruction.imm_offset, instruction.imm_size),
    ):
        for index in range(offset, min(offset + size, len(raw))):
            if raw[index] == _NEAR_CALL:
                operands.add(instruction.address + index)


def near_call_seed_evidence_8616(code: bytes, entry_offset: int) -> NearCallSeedEvidence8616:
    """Walk direct paths from entry before a project CFG exists.

    Only decode reached starts, including direct callees and call continuations.
    Missing edges or undecodable bytes give no evidence about the rest of the
    image. An interior offset can also be reached by a separate branch.
    """
    decoder = Cs(CS_ARCH_X86, CS_MODE_16)
    decoder.detail = True
    visited: set[int] = set()
    pending = [entry_offset]
    operands: set[int] = set()
    starts: set[int] = set()
    while pending:
        offset = pending.pop()
        if offset in visited or not 0 <= offset < len(code):
            continue
        visited.add(offset)
        window = code[offset : offset + _MAX_INSTRUCTION_BYTES]
        instruction = next(decoder.disasm(window, offset, 1), None)
        if instruction is None:
            continue
        _collect_call_bytes(instruction, operands, starts)
        destination = _relative_destination(instruction)
        if destination is not None:
            pending.append(destination)
        if instruction.id in _STOPS or instruction.group(CS_GRP_RET) or instruction.group(CS_GRP_IRET):
            continue
        pending.append(offset + instruction.size)
    return NearCallSeedEvidence8616(frozenset(operands), frozenset(starts))
