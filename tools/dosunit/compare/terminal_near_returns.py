"""Layer: dosunit symbolic program proof.

Responsibility: bind an indirect near return to the native CALL frame on
one audited real-mode execution path.
"""

from __future__ import annotations

from dataclasses import dataclass

import capstone
from capstone import x86_const as x86

from inertia.frontend.x86_16.frontend_near_return_continuation import _normalize_gpr_8616
from tools.dosunit.compare import straightline_ssa as S
from tools.dosunit.compare.terminal_memory_effects import MemoryReadAuditor

_GPR16 = frozenset({"ax", "bx", "cx", "dx", "si", "di", "bp"})


def _operand_gpr(instruction: capstone.CsInsn, operation: int) -> str | None:
    """Admit only a decoded word operation on an ordinary 16-bit GPR."""
    if instruction.id != operation or len(instruction.operands) != 1:
        return None
    operand = instruction.operands[0]
    if operand.type != x86.X86_OP_REG or operand.size != 2:
        return None
    name = instruction.reg_name(operand.reg)
    return name if name in _GPR16 else None


def real16_indirect_jump_register(instruction: capstone.CsInsn) -> str | None:
    """Return the register read by an admitted near indirect JMP."""
    return _operand_gpr(instruction, x86.X86_INS_JMP)


@dataclass(frozen=True, slots=True)
class LoadedContinuation:
    """A GPR version established by consuming one exact native return slot."""

    register: str
    value: S.SsaExpr


@dataclass(slots=True)
class NearReturnFrame:
    """One pending near CALL and optional provenance for its indirect return."""

    target: int
    ss: int | None
    sp: int | None
    loaded: LoadedContinuation | None = None

    def pop_register(
        self, instructions: tuple[capstone.CsInsn, ...], state: S._IrsbLowerState,
        auditor: MemoryReadAuditor, code_segment: int,
    ) -> str | None:
        """Check that the leading POP reads this frame's current saved word."""
        register = _operand_gpr(instructions[0], x86.X86_INS_POP)
        if register is None or self.ss is None or self.sp is None:
            return None
        coordinates = tuple(auditor.constant(state.reg_versions[name]) for name in ("ss", "sp"))
        if coordinates != (self.ss, self.sp):
            return None
        if any(_normalize_gpr_8616(item.reg_name(reg)) == register
               for item in instructions[1:] for reg in item.regs_access()[1]):
            return None
        address = S.SsaExpr("const", 32, value=(self.ss << 4) + self.sp)
        saved_word = S.SsaExpr("loadle", 16, (state.mem_version, address))
        auditor.audit_term(saved_word)
        return register if auditor.constant(saved_word) == self.target - (code_segment << 4) else None

    def finish_pop(
        self, register: str, state: S._IrsbLowerState, auditor: MemoryReadAuditor, code_segment: int,
    ) -> None:
        """Retain the destination's exact SSA version after the slot was consumed."""
        assert self.sp is not None
        coordinates = tuple(auditor.constant(state.reg_versions[name]) for name in ("ss", "sp"))
        value = state.reg_versions[register]
        if coordinates == (self.ss, (self.sp + 2) & 0xFFFF) and (
            auditor.constant(value) == self.target - (code_segment << 4)
        ):
            self.loaded = LoadedContinuation(register, value)

    def admits_indirect_jump(self, register: str | None, state: S._IrsbLowerState, target: int) -> bool:
        """Accept the saved destination only while its loaded register version survives."""
        loaded = self.loaded
        return bool(loaded is not None and register == loaded.register and target == self.target
                    and state.reg_versions[loaded.register] is loaded.value)
