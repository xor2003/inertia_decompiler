# cython: language_level=3, infer_types=True
"""Prove decoded instructions preserve a register's exact value.

Layer: Semantics.
Responsibility: classify exact identity operations on decoded x86-16 register
values for downstream Alias and recovery-metadata consumers, and prove which
decoded instructions leave a register's value untouched.
Forbidden: source/COD/rendered-C inference or call-argument materialization.
Owns instruction effects, flags, branch meaning, and expression interpretation.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

import builtins
import operator
from collections.abc import Sequence
from enum import StrEnum
from typing import Protocol, cast

import cython
from capstone import CsError
from capstone.x86_const import X86_INS_CBW, X86_INS_CDQ, X86_INS_CWD, X86_INS_CWDE, X86_OP_REG

from inertia.frontend.x86_16.arch_86_16 import Arch86_16
from inertia.frontend.x86_16.frontend_instruction_kinds import is_x86_16_call_mnemonic_8616

__all__ = (
    "AxValueView8616",
    "ByteReturnExtensionKind8616",
    "decoded_ax_read_view_8616",
    "decoded_byte_return_extension_8616",
    "decoded_instruction_leaves_register_untouched_8616",
    "decoded_instruction_preserves_register_value_8616",
    "decoded_instruction_self_clears_register_8616",
    "decoded_register_bit_effects_8616",
    "register_value_family_8616",
    "register_value_projection_8616",
)


class _Operand8616(Protocol):
    """Capstone operand fields needed for identity classification."""

    type: cython.longlong
    reg: cython.longlong


class _DecodedInstruction8616(Protocol):
    """Capstone instruction fields needed for identity classification."""

    id: int
    prefix: Sequence[int]
    operands: Sequence[_Operand8616]

    def reg_name(self, reg_id: cython.longlong) -> str:
        """Return the backend register name for ``reg_id``."""
        ...

    def regs_access(self) -> tuple[Sequence[int], Sequence[int]]:
        """Return exact registers read and written by this instruction."""
        ...


class _Instruction8616(Protocol):
    """Decoded instruction wrapper consumed at the frontend boundary."""

    mnemonic: str
    insn: _DecodedInstruction8616


class AxValueView8616(StrEnum):
    """Exact AX-family view read by one caller instruction."""

    AL = "al"
    AH = "ah"
    AX = "ax"


class ByteReturnExtensionKind8616(StrEnum):
    """Binary-proven promotion of a returned AL value to AX."""

    SIGN_EXTEND_AL_TO_AX = "sign_extend_al_to_ax"
    ZERO_EXTEND_AL_TO_AX = "zero_extend_al_to_ax"


_REGISTER_VALUE_VIEWS_8616: dict[str, tuple[str, cython.longlong, cython.longlong]] = {
    name: (register.name, offset, size)
    for register in iter(Arch86_16.register_list)
    for name, offset, size in iter(((register.name, 0, register.size), *tuple(register.subregisters)))
}
_REGISTER_VALUE_FAMILIES_8616: dict[str, frozenset[str]] = {
    parent: frozenset(name for name, view in builtins.iter(_REGISTER_VALUE_VIEWS_8616.items()) if operator.eq(view[0], parent))
    for parent, _offset, _size in builtins.iter(_REGISTER_VALUE_VIEWS_8616.values())
}
# Capstone 5.0.7 (16-bit mode) reports none of these instructions' accumulator
# access in ``regs_access`` although each reads or writes AL, AH or AX.
_UNREPORTED_ACCUMULATOR_MNEMONICS_8616: frozenset[str] = frozenset({
    "aaa", "aad", "aam", "aas", "daa", "das",
    "insb", "insd", "insw", "outsb", "outsd", "outsw",
    "xlat", "xlatb",
})
# These transfer into code the decoder of one instruction never sees, so no
# register value is proved for what follows them.
_UNSEEN_CONTINUATION_MNEMONICS_8616: frozenset[str] = frozenset({
    "hlt", "int", "into", "iret", "rsm", "sysexit", "sysenter",
})


@cython.ccall
def register_value_family_8616(register: str) -> frozenset[str]:
    """Return names sharing architectural storage, including 80386 parents."""
    view: object
    normalized = register.lower()
    view = _REGISTER_VALUE_VIEWS_8616.get(normalized)
    return _REGISTER_VALUE_FAMILIES_8616[view[0]] if view is not None else frozenset({normalized})


@cython.ccall
def register_value_projection_8616(writer: str, reader: str) -> tuple[int, int] | None:
    """Return bit shift and width when a writer completely covers a reader.

    Storage-family membership alone is not coverage: AL excludes AH, and AX
    excludes the upper EAX word. Layout comes from the Frontend register owner.
    """
    requested: object
    written: object
    written = _REGISTER_VALUE_VIEWS_8616.get(writer.lower())
    requested = _REGISTER_VALUE_VIEWS_8616.get(reader.lower())
    if written is None or requested is None:
        return None
    parent, offset, size = written
    read_parent, read_offset, read_size = requested
    if parent != read_parent or read_offset < offset or read_offset + read_size > offset + size:
        return None
    return (read_offset - offset) * 8, read_size * 8


@cython.ccall
def _register_overlap_mask_8616(tracked: str, other: str) -> int | None:
    """Return overlapping bits relative to the tracked architectural view."""
    left: object
    right: object
    left = _REGISTER_VALUE_VIEWS_8616.get(tracked.lower())
    right = _REGISTER_VALUE_VIEWS_8616.get(other.lower())
    if left is None or right is None:
        return None
    if operator.ne(left[0], right[0]):
        return 0
    start = max(left[1], right[1])
    end = min(left[1] + left[2], right[1] + right[2])
    return ((1 << ((end - start) * 8)) - 1) << ((start - left[1]) * 8) if end > start else 0


_ACCUMULATOR_EXTENSIONS = frozenset({X86_INS_CBW, X86_INS_CWDE})
_PAIR_EXTENSIONS = frozenset({X86_INS_CWD, X86_INS_CDQ})


def _extension_masks_8616(decoded: _DecodedInstruction8616, register: str) -> tuple[int, int] | None:
    """Project implicit sign extension onto a GP view using real-mode operand size.

    Capstone reports 32-bit effects even for unprefixed 98 and 99. Only
    the newly filled bits change. The sign source itself remains live.
    """
    # Third-party instruction adapters may omit native opcode details.
    try:
        opcode = decoded.id
    except AttributeError:
        return None
    if opcode not in _ACCUMULATOR_EXTENSIONS and opcode not in _PAIR_EXTENSIONS:
        return None
    wide = decoded.prefix[2] == 0x66
    source = "eax" if wide else "ax"
    if opcode in _ACCUMULATOR_EXTENSIONS:
        read = _register_overlap_mask_8616(register, "ax" if wide else "al")
        destination = _register_overlap_mask_8616(register, source)
    else:
        read = _register_overlap_mask_8616(register, source)
        destination = _register_overlap_mask_8616(register, "edx" if wide else "dx")
    if read is None or destination is None:
        return None
    return read, destination & ~read


@cython.ccall
def decoded_register_bit_effects_8616(instruction: object, register: str) -> tuple[int, int] | None:
    """Return incoming read and written bit masks, or refuse missing detail.

    Masks are relative to the requested view. Zero idioms consume no incoming
    value even though Capstone reports their repeated register as a read.
    """
    decoded: object
    mask: object
    index: object
    register_id: object
    register_ids: object
    decoded = _decoded_instruction_surface_8616(instruction)
    if decoded is None or register_value_projection_8616(register, register) is None:
        return None
    try:
        extension = _extension_masks_8616(decoded, register)
        if extension is not None:
            return extension
        read_ids, write_ids = decoded.regs_access()
        masks = [0, 0]
        for index, register_ids in enumerate((read_ids, write_ids)):
            for register_id in register_ids:
                name = decoded.reg_name(register_id)
                mask = _register_overlap_mask_8616(register, name)
                if mask is None:
                    return None
                if index == 0 and decoded_instruction_self_clears_register_8616(instruction, name):
                    continue
                masks[index] |= mask
    except (AttributeError, IndexError, TypeError, ValueError, CsError):
        return None
    return masks[0], masks[1]


@cython.ccall
def _decoded_instruction_surface_8616(
    instruction: object,
) -> _DecodedInstruction8616 | None:
    """Normalize wrapped test instructions and direct Capstone instructions."""
    decoded: object
    wrapped = cast(_Instruction8616, instruction)
    candidates: tuple[_DecodedInstruction8616, ...]
    try:
        candidates = (wrapped.insn, cast(_DecodedInstruction8616, instruction))
    except (AttributeError, CsError):
        candidates = (cast(_DecodedInstruction8616, instruction),)
    for decoded in candidates:
        try:
            tuple(decoded.operands)
            _ = decoded.reg_name
        except (AttributeError, TypeError, CsError):
            continue
        return decoded
    return None


def _same_decoded_register_pair_8616(instruction: object) -> str | None:
    """Return the normalized register repeated by a two-register instruction."""
    decoded: object
    decoded = _decoded_instruction_surface_8616(instruction)
    if decoded is None:
        return None
    operands = tuple(decoded.operands)
    if len(operands) != 2 or any(operator.ne(operand.type, X86_OP_REG) for operand in iter(operands)):
        return None
    try:
        lhs_name = decoded.reg_name(operands[0].reg).lower()
        rhs_name = decoded.reg_name(operands[1].reg).lower()
    except (AttributeError, TypeError):
        return None
    return lhs_name if lhs_name == rhs_name else None


@cython.ccall
def decoded_ax_read_view_8616(instruction: object) -> AxValueView8616 | None:
    """Return the exact AX-family view read by one decoded instruction."""
    decoded: object
    decoded = _decoded_instruction_surface_8616(instruction)
    if decoded is None:
        return None
    try:
        read_ids, _written_ids = decoded.regs_access()
        names = {decoded.reg_name(reg_id).lower() for reg_id in iter(read_ids)}
    except (AttributeError, TypeError):
        names = {
            decoded.reg_name(operand.reg).lower()
            for operand in iter(decoded.operands)
            if operator.eq(operand.type, X86_OP_REG)
        }
    if "ax" in names or {"al", "ah"}.issubset(names):
        return AxValueView8616.AX
    if "al" in names:
        return AxValueView8616.AL
    if "ah" in names:
        return AxValueView8616.AH
    return None


@cython.ccall
def decoded_byte_return_extension_8616(
    instruction: object,
) -> ByteReturnExtensionKind8616 | None:
    """Classify an exact caller-side AL-to-AX promotion instruction.

    Dynamic boundary: the installed Capstone names the 16-bit sign extension
    (`98`) `cwde`, so check the decoded operand size before accepting it.
    """
    decoded = cast(_Instruction8616, instruction)
    try:
        mnemonic = decoded.mnemonic.lower()
    except AttributeError:
        return None
    if mnemonic in {"cbw", "cwde"}:
        if decoded_register_bit_effects_8616(instruction, "ax") == (0xFF, 0xFF00):
            return ByteReturnExtensionKind8616.SIGN_EXTEND_AL_TO_AX
        return None
    if mnemonic in {"sub", "xor"} and _same_decoded_register_pair_8616(instruction) == "ah":
        return ByteReturnExtensionKind8616.ZERO_EXTEND_AL_TO_AX
    return None


@cython.ccall
def decoded_instruction_preserves_register_value_8616(
    instruction: object,
    register: str,
) -> cython.bint:
    """Prove an exact same-register identity operation preserves ``register``.

    Flag effects are intentionally outside this value-only fact. Any dynamic
    boundary failure remains unknown and therefore refuses preservation.
    """
    decoded = cast(_Instruction8616, instruction)
    try:
        mnemonic = decoded.mnemonic.lower()
    except AttributeError:
        return False
    repeated = _same_decoded_register_pair_8616(decoded)
    return mnemonic in {"and", "mov", "or"} and repeated in register_value_family_8616(register)


@cython.ccall
def decoded_instruction_leaves_register_untouched_8616(
    instruction: object,
    register: str,
) -> cython.bint:
    """Prove one decoded instruction neither reads nor writes any bit of ``register``.

    The decoded register effects must be available and empty for the register's
    view. An instruction whose accumulator access the decoder does not report,
    and one that continues into code no decoder sees (a call, an interrupt, a
    halt, a system transfer), refuses: nothing is proved about the register
    there. An instruction without decoded register detail refuses as well.
    """
    decoded = cast(_Instruction8616, instruction)
    try:
        mnemonic = str(decoded.mnemonic).lower()
    except AttributeError:
        return False
    if (
        mnemonic in _UNREPORTED_ACCUMULATOR_MNEMONICS_8616
        or mnemonic in _UNSEEN_CONTINUATION_MNEMONICS_8616
        or is_x86_16_call_mnemonic_8616(mnemonic)
    ):
        return False
    effects = decoded_register_bit_effects_8616(instruction, register)
    return effects is not None and effects[0] == 0 and effects[1] == 0


@cython.ccall
def decoded_instruction_self_clears_register_8616(
    instruction: object,
    register: str,
) -> cython.bint:
    """Prove a zero idiom clears every bit of the requested register view.

    A word clear covers its byte views; a byte clear neither clears the other
    byte nor the parent word. Register-family overlap alone is insufficient.
    """
    decoded = cast(_Instruction8616, instruction)
    try:
        mnemonic = decoded.mnemonic.lower()
    except AttributeError:
        return False
    repeated = _same_decoded_register_pair_8616(decoded)
    normalized = register.lower()
    covers_view = register_value_projection_8616(repeated or "", normalized) is not None
    return mnemonic in {"sub", "xor"} and covers_view
