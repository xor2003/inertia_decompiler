"""Layer: frontend.
Responsibility: authenticate 16-bit repeated byte/word string comparisons.
"""

from dataclasses import dataclass

from capstone.x86_const import X86_INS_CMPSB, X86_INS_CMPSW, X86_INS_SCASB, X86_INS_SCASW

from .frontend_capstone_block import DirectCapstoneInstruction8616
from .frontend_capstone_decode import decode_exact_capstone_block_8616


@dataclass(frozen=True, slots=True)
class RepeatedComparison8616:
    """One native CMPS or SCAS with default segments and 16-bit indexes."""

    width: int
    uses_source: bool
    repeat_while_equal: bool


_COMPARISONS = {
    0xa6: (X86_INS_CMPSB, 1, True), 0xa7: (X86_INS_CMPSW, 2, True),
    0xae: (X86_INS_SCASB, 1, False), 0xaf: (X86_INS_SCASW, 2, False),
}


def repeated_comparison_encoding_8616(encoded: bytes) -> bool:
    """Select default-segment, 16-bit CMPS and SCAS candidates for native decoding."""
    return len(encoded) == 2 and encoded[0] in (0xf2, 0xf3) and encoded[1] in _COMPARISONS


def decoded_repeated_comparison_8616(
    project: object, address: int, encoded: bytes,
) -> RepeatedComparison8616 | None:
    """Require exact native fetch and matching Capstone identity, width and prefix."""
    if not repeated_comparison_encoding_8616(encoded):
        return None
    decoded = decode_exact_capstone_block_8616(project, address, encoded)
    if not decoded.complete or decoded.block is None or len(decoded.block.instructions) != 1:
        return None
    view = decoded.block.instructions[0]
    kind, width, uses_source = _COMPARISONS[encoded[1]]
    if not isinstance(view, DirectCapstoneInstruction8616) or view.bytes != encoded or view.size != 2:
        return None
    insn = view.insn
    if insn.id != kind or insn.addr_size != 2 or insn.prefix[0] != encoded[0]:
        return None
    return RepeatedComparison8616(width, uses_source, encoded[0] == 0xf3)
