"""Decode the register operand of a native word-sized near CALL.

Layer: Frontend.
Responsibility: identify a register from the exact two-byte FF /2 form.
"""

from __future__ import annotations

from typing import Final

_WORD_REGISTERS: Final = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di")


def unprefixed_near_word_call_register_8616(encoded: bytes) -> str | None:
    """Return the full word register named by a two-byte FF /2 CALL."""
    if len(encoded) != 2 or encoded[0] != 0xFF or encoded[1] & 0xF8 != 0xD0:
        return None
    return _WORD_REGISTERS[encoded[1] & 7]
