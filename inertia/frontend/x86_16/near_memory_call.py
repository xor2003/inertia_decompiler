"""Decode a 16-bit near CALL through a segmented memory word.

Layer: Frontend.
Responsibility: bind the FF /2 memory form, segment choice and exact instruction bytes.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .addressing_helpers import default_segment_for_modrm16
from .parse import _SEGMENT_PREFIX_BY_CODE_8616
from .regs import sgreg_t


@dataclass(frozen=True)
class NearMemoryCall8616:
    """A word operand with 16-bit addressing and at most one segment override."""

    encoded: bytes
    segment: sgreg_t
    modrm: int


def read_near_memory_call_8616(
    read: Callable[[int, int], bytes], address: int,
) -> NearMemoryCall8616 | None:
    """Read only the encoded operand span, excluding register, far and size-override forms."""
    first = read(address, 1)
    if len(first) != 1:
        return None
    override = _SEGMENT_PREFIX_BY_CODE_8616.get(first[0])
    prefix = int(override is not None)
    head = read(address + prefix, 2)
    if len(head) != 2 or head[0] != 0xFF or head[1] & 0x38 != 0x10:
        return None
    mod, rm = head[1] >> 6, head[1] & 7
    if mod == 3:
        return None
    displacement = 2 if mod == 2 or (mod == 0 and rm == 6) else mod
    size = prefix + 2 + displacement
    encoded = bytes(read(address, size))
    if len(encoded) != size or encoded[:1] != first or encoded[prefix:prefix + 2] != head:
        return None
    segment = override if override is not None else default_segment_for_modrm16(mod, rm)
    return NearMemoryCall8616(encoded, segment, head[1])
