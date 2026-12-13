"""First resize of the PSP-owned final block on fresh kvikdos MZ launch.

Layer: frontend.
Responsibility: project INT 21h/AH=4Ah registers and MCB postimages for the
PSP-owner, split-tail launcher implementation. The caller must independently
bind the launcher and active interrupt handler and supply current ES, AX, BX
and all bytes of the live header. Postimages describe final memory contents.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from inertia.frontend.real16_resize_response8616 import (
    INT21_RESIZE_FUNCTION_8616,
    RESIZE_CONVENTIONAL_END_8616,
    RESIZE_NATIVE_PSP_SEGMENT_8616,
    RESIZE_NATIVE_SIGNATURE_8616,
)

_PSP = RESIZE_NATIVE_PSP_SEGMENT_8616
_CAPACITY = RESIZE_CONVENTIONAL_END_8616 - _PSP
_INITIAL_HEADER = b"Z" + _PSP.to_bytes(2, "little") + _CAPACITY.to_bytes(2, "little") + bytes(2) + RESIZE_NATIVE_SIGNATURE_8616


@dataclass(frozen=True)
class KvikdosSplitTailPolicy:
    """The complete signed PSP-owned Z header of a fresh top-level launch."""

    psp_segment: int
    initial_mcb: bytes

    @classmethod
    def fresh_launch(cls) -> KvikdosSplitTailPolicy:
        """Return the launcher-owned header before any allocation change."""
        return cls(_PSP, _INITIAL_HEADER)

    def __post_init__(self) -> None:
        """Reject a partial header or one belonging to another allocator."""
        if type(self.psp_segment) is not int or self.psp_segment != _PSP:
            raise ValueError("split-tail resize requires the launcher PSP segment")
        if type(self.initial_mcb) is not bytes or self.initial_mcb != _INITIAL_HEADER:
            raise ValueError("split-tail resize requires the complete fresh PSP-owned MCB")

    @property
    def metadata_address(self) -> int:
        """Return the byte address of the header preceding the owned block."""
        return (self.psp_segment - 1) * 16

    def check_arena(self, segment: int, size: int) -> None:
        """Bind the header to the full initial conventional allocation."""
        if segment != self.psp_segment or size != _CAPACITY * 16:
            raise ValueError("split-tail resize requires the matching complete initial allocation")


class KvikdosResizeRefusal(Enum):
    """The invocation falls outside the fresh final-block relation."""

    OTHER_BLOCK = "other_block"
    INITIAL_HEADER_UNPROVEN = "initial_header_unproven"


class KvikdosResizeTermination(Enum):
    """Host termination when kvikdos rejects the new free block and exits with 252."""

    INVALID_FREE_BLOCK = "invalid_free_block"


@dataclass(frozen=True)
class KvikdosMcbPostimage:
    """Complete contents of the 16-byte header at paragraph segment, offset zero."""

    segment: int
    data: bytes


@dataclass(frozen=True)
class KvikdosResizeReturn:
    """Guest service return and postimages of the two headers affected by a shrink."""

    ax: int
    bx: int
    carry: bool
    allocated_header: KvikdosMcbPostimage | None = None
    free_header: KvikdosMcbPostimage | None = None


    def memory_writes(self) -> tuple[tuple[int, bytes], ...]:
        """Return the allocator's affected spans in final-store order."""
        if self.free_header is None or self.allocated_header is None:
            return ()
        head = self.allocated_header
        return (
            (self.free_header.segment * 16, self.free_header.data),
            (head.segment * 16, head.data[:1]),
            (head.segment * 16 + 3, head.data[3:5]),
        )


def kvikdos_initial_resize(
    *, es: int, ax: int, bx: int, header: bytes,
) -> KvikdosResizeReturn | KvikdosResizeRefusal | KvikdosResizeTermination:
    """Project the first resize; an abort has no guest continuation."""
    if any(type(word) is not int or not 0 <= word <= 0xffff for word in (es, ax, bx)):
        raise ValueError("resize requires complete ES, AX and BX words")
    if ax >> 8 != INT21_RESIZE_FUNCTION_8616:
        raise ValueError("resize requires AH=4Ah")
    if es != _PSP:
        return KvikdosResizeRefusal.OTHER_BLOCK
    if type(header) is not bytes or header != _INITIAL_HEADER:
        return KvikdosResizeRefusal.INITIAL_HEADER_UNPROVEN
    if bx > _CAPACITY:
        return KvikdosResizeReturn(8, _CAPACITY, True)
    if bx == _CAPACITY:
        return KvikdosResizeReturn(ax, bx, False)
    free_paragraphs = _CAPACITY - bx - 1
    if free_paragraphs == 0:
        return KvikdosResizeTermination.INVALID_FREE_BLOCK
    size = bx.to_bytes(2, "little")
    used = b"M" + header[1:3] + size + header[5:]
    free = b"Z\0\0" + free_paragraphs.to_bytes(2, "little") + size + RESIZE_NATIVE_SIGNATURE_8616
    return KvikdosResizeReturn(ax, bx, False, KvikdosMcbPostimage(es - 1, used), KvikdosMcbPostimage(es + bx, free))
