"""Project the conventional DOSBox MCB chain after ordinary process exit.

Layer: Frontend/runtime service contract.
Responsibility: model the chain reachable from the first conventional MCB
after DOSBox Staging runs ``DOS_FreeProcessMemory`` and ``DOS_CompressMemory``.
The caller supplies the complete captured chain and terminating PSP. This
projection describes surviving headers. Bytes in released storage, the UMB
chain, and other effects of ``DOS_Terminate`` require their own evidence.
"""

from __future__ import annotations

from enum import StrEnum
from typing import cast

from inertia.frontend.real16_dosbox_resize import (
    DOSBOX_MCB_FINAL_MARKER,
    DOSBOX_MCB_FREE_OWNER,
    DOSBOX_MCB_MIDDLE_MARKER,
    DosboxMcbEntry,
)

_CONVENTIONAL_END = 0xA000
_UPPER_MEMORY_SENTINEL = 0x9FFF


class DosboxArenaReleaseRefusal(StrEnum):
    """Reasons the supplied arena cannot prove an ordinary process release."""

    INVALID_CHAIN = "invalid_chain"
    MISSING_PROCESS_BLOCK = "missing_process_block"
    UNDECLARED_HEADER = "undeclared_header"


def release_dosbox_process_arena(
    chain: tuple[DosboxMcbEntry, ...],
    psp_segment: int,
) -> tuple[DosboxMcbEntry, ...] | DosboxArenaReleaseRefusal:
    """Clear the terminating owner's headers and coalesce adjacent free blocks.

    Each surviving header retains its metadata bytes. A merged header takes
    the last block's marker and adds one paragraph per absorbed header.
    """
    if not chain:
        return DosboxArenaReleaseRefusal.INVALID_CHAIN

    expected_segment = chain[0].segment
    for index, entry in enumerate(chain):
        expected_marker = DOSBOX_MCB_FINAL_MARKER if index == len(chain) - 1 else DOSBOX_MCB_MIDDLE_MARKER
        if entry.segment != expected_segment or entry.marker != expected_marker or entry.segment >= _UPPER_MEMORY_SENTINEL:
            return DosboxArenaReleaseRefusal.INVALID_CHAIN
        expected_segment = entry.data_segment + entry.size
        if expected_segment > _CONVENTIONAL_END:
            return DosboxArenaReleaseRefusal.INVALID_CHAIN

    if type(psp_segment) is not int or psp_segment <= DOSBOX_MCB_FREE_OWNER or not any(
        entry.data_segment == psp_segment and entry.owner == psp_segment for entry in chain
    ):
        return DosboxArenaReleaseRefusal.MISSING_PROCESS_BLOCK

    released: list[DosboxMcbEntry] = []
    for entry in chain:
        image = cast("bytes", entry.image)
        if entry.owner == psp_segment:
            entry = DosboxMcbEntry(entry.segment, image[:1] + bytes(2) + image[3:])
        if released and released[-1].owner == entry.owner == DOSBOX_MCB_FREE_OWNER:
            first = released.pop()
            first_image = cast("bytes", first.image)
            size = first.size + entry.size + 1
            header = image[:1] + first_image[1:3] + size.to_bytes(2, "little") + first_image[5:]
            entry = DosboxMcbEntry(first.segment, header)
        released.append(entry)
    return tuple(released)
