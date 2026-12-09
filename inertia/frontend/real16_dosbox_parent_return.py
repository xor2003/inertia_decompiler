"""Project the parent context restored by DOSBox Staging's ordinary DOS exit.

Layer: Frontend/runtime service contract.
Responsibility: decode the terminating child's saved vectors and parent
segment, restore the parent's saved low registers and build the native
return frame and DOS status. The caller provides checked live inputs for
the declared parent. File closure, allocator release and other machine
effects have separate contracts.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import StrEnum

from inertia.frontend.real16_dosbox_int21_frame import DosBoxInt21Registers8616

_SAVED_LOW_REGISTERS = struct.Struct("<9H")
_RETURN_FLAGS = b"\x02\x72"


class DosboxParentReturnRefusal(StrEnum):
    """Reasons an ordinary process return cannot be inferred from the inputs."""

    INVALID_CAPTURE = "invalid_capture"
    NO_DISTINCT_PARENT = "no_distinct_parent"
    UNPROVED_CHILD_STATE = "unproved_child_state"
    PARENT_SNAPSHOT_MISMATCH = "parent_snapshot_mismatch"


@dataclass(frozen=True, slots=True)
class DosboxParentStackSnapshot:
    """Captured parent SP:SS and register frame held outside the child's RAM."""

    parent_psp: int
    saved_stack: bytes
    saved_registers: bytes

    def __post_init__(self) -> None:
        """Validate the packed words and their exact contiguous physical spans."""
        if type(self.parent_psp) is not int or self.parent_psp <= 0 or (self.parent_psp << 4) + 0x32 > 0xA0000:
            raise ValueError("DOSBox parent PSP must name conventional memory")
        if not isinstance(self.saved_stack, bytes) or len(self.saved_stack) != 4:
            raise ValueError("DOSBox parent stack pointer must be four immutable bytes")
        if not isinstance(self.saved_registers, bytes) or len(self.saved_registers) != _SAVED_LOW_REGISTERS.size:
            raise ValueError("DOSBox parent register frame must be eighteen immutable bytes")
        sp, ss = struct.unpack("<HH", self.saved_stack)
        start = (ss << 4) + sp
        end = start + len(self.saved_registers)
        if sp + len(self.saved_registers) > 0x10000 or end > 0x100000 or (start < 0xC0000 and end > 0xA0000):
            raise ValueError("DOSBox parent register frame must be contiguous RAM")

    def input_spans(self) -> tuple[tuple[int, int], tuple[int, int]]:
        """Return the byte spans that must be private to the DOS parent."""
        sp, ss = struct.unpack("<HH", self.saved_stack)
        return ((self.parent_psp << 4) + 0x2E, len(self.saved_stack)), ((ss << 4) + sp, len(self.saved_registers))

    def identity_document(self) -> dict[str, str | int]:
        """Return the exact material that identifies this DOS input snapshot."""
        return {
            "parent_psp": self.parent_psp,
            "saved_stack": self.saved_stack.hex(),
            "saved_registers": self.saved_registers.hex(),
        }


@dataclass(frozen=True, slots=True)
class DosboxParentReturn:
    """Guest state restored by DOSBox before the parent returns from the interrupt."""

    parent_psp: int
    ss: int
    sp: int
    registers: DosBoxInt21Registers8616
    vectors: bytes
    frame: bytes
    return_status: bytes


def restore_dosbox_parent(
    child_psp: int,
    child_exit_fields: bytes,
    parent_saved_stack: bytes,
    saved_registers: bytes,
    exit_code: int,
) -> DosboxParentReturn | DosboxParentReturnRefusal:
    """Apply the low-register and return-frame part of native ``DOS_Terminate``.

    The inputs are child PSP offsets 0Ah through 17h, the parent's stored
    SP:SS at offsets 2Eh through 31h, and the nine low words at that SP:SS
    in the DOS INT 21h save order. The six-byte frame starts just after the
    saved registers and contains the saved INT 22h far pointer and 7202h.
    """
    if (
        type(child_psp) is not int or not 0 < child_psp <= 0xFFFF
        or type(exit_code) is not int or not 0 <= exit_code <= 0xFF
    ):
        return DosboxParentReturnRefusal.INVALID_CAPTURE
    if (len(child_exit_fields), len(parent_saved_stack), len(saved_registers)) != (14, 4, _SAVED_LOW_REGISTERS.size):
        return DosboxParentReturnRefusal.INVALID_CAPTURE

    parent_psp = int.from_bytes(child_exit_fields[12:], "little")
    if parent_psp in (0, child_psp):
        return DosboxParentReturnRefusal.NO_DISTINCT_PARENT
    sp, ss = struct.unpack("<HH", parent_saved_stack)
    return DosboxParentReturn(
        parent_psp=parent_psp,
        ss=ss,
        sp=(sp + _SAVED_LOW_REGISTERS.size) & 0xFFFF,
        registers=DosBoxInt21Registers8616(*_SAVED_LOW_REGISTERS.unpack(saved_registers)),
        vectors=child_exit_fields[:12],
        frame=child_exit_fields[:4] + _RETURN_FLAGS,
        return_status=bytes((exit_code, 0)),
    )
