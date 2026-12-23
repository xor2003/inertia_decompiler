"""Entry contract of the concrete replay owner for one fixture.

Layer: Tooling/development harness.
Responsibility: state which registers, flags, segments, memory bytes, call
responses and caller frame the existing real-mode replay can realize at entry,
and reject a decoded witness that the owner could not set up. A witness
outside the contract is refused with a typed cause before anything is replayed
or saved; it is never clipped into range. Free inputs a witness leaves
undecided are completed with zero and each completion is recorded, so a later
replay reproduces the same state. Every input has a typed name: a register
view, ``mem:<space>:<offset>`` for one memory byte and ``call<n>:<view>`` for
the value one external call leaves in a register.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

import z3

from tools.dosunit.runtime.real16_replay_model import DEFAULT_FLAGS_MASK

__all__ = [
    "ADC16_ENTRY_CONTRACT_8616",
    "LOAD_SEGMENT_8616",
    "RETURN_TARGET_OFFSET_8616",
    "STACK_POINTER_8616",
    "EntryContract8616",
    "InputKind8616",
    "MemoryInput8616",
    "RegisterInput8616",
    "ResponseInput8616",
    "WitnessRejection8616",
    "WitnessRejectionKind8616",
    "complete_witness_8616",
    "decode_input_8616",
    "owner_segments_8616",
    "validate_witness_8616",
]

LOAD_SEGMENT_8616: int = 0x1000
STACK_POINTER_8616: int = 0x7F00
RETURN_TARGET_OFFSET_8616: int = 0xFFF0
_REGISTER_MASK_8616: int = 0xFFFF
_BYTE_MASK_8616: int = 0xFF
_MEMORY_PREFIX_8616: str = "mem:"
_CALL_PREFIX_8616: str = "call"
_DATA_END_8616: int = 0x7EFF


class WitnessRejectionKind8616(StrEnum):
    """Typed reason a decoded witness cannot be set up by the replay owner."""

    MISSING_INPUT = "missing_input"
    UNKNOWN_INPUT = "unknown_input"
    OUT_OF_RANGE = "out_of_range"
    FIXED_INPUT = "fixed_input"
    UNREALIZABLE_FLAGS = "unrealizable_flags"


class InputKind8616(StrEnum):
    """The owner of one named witness input."""

    REGISTER = "register"
    MEMORY = "memory"
    RESPONSE = "response"


class WitnessRejection8616(ValueError):
    """One rejected witness input with its typed cause."""

    kind: WitnessRejectionKind8616
    name: str
    detail: str

    def __init__(self, kind: WitnessRejectionKind8616, name: str, detail: str) -> None:
        """Keep the typed kind, the input name and the defect text of one rejection."""
        super().__init__(f"{kind.value} for {name!r}: {detail}")
        self.kind = kind
        self.name = name
        self.detail = detail


@dataclass(frozen=True, )
class RegisterInput8616:
    """One free 16-bit register view."""

    view: str


@dataclass(frozen=True, )
class MemoryInput8616:
    """One free memory byte of a logical space."""

    space: str
    offset: int


@dataclass(frozen=True, )
class ResponseInput8616:
    """One value the ``call``-th external call of the path leaves in a register view."""

    call: int
    view: str


type DecodedInput8616 = RegisterInput8616 | MemoryInput8616 | ResponseInput8616


def decode_input_8616(name: str) -> DecodedInput8616 | None:
    """Return the typed reading of one input name, or ``None`` for a malformed name."""
    if name.startswith(_MEMORY_PREFIX_8616):
        space, _separator, digits = name[len(_MEMORY_PREFIX_8616):].partition(":")
        if space.isalpha() and len(digits) == 4 and digits.isalnum():
            try:
                return MemoryInput8616(space, int(digits, 16))
            except ValueError:
                return None
        return None
    if name.startswith(_CALL_PREFIX_8616):
        number, _separator, view = name[len(_CALL_PREFIX_8616):].partition(":")
        if number.isdigit() and view.isalpha():
            return ResponseInput8616(int(number), view)
        return None
    return RegisterInput8616(name) if name.isalpha() else None


@dataclass(frozen=True, )
class EntryContract8616:
    """What one replay owner can set up at entry, and what it fixes by itself."""

    name: str
    free_registers: tuple[str, ...]
    fixed_registers: tuple[tuple[str, int], ...]
    segments: tuple[tuple[str, int], ...]
    flags_mask: int
    frame_kind: str
    return_target: tuple[int, int]
    free_memory: tuple[tuple[str, int, int], ...] = ()
    response_registers: tuple[str, ...] = ()
    #: Bytes the owner writes into its guest before the function runs, as
    #: ``(segment, offset, data)``; the fixture states them, the witness does not.
    fixed_memory: tuple[tuple[int, int, bytes], ...] = ()

    def domain_constraints(self, inputs: Mapping[str, z3.BitVecRef]) -> tuple[tuple[str, z3.BoolRef], ...]:
        """Return the trusted entry assumptions as named constraints over the free inputs.

        A witness is only realizable when it respects these constraints, so the
        symbolic domain is narrowed to them instead of rejecting models later.
        """
        flags = inputs.get("flags")
        if flags is None:
            return ()
        reserved = z3.BitVecVal(~self.flags_mask & _REGISTER_MASK_8616, flags.size())
        return (("entry-contract:flags_mask", (flags & reserved) == z3.BitVecVal(0, flags.size())),)

    def assumptions(self) -> tuple[str, ...]:
        """Return the pinned state a witness inherits from the owner, as wire text."""
        return (
            f"flags_mask={self.flags_mask:#06x}",
            *(f"{name}={value:#06x}" for name, value in self.fixed_registers),
            *(f"{name}={value:#06x}" for name, value in self.segments),
            f"frame={self.frame_kind}",
            f"return_target={self.return_target[0]:#06x}:{self.return_target[1]:#06x}",
            *(f"free_memory={space}:{first:#06x}-{last:#06x}" for space, first, last in self.free_memory),
            *(f"fixed_memory={segment:#06x}:{offset:#06x}={data.hex()}" for segment, offset, data in self.fixed_memory),
        )

    def width_of(self, decoded: DecodedInput8616) -> int:
        """Return the width in bits of one typed input."""
        return 8 if isinstance(decoded, MemoryInput8616) else 16


ADC16_ENTRY_CONTRACT_8616: EntryContract8616 = EntryContract8616(
    "real16-near16-return", ("ax", "bx", "cx", "dx", "flags"), (("sp", STACK_POINTER_8616),),
    (("ss", LOAD_SEGMENT_8616), ("ds", LOAD_SEGMENT_8616), ("es", LOAD_SEGMENT_8616)),
    DEFAULT_FLAGS_MASK, "near16", (LOAD_SEGMENT_8616, RETURN_TARGET_OFFSET_8616),
    (("ss", 0x0000, _DATA_END_8616), ("ss", STACK_POINTER_8616 + 2, 0xFFFE), ("ds", 0x0000, _DATA_END_8616), ("es", 0x0000, _DATA_END_8616)),
    ("ax", "bx", "cx", "dx", "si", "di", "bp", "flags"),
)


def owner_segments_8616(contract: EntryContract8616) -> dict[str, int]:
    """Return every segment the replay owner maps at entry, including the code segment of the frame target."""
    return dict((*contract.segments, ("cs", contract.return_target[0])))


def _check_8616(contract: EntryContract8616, name: str, value: object) -> None:
    """Reject one witness input the owner cannot realize, with the typed cause."""
    decoded = decode_input_8616(name)
    if decoded is None:
        raise WitnessRejection8616(WitnessRejectionKind8616.UNKNOWN_INPUT, name, "not a register, memory or call-response input name")
    width = contract.width_of(decoded)
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= (1 << width) - 1:
        raise WitnessRejection8616(WitnessRejectionKind8616.OUT_OF_RANGE, name, f"{value!r} is not a {width}-bit value")
    if isinstance(decoded, RegisterInput8616):
        fixed = dict(contract.fixed_registers)
        if decoded.view in fixed:
            raise WitnessRejection8616(WitnessRejectionKind8616.FIXED_INPUT, name, f"the owner fixes it at {fixed[decoded.view]:#06x}")
        if decoded.view not in contract.free_registers:
            raise WitnessRejection8616(WitnessRejectionKind8616.UNKNOWN_INPUT, name, "not a free register of this contract")
    elif isinstance(decoded, MemoryInput8616):
        if decoded.space not in owner_segments_8616(contract):
            raise WitnessRejection8616(WitnessRejectionKind8616.UNKNOWN_INPUT, name, "not a segment the owner maps")
        if not any(space == decoded.space and first <= decoded.offset <= last for space, first, last in contract.free_memory) and not any(
            space != decoded.space and first <= decoded.offset <= last for space, first, last in contract.free_memory
            if owner_segments_8616(contract).get(space) == owner_segments_8616(contract).get(decoded.space)
        ):
            raise WitnessRejection8616(WitnessRejectionKind8616.FIXED_INPUT, name, "the owner fixes this memory range (caller frame or outside the data area)")
    elif decoded.view not in contract.response_registers:
        raise WitnessRejection8616(WitnessRejectionKind8616.UNKNOWN_INPUT, name, "not a register an external call may leave free")


def validate_witness_8616(contract: EntryContract8616, witness: Mapping[str, int]) -> None:
    """Reject a witness the owner cannot realize: an unknown or fixed input, a value out of range or flags it cannot set."""
    for name, value in witness.items():
        _check_8616(contract, name, value)
    unrealizable = witness.get("flags", 0) & ~contract.flags_mask & _REGISTER_MASK_8616
    if unrealizable:
        raise WitnessRejection8616(WitnessRejectionKind8616.UNREALIZABLE_FLAGS, "flags", f"bits {unrealizable:#06x} are outside the mask the owner sets")


def complete_witness_8616(
    contract: EntryContract8616, witness: Mapping[str, int], inputs: Sequence[tuple[str, int]] = (),
) -> tuple[dict[str, int], tuple[str, ...]]:
    """Complete every free input of the region the witness leaves undecided with zero and record each completion.

    ``inputs`` names every free input of the region with its width; without it
    only the free registers of the contract are completed.
    """
    completed = dict(witness)
    names = [name for name, _width in inputs] or list(contract.free_registers)
    widths = dict(inputs)
    completions = tuple(f"completion:{name}=0x{0:0{widths.get(name, 16) // 4}x}" for name in names if name not in completed)
    for name in names:
        completed.setdefault(name, 0)
    validate_witness_8616(contract, completed)
    return completed, completions
