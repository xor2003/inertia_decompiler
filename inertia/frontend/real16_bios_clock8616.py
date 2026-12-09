"""BIOS clock reads for the modeled real-mode environment.

Layer: Frontend.
Responsibility: project INT 1Ah/AH=00h from initialized BIOS data, including
the midnight-byte reset. Consuming boundaries authenticate the IVT and memory.
"""

from __future__ import annotations

from dataclasses import dataclass

BIOS_CLOCK_VECTOR: int = 0x1A
BIOS_CLOCK_FUNCTION: int = 0
BIOS_CLOCK_BDA_ADDRESS: int = 0x46C
BIOS_CLOCK_BDA_BYTES: int = 5
BIOS_CLOCK_ROLLOVER_ADDRESS: int = 0x470


@dataclass(frozen=True, slots=True)
class BiosClockPolicy:
    """Explicit external clock handler that admits the bounded BIOS summary."""

    segment: int
    offset: int

    def __post_init__(self) -> None:
        """Require an exact real-mode far-pointer encoding."""
        if any(type(word) is not int or not 0 <= word <= 0xFFFF for word in (self.segment, self.offset)):
            raise ValueError("BIOS clock entry needs a segment and offset word")
        if not 0 < (self.segment << 4) + self.offset < 0x100000:
            raise ValueError("BIOS clock entry lies outside the real-mode physical range")

    def vector_bytes(self) -> bytes:
        """Return the unchanged IVT slot required by the clock query."""
        return self.offset.to_bytes(2, "little") + self.segment.to_bytes(2, "little")


@dataclass(frozen=True, slots=True)
class BiosClockReading:
    """The two tick words and rollover byte read before the BDA reset."""

    cx: int
    dx: int
    al: int


def bios_clock_reading(data: bytes) -> BiosClockReading:
    """Decode native BDA bytes and keep the low and high tick words distinct."""
    if len(data) != BIOS_CLOCK_BDA_BYTES:
        raise ValueError("BIOS clock needs five initialized BDA bytes")
    return BiosClockReading(int.from_bytes(data[2:4], "little"), int.from_bytes(data[:2], "little"), data[4])


def bios_clock_policy_document(policy: BiosClockPolicy) -> dict[str, int]:
    """Serialize an explicit handler for stable environment identity."""
    return {"segment": policy.segment, "offset": policy.offset}


def parse_bios_clock_policy(value: object) -> BiosClockPolicy | None:
    """Admit only the exact handler coordinates of a declared BIOS clock."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"segment", "offset"}:
        raise ValueError("bios_clock requires segment and offset")
    return BiosClockPolicy(value["segment"], value["offset"])
