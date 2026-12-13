"""Initial real-mode CPU state of the pinned kvikdos MZ loader.

Layer: frontend.
Responsibility: project a fresh top-level launch from verified MZ bytes.
Only ordinary unpatched images with a full conventional memory grant are
covered. This model supplies no memory, handler or reachability certificate.
"""

from __future__ import annotations

from dataclasses import dataclass
from struct import pack_into

from inertia.frontend.real16_resize_response8616 import RESIZE_CONVENTIONAL_END_8616, RESIZE_NATIVE_PSP_SEGMENT_8616
from inertia.frontend.x86_16.mz_invocation_source import mz_boot_coordinates_8616
from inertia.frontend.x86_16.mz_load_source import parse_mz, relocate_mz_load_module

KVIKDOS_RUNNER_SHA256: str = "a720efdd4f12496413da611f748e57a13c12155dd8b3059983536ac096674942"
_PSP = RESIZE_NATIVE_PSP_SEGMENT_8616
_LOAD = _PSP + 0x10
KVIKDOS_ENV_SEGMENT: int = 0x94
_AVAILABLE = RESIZE_CONVENTIONAL_END_8616 - _LOAD


@dataclass(frozen=True)
class KvikdosInitialRegisters:
    """Low words and cleared high lanes initialized before the first vCPU run."""

    cs: int
    ip: int
    ss: int
    esp: int
    esi: int
    edi: int
    eax: int = 0
    ebx: int = 0
    ecx: int = 0xFF
    edx: int = _PSP
    ebp: int = 0x91C
    eflags: int = 0x202
    ds: int = _PSP
    es: int = _PSP
    fs: int = KVIKDOS_ENV_SEGMENT
    gs: int = KVIKDOS_ENV_SEGMENT


def initial_mz_registers(data: bytes, runner_sha256: str) -> KvikdosInitialRegisters | None:
    """Derive loader.c register writes under the default top-level harness profile."""
    if runner_sha256 != KVIKDOS_RUNNER_SHA256:
        return None
    try:
        exe = parse_mz(data)
        coords = mz_boot_coordinates_8616(exe, _LOAD)
        image = relocate_mz_load_module(exe, _LOAD)
    except ValueError:
        # Non-MZ programs and malformed header/relocation coordinates have no projection.
        return None
    pages = int.from_bytes(data[4:6], "little")
    header = int.from_bytes(data[8:10], "little")
    # kvikdos masks the page count and reserves whole pages before subtracting the header.
    minimum = pages * 32 - header + exe.minalloc
    if pages > 0x7FF or exe.maxalloc != 0xFFFF or minimum > _AVAILABLE:
        return None
    if exe.entry_cs * 16 + coords.entry_offset >= len(image):
        return None
    if not coords.stack_offset or exe.stack_ss * 16 + coords.stack_offset > minimum * 16:
        return None
    # The loader may replace an EXEPACK stub and change IP at these header offsets.
    if coords.entry_offset in (16, 18, 20):
        return None
    return KvikdosInitialRegisters(
        cs=coords.entry_segment, ip=coords.entry_offset, ss=coords.stack_segment,
        esp=coords.stack_offset, esi=coords.entry_offset, edi=coords.stack_offset,
    )


def initial_vectors() -> bytes:
    """Build run.c's 256 dispatcher vectors, including the special EMS entry."""
    vectors = bytearray(1024)
    for number in range(256):
        pack_into("<HH", vectors, number * 4, number, 0x54)
    pack_into("<HH", vectors, 0x67 * 4, 0x12, 0x51)
    return bytes(vectors)


def initial_program_arena() -> bytes:
    """Apply the empty-tail PSP writes to a fresh anonymous full-grant mapping.

    These are the bytes before overlaying the relocated MZ image. The DOS
    environment segment below the PSP is outside this allocation.
    """
    arena = bytearray((RESIZE_CONVENTIONAL_END_8616 - _PSP) * 16)
    pack_into("<HH", arena, 0, 0x20CD, RESIZE_CONVENTIONAL_END_8616)
    pack_into("<BI", arena, 5, 0x9A, 0xC0)
    arena[0x0A:0x16] = initial_vectors()[0x22 * 4:0x25 * 4]
    pack_into("<H", arena, 0x2C, KVIKDOS_ENV_SEGMENT)
    pack_into("<HHHI", arena, 0x32, 20, 0x18, _PSP, 0xFFFFFFFF)
    pack_into("<H", arena, 0x40, 5)
    arena[0x50:0x53] = b"\xcd\x21\xcb"
    arena[0x80:0x82] = b"\x00\r"
    return bytes(arena)
