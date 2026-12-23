"""Minimal relocatable DOS MZ fixtures through the existing frontend loader.

Layer: Tooling/development harness.
Responsibility: build one minimal relocatable DOS MZ executable from
hand-worked bytes with the existing container owner, load it through the
existing loader backend, read back the relocation the loader applied, lift the
entry block of the loaded image through the existing frontend, and build the
three malformed executables the loader boundary must refuse with a typed
cause. Every byte comes from a constant here, so a clean checkout regenerates
each fixture deterministically without a compiler, a DOS process or a
sidecar. The loader and the validating parser are the owners under test;
nothing here relocates, parses or validates an image itself.
"""

from __future__ import annotations

import typing
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import angr

import inertia.frontend.x86_16.load_dos_mz  # noqa: F401 - registers the DOS MZ backend with the loader before any load
from inertia.frontend.x86_16.mz_image import UnpackedMZImage
from inertia.frontend.x86_16.mz_load_source import MzExe, parse_mz

from .fixtures import LiftedBlock8616, lift_loaded_block_8616

__all__ = [
    "LoadedMZ8616",
    "MZMalformation8616",
    "load_mz_8616",
    "malformed_mz_8616",
    "relocatable_mz_8616",
    "verified_relocation_8616",
]

# ``mov ax, 1`` then ``mov ds, ax``: the immediate is the link-time segment of
# the data paragraph. ``mov ax, [0]`` reads the first word of that paragraph.
_MZ_CODE_8616: bytes = bytes.fromhex("b801008ed8a10000c3")
_MZ_DATA_8616: bytes = bytes.fromhex("3412")
_MZ_DATA_PARAGRAPH_8616: int = 0x10
_MZ_LINK_TIME_SEGMENT_8616: int = 0x1
_MZ_LOAD_BASE_8616: int = 0x1000
_MZ_STACK_8616: tuple[int, int] = (0x1, 0x100)


class MZMalformation8616(StrEnum):
    """One way a minimal MZ executable is made malformed, one loader boundary each."""

    TRUNCATED_IMAGE = "truncated_image"
    INVALID_RELOCATION = "invalid_relocation"
    INVALID_ENTRY = "invalid_entry"


def _image_8616(code: bytes = _MZ_CODE_8616) -> bytes:
    """Return the load image: the code paragraph, then the data paragraph."""
    return code.ljust(_MZ_DATA_PARAGRAPH_8616, b"\x90") + _MZ_DATA_8616


def relocatable_mz_8616() -> bytes:
    """Return the minimal relocatable executable: one relocation on the segment word of the code."""
    built = UnpackedMZImage(
        image=_image_8616(), relocations=((0, 1),), entry_cs=0, entry_ip=0, stack_ss=_MZ_STACK_8616[0], stack_sp=_MZ_STACK_8616[1],
    ).to_mz_bytes()
    return typing.cast("bytes", built)


def malformed_mz_8616(kind: MZMalformation8616) -> bytes:
    """Return the relocatable executable with exactly one malformation."""
    valid = relocatable_mz_8616()
    if kind is MZMalformation8616.TRUNCATED_IMAGE:
        # The header still declares the whole image; the file holds less of it.
        return valid[:-4]
    if kind is MZMalformation8616.INVALID_RELOCATION:
        # Three relocation records are declared behind a header that holds two.
        table = bytearray(valid)
        table[0x06:0x08] = (3).to_bytes(2, "little")
        return bytes(table)
    if kind is MZMalformation8616.INVALID_ENTRY:
        built = UnpackedMZImage(
            image=_image_8616(), relocations=((0, 1),), entry_cs=5, entry_ip=0x20, stack_ss=_MZ_STACK_8616[0], stack_sp=_MZ_STACK_8616[1],
        ).to_mz_bytes()
        return typing.cast("bytes", built)
    raise ValueError(f"{kind!r} names no known malformation")


@dataclass(frozen=True, )
class LoadedMZ8616:
    """One executable as the existing loader holds it: the parsed image, the load and the relocated word."""

    exe: MzExe
    load_segment: int
    entry: int
    relocation_address: int
    relocated_word: int
    project: object


def _relocation_8616(exe: MzExe) -> tuple[int, int]:
    """Return the one relocation record of a parsed MZ image as ``(offset, segment)``.

    The parser types its records as ``object``: this loader boundary narrows them.
    """
    relocations = exe.relocations
    if not isinstance(relocations, tuple) or len(relocations) != 1 or not isinstance(relocations[0], tuple):
        raise TypeError(f"expected one relocation record of a parsed MZ image, found {relocations!r}")
    offset, segment = relocations[0]
    if not isinstance(offset, int) or not isinstance(segment, int):
        raise TypeError(f"the relocation record {relocations[0]!r} is not a pair of integers")
    return offset, segment


def load_mz_8616(data: bytes, directory: Path, *, base: int = _MZ_LOAD_BASE_8616) -> LoadedMZ8616:
    """Load ``data`` through the existing loader backend at ``base``; a malformed image is refused there.

    The validating parser refuses first; what it accepted is then loaded and
    the relocated word is read back from the loader's own memory.
    """
    exe = parse_mz(data)
    path = directory / "fixture.exe"
    path.write_bytes(data)
    project = angr.Project(str(path), auto_load_libs=False, simos="DOS", main_opts={"base_addr": base})
    relocation_offset, relocation_segment = _relocation_8616(exe)
    relocation_address = base + (relocation_segment << 4) + relocation_offset
    relocated = project.loader.memory.load(relocation_address, 2)
    if len(relocated) != 2:
        raise ValueError(f"the loader holds no word at the relocation address {relocation_address:#x}")
    return LoadedMZ8616(
        exe, base >> 4, project.entry, relocation_address, int.from_bytes(relocated, "little"), project,
    )


def verified_relocation_8616(loaded: LoadedMZ8616) -> bool:
    """Return whether the loader added exactly its load segment to the relocated word."""
    relocation_offset, relocation_segment = _relocation_8616(loaded.exe)
    at = (relocation_segment << 4) + relocation_offset
    image = loaded.exe.image
    if not isinstance(image, bytes):
        raise TypeError(f"the parsed MZ load module is {type(image).__name__}, not bytes")
    stored = int.from_bytes(image[at:at + 2], "little")
    return loaded.relocated_word == (stored + loaded.load_segment) & 0xFFFF


def lift_mz_entry_8616(loaded: LoadedMZ8616) -> LiftedBlock8616:
    """Lift the entry block of the loaded image through the existing frontend and importer."""
    return lift_loaded_block_8616(typing.cast("angr.Project", loaded.project), loaded.entry)
