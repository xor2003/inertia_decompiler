# cython: language_level=3, infer_types=True
"""Parse and relocate source-backed DOS MZ load modules.

Layer: Frontend.
Responsibility: own the architecture-neutral MZ format validation, exact
load-module bytes and relocation arithmetic shared by native execution and
source-derived invocation proofs. This owner knows no dosunit backend,
solver, program environment, inferred selector or success verdict.
"""

from __future__ import annotations
import typing
import cython

from dataclasses import dataclass
from enum import StrEnum
import dataclasses

MAX_MZ_RELOCATIONS: cython.longlong = 0x4000

__all__ = [
    "MAX_MZ_RELOCATIONS", "MZFormatError8616", "MZFormatRefusal8616", "MzExe", "parse_mz", "refuse_unloadable_mz_8616", "relocate_mz_load_module",
]


class MZFormatRefusal8616(StrEnum):
    """Typed reason one DOS MZ executable is not a loadable image."""

    NOT_MZ = "not_mz"
    BAD_SIZE_FIELDS = "bad_size_fields"
    BAD_IMAGE_SIZE = "bad_image_size"
    BAD_RELOCATION_TABLE = "bad_relocation_table"
    RELOCATION_OUTSIDE_IMAGE = "relocation_outside_image"
    ENTRY_OUTSIDE_IMAGE = "entry_outside_image"


class MZFormatError8616(ValueError):
    """One typed refusal of a malformed DOS MZ executable.

    It stays a ``ValueError`` for callers that catch that; the kind names
    the boundary that refused.
    """

    kind: MZFormatRefusal8616
    detail: str

    def __init__(self, kind: MZFormatRefusal8616, detail: str) -> None:
        """Keep the typed cause and the detail of one refusal."""
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


@dataclasses.dataclass(frozen=True, )
class MzExe:
    """Parsed MZ header fields, the load-module bytes and relocation records.

    ``image`` is the byte range the DOS loader copies (everything after the
    header up to the declared exe size). ``relocations`` are ``(offset,
    segment)`` pairs whose stored words are relative to the image start.
    """

    image: object
    relocations: object
    minalloc: cython.longlong
    maxalloc: cython.longlong
    entry_cs: cython.longlong
    entry_ip: cython.longlong
    stack_ss: cython.longlong
    stack_sp: cython.longlong
    checksum: cython.longlong


@cython.ccall
def parse_mz(data: object) -> MzExe:
    """Parse and validate a DOS MZ executable's load module and relocation table.

    This is the strict reader of a source-backed load module: it needs the
    declared page count to slice the exact module bytes. A refusal is typed.
    Relocation targets and the entry are deliberately not checked here: shipped
    executables relocate words beyond the image and its minimum allocation,
    which the DOS loader patches in the memory it allocates, and the entry is
    the invocation owner's contract.
    """
    if len(data) < 0x1C or data[:2] not in {b"MZ", b"ZM"}:
        raise MZFormatError8616(MZFormatRefusal8616.NOT_MZ, "real16 replay requires a DOS MZ executable")
    lastsize = int.from_bytes(data[0x02:0x04], "little")
    nblocks = int.from_bytes(data[0x04:0x06], "little")
    nreloc = int.from_bytes(data[0x06:0x08], "little")
    hdr_paras = int.from_bytes(data[0x08:0x0A], "little")
    minalloc = int.from_bytes(data[0x0A:0x0C], "little")
    maxalloc = int.from_bytes(data[0x0C:0x0E], "little")
    stack_ss = int.from_bytes(data[0x0E:0x10], "little")
    stack_sp = int.from_bytes(data[0x10:0x12], "little")
    checksum = int.from_bytes(data[0x12:0x14], "little")
    entry_ip = int.from_bytes(data[0x14:0x16], "little")
    entry_cs = int.from_bytes(data[0x16:0x18], "little")
    reloc_pos = int.from_bytes(data[0x18:0x1A], "little")
    if nblocks == 0 or lastsize > 511 or minalloc > maxalloc:
        raise MZFormatError8616(MZFormatRefusal8616.BAD_SIZE_FIELDS, "invalid MZ page count, last-page size or allocation bounds")
    exe_size = ((nblocks - 1) << 9) + lastsize if lastsize else nblocks << 9
    header_size = hdr_paras << 4
    if header_size < 0x1C or exe_size <= header_size or exe_size > len(data):
        raise MZFormatError8616(MZFormatRefusal8616.BAD_IMAGE_SIZE, "bad MZ image/header sizes")
    if nreloc > MAX_MZ_RELOCATIONS or (nreloc and (reloc_pos < 0x1C or reloc_pos + nreloc * 4 > header_size)):
        raise MZFormatError8616(MZFormatRefusal8616.BAD_RELOCATION_TABLE, "truncated or excessive MZ relocation table")
    relocs: list[tuple[cython.longlong, cython.longlong]] = []
    for index in range(nreloc):
        at = reloc_pos + index * 4
        relocs.append(
            (int.from_bytes(data[at:at + 2], "little"),
             int.from_bytes(data[at + 2:at + 4], "little"))
        )
    image = data[header_size:exe_size]
    return MzExe(
        image=image, relocations=tuple(relocs),
        minalloc=minalloc, maxalloc=maxalloc,
        entry_cs=entry_cs, entry_ip=entry_ip, stack_ss=stack_ss, stack_sp=stack_sp,
        checksum=checksum,
    )


@cython.ccall
def refuse_unloadable_mz_8616(data: object) -> None:
    """Refuse a DOS MZ file no loader can map soundly; each refusal names its typed cause.

    These are the rules the loader backend itself depends on, and only those:
    the header fits in the file, an image or a relocation table the header
    declares fits in the file, the table lies inside the header, and the entry
    lies inside the bytes DOS loads (the image and its minimum allocation). A
    header that declares no page count states no image length and is not
    refused for that: the loader maps what the file holds. The entry check is
    ``entry_cs:entry_ip`` below the end of what DOS loads; a file that passes
    is mapped exactly as before this check existed.
    """
    lastsize = int.from_bytes(data[0x02:0x04], "little")
    nblocks = int.from_bytes(data[0x04:0x06], "little")
    nreloc = int.from_bytes(data[0x06:0x08], "little")
    hdr_paras = int.from_bytes(data[0x08:0x0A], "little")
    minalloc = int.from_bytes(data[0x0A:0x0C], "little")
    entry_ip = int.from_bytes(data[0x14:0x16], "little")
    entry_cs = int.from_bytes(data[0x16:0x18], "little")
    reloc_pos = int.from_bytes(data[0x18:0x1A], "little")
    header_size = hdr_paras << 4
    if header_size < 0x1C or header_size > len(data):
        raise MZFormatError8616(
            MZFormatRefusal8616.BAD_IMAGE_SIZE, f"the {header_size:#x}-byte MZ header does not fit the {len(data):#x}-byte file",
        )
    table_end = reloc_pos + nreloc * 4
    if nreloc > MAX_MZ_RELOCATIONS or (nreloc and (reloc_pos < 0x1C or table_end > header_size)):
        raise MZFormatError8616(
            MZFormatRefusal8616.BAD_RELOCATION_TABLE,
            f"the MZ relocation table {reloc_pos:#x}..{table_end:#x} does not fit the {header_size:#x}-byte header",
        )
    exe_size = (((nblocks - 1) << 9) + lastsize if lastsize else nblocks << 9) if nblocks else len(data)
    if exe_size > len(data):
        raise MZFormatError8616(
            MZFormatRefusal8616.BAD_IMAGE_SIZE, f"the MZ header declares a {exe_size:#x}-byte image the {len(data):#x}-byte file does not hold",
        )
    loaded_end = exe_size - header_size + (minalloc << 4)
    if (entry_cs << 4) + entry_ip >= loaded_end:
        raise MZFormatError8616(
            MZFormatRefusal8616.ENTRY_OUTSIDE_IMAGE,
            f"the MZ entry {entry_cs:#x}:{entry_ip:#x} lies outside the {loaded_end:#x} bytes DOS loads",
        )


@cython.ccall
def relocate_mz_load_module(exe: MzExe, load_segment: cython.longlong) -> bytes:
    """Apply MZ relocations by adding the load paragraph to each stored word."""
    offset: object
    segment: object
    image = bytearray(exe.image)
    for offset, segment in exe.relocations:
        target = segment * 16 + offset
        if target + 2 > len(image):
            raise MZFormatError8616(MZFormatRefusal8616.RELOCATION_OUTSIDE_IMAGE, "MZ relocation outside load image")
        stored = int.from_bytes(image[target:target + 2], "little")
        image[target:target + 2] = ((stored + load_segment) & 0xFFFF).to_bytes(2, "little")
    return bytes(image)

