"""Original data-group image for a rebuilt decompiler program.

Layer: Tooling/gates.
Responsibility: derive, from an original executable's load image and its
linker map, the bytes the original program has at its default data-group
offsets, and verify where the rebuilt program places the copy. Generated code
that reads or writes DS storage by proven offset keeps that offset form, so
the rebuilt program must provide the same bytes at the same DS offsets.
Nothing here names, types or owns storage: the image is one linker-defined
address range copied byte for byte, or a typed refusal.
"""

from __future__ import annotations

import hashlib
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum

from pycparser import c_ast

from inertia.lowering.segment_register_state import runtime_segment_state_symbol_8616
from tools.compiler_toolchain.generated_c_contracts import _parse_generated_c

DATA_GROUP_NAME = "DGROUP"
DATA_CLASS = "DATA"
STACK_CLASS = "STACK"
DATA_GROUP_IMAGE_SYMBOL = "inertia_dgroup_image"
DATA_GROUP_IMAGE_MISPLACED_SYMBOL = "inertia_dgroup_image_misplaced"
#: Exit code reserved for the runtime placement guard when it differs from the
#: case expectation; the harness lowers it further when the expectation collides.
DATA_GROUP_IMAGE_GUARD_EXIT_CODE = 0xA7

_GROUP_OFFSET_LIMIT = 0x10000
_DOS_PAGE = 512
_DOS_PARAGRAPH = 16
_MZ_HEADER = struct.Struct("<2s13H")
_SEGMENT_ROW = re.compile(
    r"^ ([0-9A-F]{4,5})H ([0-9A-F]{4,5})H ([0-9A-F]{4,5})H (\S+)[ \t]+(\S+)[ \t]*$", re.MULTILINE
)
_GROUP_ROW = re.compile(r"^ ([0-9A-F]{4}):([0-9A-F]{1,4})[ \t]+(\S+)[ \t]*$", re.MULTILINE)
#: Microsoft maps print this header above one row per group; Turbo Link prints none.
_ORIGIN_TABLE_HEADER = re.compile(r"^ Origin[ \t]+Group[ \t]*$", re.MULTILINE)
#: One Turbo Link "Detailed map of segments" row: linear address, length, class, segment, group.
_DETAILED_GROUP_ROW = re.compile(
    r"^ ([0-9A-F]{4}):([0-9A-F]{4}) ([0-9A-F]{4,5}) C=(\S+)[ \t]+S=(\S+)[ \t]+G=(\S+)", re.MULTILINE
)
_INITIALIZER_COLUMNS = 16


class DataGroupImageStatus(StrEnum):
    """Typed outcome of deriving one original data-group image."""

    RECOVERED = "recovered"
    REFUSED_NOT_MZ = "refused_not_mz"
    REFUSED_MAP_SEGMENTS = "refused_map_segments"
    REFUSED_MAP_GROUP = "refused_map_group"
    REFUSED_RANGE = "refused_range"
    REFUSED_IMAGE_SHORT = "refused_image_short"


class DataGroupImagePlacementStatus(StrEnum):
    """Typed outcome of checking where a rebuilt program placed the image."""

    PLACED = "placed"
    MISPLACED = "misplaced"
    REFUSED_MAP_SEGMENTS = "refused_map_segments"
    REFUSED_MAP_GROUP = "refused_map_group"


class DataGroupImageBindingStatus(StrEnum):
    """Typed state of the original data-group image across one rebuild.

    ``UNUSED`` means the generated code never reads the runtime DS state.
    ``REFUSED_SOURCE`` keeps a generated-C parse refusal; ``REFUSED_IMAGE``
    means no original data group could be derived; ``REFUSED_SEGMENT_STATE_UNINITIALIZED``
    means a generated ``main`` leaves the runtime segment state at zero, so DS
    offsets would address segment 0. ``EMITTED`` records a linked image whose
    placement is not yet verified; the remaining values record the outcome.
    """

    UNUSED = "unused"
    REFUSED_SOURCE = "refused_source"
    REFUSED_IMAGE = "refused_image"
    REFUSED_SEGMENT_STATE_UNINITIALIZED = "refused_segment_state_uninitialized"
    EMITTED = "emitted"
    MISPLACED_LINK = "misplaced_link"
    MISPLACED_RUNTIME = "misplaced_runtime"
    PLACED = "placed"


class DsStateUse(StrEnum):
    """Whether generated expressions read the runtime DS state object."""

    USED = "used"
    UNUSED = "unused"
    REFUSED = "refused"


@dataclass(frozen=True, slots=True)
class LinkerSegment:
    """One segment row of a linker map, in load-image linear offsets.

    ``stop`` is the inclusive address of the last byte, as the map prints it,
    so an empty segment has ``stop == start``.
    """

    start: int
    stop: int
    name: str
    segment_class: str


@dataclass(frozen=True, slots=True)
class DataGroupImage:
    """One original data-group range in group-relative terms.

    ``group_offset`` is the offset within the default data group where the
    rebuilt program must place ``initial_bytes``. ``segments`` lists the map
    rows the range covers and ``source_sha256`` binds the bytes to exactly one
    executable.
    """

    group_offset: int
    initial_bytes: bytes
    segments: tuple[LinkerSegment, ...]
    source_sha256: str

    @property
    def size(self) -> int:
        """Return the number of data-group bytes the image covers."""

        return len(self.initial_bytes)

    def record(self) -> dict[str, object]:
        """Return the JSON-safe provenance record kept in the decompile profile."""

        return {
            "group_offset": self.group_offset,
            "size": self.size,
            "sha256": hashlib.sha256(self.initial_bytes).hexdigest(),
            "source_sha256": self.source_sha256,
            "segments": [(segment.name, segment.start, segment.stop) for segment in self.segments],
        }


@dataclass(frozen=True, slots=True)
class DataGroupImageRecovery:
    """A derived image or the typed reason none exists."""

    status: DataGroupImageStatus
    image: DataGroupImage | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class DataGroupImagePlacement:
    """Where the rebuilt program's first data segment starts within its group."""

    status: DataGroupImagePlacementStatus
    group_offset: int | None = None
    detail: str = ""


def _walk(node: c_ast.Node) -> Iterator[c_ast.Node]:
    """Yield one syntax node and every descendant."""
    yield node
    for _field, child in node.children():
        yield from _walk(child)


def parse_linker_segments(map_text: str) -> tuple[LinkerSegment, ...]:
    """Return the segment table rows of a linker map in printed order."""
    return tuple(
        LinkerSegment(int(match[1], 16), int(match[2], 16), match[4], match[5])
        for match in _SEGMENT_ROW.finditer(map_text)
    )


def data_group_origin(map_text: str) -> int | None:
    """Return the linear load-image offset of the default group, or None.

    A Microsoft map must name the group exactly once in its origin table;
    zero or several origins are not a proof of where DS-relative offsets
    begin. A Turbo Link map prints no origin table, so the group must be
    proved by its detailed rows instead: they have to share one 64 KiB DS
    window above the paragraph of their lowest address. A map that prints an
    origin table is decided by that table alone.
    """
    if _ORIGIN_TABLE_HEADER.search(map_text) is not None:
        origins = [
            int(match[1], 16) * _DOS_PARAGRAPH + int(match[2], 16)
            for match in _GROUP_ROW.finditer(map_text)
            if match[3] == DATA_GROUP_NAME
        ]
        return origins[0] if len(origins) == 1 else None
    rows = [
        (
            int(match[1], 16) * _DOS_PARAGRAPH + int(match[2], 16),
            int(match[3], 16),
        )
        for match in _DETAILED_GROUP_ROW.finditer(map_text)
        if match[6] == DATA_GROUP_NAME
    ]
    if not rows:
        return None
    lowest = min(start for start, _length in rows)
    origin = lowest - lowest % _DOS_PARAGRAPH
    if max(start + length for start, length in rows) - origin > _GROUP_OFFSET_LIMIT:
        return None
    return origin


def load_image(exe_bytes: bytes) -> bytes | None:
    """Return the bytes the DOS loader places in memory, or None for a non-MZ file."""
    if len(exe_bytes) < _MZ_HEADER.size:
        return None
    magic, last_page_bytes, pages, _relocations, header_paragraphs, *_ = _MZ_HEADER.unpack_from(exe_bytes)
    if magic != b"MZ" or header_paragraphs == 0 or pages == 0:
        return None
    header = header_paragraphs * _DOS_PARAGRAPH
    total = (pages - 1) * _DOS_PAGE + last_page_bytes
    if not 0 < last_page_bytes <= _DOS_PAGE or not header <= total <= len(exe_bytes):
        return None
    return exe_bytes[header:total]


def _covered_segments(segments: tuple[LinkerSegment, ...], start: int, end: int) -> tuple[LinkerSegment, ...]:
    """Return the rows that lie inside one linear range."""
    return tuple(segment for segment in segments if start <= segment.start and segment.stop < end)


def recover_data_group_image(exe_bytes: bytes, map_text: str) -> DataGroupImageRecovery:
    """Copy the original default data group, from its first data segment to its stack.

    Linker map addresses are linear offsets into the load image, so the group
    origin turns them into DS-relative offsets. Bytes beyond the file belong to
    uninitialized storage and are zero. A map without data or stack rows,
    without one default group, a range outside the group or a file that does
    not hold the initialized data start is a typed refusal.
    """
    segments = parse_linker_segments(map_text)
    data_rows = tuple(segment for segment in segments if segment.segment_class == DATA_CLASS)
    stack_rows = tuple(segment for segment in segments if segment.segment_class == STACK_CLASS)
    if not data_rows or not stack_rows:
        return DataGroupImageRecovery(
            DataGroupImageStatus.REFUSED_MAP_SEGMENTS,
            detail=f"linker map rows data={len(data_rows)} stack={len(stack_rows)}",
        )
    origin = data_group_origin(map_text)
    if origin is None:
        return DataGroupImageRecovery(
            DataGroupImageStatus.REFUSED_MAP_GROUP,
            detail=f"linker map proves no {DATA_GROUP_NAME} origin",
        )
    start = min(segment.start for segment in data_rows)
    end = min(segment.start for segment in stack_rows)
    group_offset, size = start - origin, end - start
    if group_offset < 0 or group_offset + size > _GROUP_OFFSET_LIMIT:
        return DataGroupImageRecovery(
            DataGroupImageStatus.REFUSED_RANGE,
            detail=f"data range {start:#x}..{end:#x} does not fit {DATA_GROUP_NAME} at {origin:#x}",
        )
    image_bytes = load_image(exe_bytes)
    if image_bytes is None:
        return DataGroupImageRecovery(
            DataGroupImageStatus.REFUSED_NOT_MZ, detail="executable is not a bounded MZ image"
        )
    if start >= len(image_bytes):
        return DataGroupImageRecovery(
            DataGroupImageStatus.REFUSED_IMAGE_SHORT,
            detail=f"load image holds {len(image_bytes):#x} bytes, data starts at {start:#x}",
        )
    return DataGroupImageRecovery(
        DataGroupImageStatus.RECOVERED,
        image=DataGroupImage(
            group_offset=group_offset,
            initial_bytes=image_bytes[start:min(end, len(image_bytes))].ljust(size, b"\x00"),
            segments=_covered_segments(segments, start, end),
            source_sha256=hashlib.sha256(exe_bytes).hexdigest(),
        ),
    )


def check_data_group_image_placement(rebuilt_map_text: str, image: DataGroupImage) -> DataGroupImagePlacement:
    """Compare the rebuilt program's first data segment with the image offset."""
    segments = parse_linker_segments(rebuilt_map_text)
    data_rows = tuple(segment for segment in segments if segment.segment_class == DATA_CLASS)
    if not data_rows:
        return DataGroupImagePlacement(
            DataGroupImagePlacementStatus.REFUSED_MAP_SEGMENTS, detail="rebuilt linker map lacks DATA rows"
        )
    origin = data_group_origin(rebuilt_map_text)
    if origin is None:
        return DataGroupImagePlacement(
            DataGroupImagePlacementStatus.REFUSED_MAP_GROUP,
            detail=f"rebuilt linker map proves no {DATA_GROUP_NAME} origin",
        )
    observed = min(segment.start for segment in data_rows) - origin
    if observed == image.group_offset:
        return DataGroupImagePlacement(DataGroupImagePlacementStatus.PLACED, observed)
    return DataGroupImagePlacement(
        DataGroupImagePlacementStatus.MISPLACED,
        observed,
        detail=f"rebuilt data starts at group offset {observed:#x}, image needs {image.group_offset:#x}",
    )


def generated_code_ds_state_use(source: str) -> tuple[DsStateUse, str]:
    """Return whether generated expressions read the runtime DS state object.

    Only expression uses count: a declaration alone does not address storage.
    A source the generated-C parser rejects is a typed refusal carrying the
    parser's reason as detail.
    """
    ds_symbol = runtime_segment_state_symbol_8616("ds")
    try:
        parsed = _parse_generated_c(source)
    except ValueError as error:
        return DsStateUse.REFUSED, str(error)
    used = any(isinstance(node, c_ast.ID) and node.name == ds_symbol for node in _walk(parsed))
    return (DsStateUse.USED if used else DsStateUse.UNUSED), ""


def data_group_image_guard_exit_code(expected_exit_code: int | None) -> int:
    """Reserve a placement-guard exit code distinct from the case expectation."""
    code = DATA_GROUP_IMAGE_GUARD_EXIT_CODE
    while code == expected_exit_code:
        code -= 1
    return code


def data_group_image_support_source(image: DataGroupImage) -> str:
    """Emit the image array and its placement flag ahead of every other data item.

    The array carries only the leading bytes up to its last nonzero one; C
    zero-fills the rest, which reproduces the original uninitialized storage.
    The runtime object must also be linked ahead of every other object
    (``CompilerToolchain.link_argv`` leading objects): a startup object that
    precedes it would hold the first bytes of the default group instead.
    """
    written = image.initial_bytes.rstrip(b"\x00") or b"\x00"
    rows = [
        "    " + ", ".join(f"0x{byte:02x}" for byte in written[index : index + _INITIALIZER_COLUMNS]) + ","
        for index in range(0, len(written), _INITIALIZER_COLUMNS)
    ]
    names = ", ".join(segment.name for segment in image.segments)
    return (
        f"/* Original {DATA_GROUP_NAME} bytes at their original DS offsets ({names}). */\n"
        f"unsigned char {DATA_GROUP_IMAGE_SYMBOL}[{image.size}] = {{\n" + "\n".join(rows) + "\n};\n"
        f"int {DATA_GROUP_IMAGE_MISPLACED_SYMBOL};\n"
    )
