"""Parse and emit OMF pattern data for optional signature catalogs.

Layer: Optional evidence/reporting.
Responsibility: parse optional OMF/PAT signature evidence without controlling decompiler semantics.
"""

from __future__ import annotations

import contextlib
import gc
import hashlib
import importlib
import os
import pickle
import re
import subprocess
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from functools import lru_cache, update_wrapper
from pathlib import Path
from typing import Any

from tools.signatures.flair_paths import flair_signature_root
from tools.signatures.pat_literal_filter import required_pat_literal
from tools.signatures.pickle_cache import read_signature_pickle
from tools.signatures.signature_matching_policy import signature_matching_disabled

# The optional native backend exposes a dynamic third-party API.
try:
    _hyperscan: Any = importlib.import_module("hyperscan")
except ModuleNotFoundError as exc:
    if exc.name != "hyperscan":
        raise
    _hyperscan = None


@dataclass(frozen=True)
class PatPublicName:
    """Named public or referenced symbol at a module-relative byte offset."""
    offset: int
    name: str


class PatFixupKind(StrEnum):
    """Typed OMF relocation mode/kind projection retained from FIXUPP evidence."""

    SELF_RELATIVE_OFFSET16 = "self_relative_offset16"
    UNSUPPORTED = "unsupported"


class PatLinkerIdentityVerdict(StrEnum):
    """Bounded verdict for one candidate reference authentication."""

    PROVEN = "proven"
    UNRESOLVED_REFERENCE = "unresolved_reference"
    UNSUPPORTED_REFERENCE = "unsupported_reference"
    MALFORMED_REFERENCE = "malformed_reference"
    AMBIGUOUS_ANCHOR = "ambiguous_anchor"
    DISPLACEMENT_OUT_OF_RANGE = "displacement_out_of_range"
    TARGET_MISMATCH = "target_mismatch"


class PatReferenceDecodeVerdict(StrEnum):
    """Outcome of decoding the native displacement field a reference claims."""

    DECODED = "decoded"
    UNAVAILABLE = "unavailable"
    REFUSED = "refused"


@dataclass(frozen=True)
class PatReferenceDecoding:
    """One registered architecture's read of a self-relative displacement field."""

    verdict: PatReferenceDecodeVerdict
    instruction_address: int | None = None
    encoded_signed_displacement: int | None = None


@dataclass(frozen=True)
class PatLinkerReference:
    """Authenticated OMF relocation projection for one PAT referenced name.

    ``offset`` is the pattern-relative relocation field offset. ``kind`` is
    the authenticated OMF mode/location class, never inferred from names or
    opcodes. The remaining fields bind the projection to its producing
    library/object and exact FIXUPP subrecord bytes.
    """
    offset: int
    width_bytes: int
    kind: PatFixupKind
    target_public_identity: str
    explicit_target_displacement: int | None
    source_library_sha256: str
    source_object_sha256: str
    source_segment_index: int
    source_segment_offset: int
    fixupp_record_offset: int
    raw_fixupp_subrecord: bytes


@dataclass(frozen=True)
class PatLinkerIdentityEvidence:
    """Per-reference authentication record for one repeated-match candidate.

    This is a library layout pattern identity only; it never asserts an
    executable target, CS behavior, ABI, or control semantics.
    """
    candidate_public_address: int
    reference: PatLinkerReference
    field_address: int
    encoded_signed_displacement: int | None
    anchor_public_address: int | None
    anchor_checked_range: tuple[int, int] | None
    verdict: PatLinkerIdentityVerdict


@dataclass(frozen=True)
class PatModule:
    """Parsed PAT bytes, symbol offsets and optional source provenance."""
    source_path: str
    compiler_name: str
    module_name: str
    pattern_bytes: tuple[int | None, ...]
    module_length: int
    public_names: tuple[PatPublicName, ...]
    referenced_names: tuple[PatPublicName, ...]
    tail_bytes: tuple[int | None, ...]
    linker_references: tuple[PatLinkerReference, ...] = ()


@dataclass(frozen=True)
class LocalPatMatchResult:
    """Unique labels and fully checked pattern extents, including masked fixups."""
    code_labels: dict[int, str]
    code_ranges: dict[int, tuple[int, int]]
    source_formats: tuple[str, ...]
    matched_compiler_names: tuple[str, ...] = ()
    linker_evidence: tuple[PatLinkerIdentityEvidence, ...] = ()


@dataclass
class _OMFSegment:
    name: str
    class_name: str
    declared_length: int
    data: bytearray
    max_written_end: int = 0
    written_ranges: list[tuple[int, int]] = field(default_factory=list)


@dataclass(frozen=True)
class _OMFPublic:
    seg_index: int
    offset: int
    name: str


@dataclass(frozen=True)
class _OMFFixupRef:
    seg_index: int
    offset: int
    width: int
    name: str
    self_relative: bool = False
    location_kind: int = -1
    explicit_target_displacement: int | None = None
    record_offset: int = -1
    raw_subrecord: bytes = b""


@dataclass(frozen=True)
class _OMFDataRecordContext:
    seg_index: int
    data_offset: int
    data_length: int


@dataclass(frozen=True)
class OMFModuleBlob:
    """Object module bytes and archive page/dependency coordinates."""
    module_name: str
    data: bytes
    page_offset: int
    page_number: int
    dependency_indexes: tuple[int, ...] = ()


@dataclass(frozen=True)
class MicrosoftLibHeader:
    """Page geometry and dictionary policy of an OMF library archive."""
    page_size: int
    dictionary_offset: int
    dictionary_blocks: int
    case_sensitive: bool


@dataclass(frozen=True)
class MicrosoftLibExtendedRecord:
    """Extended archive dependency record indexed by module page."""
    page_number: int
    dependency_offset: int
    dependency_indexes: tuple[int, ...]


@dataclass(frozen=True)
class MicrosoftLibDictionaryEntry:
    """Symbol-to-module entry and its hashed dictionary coordinates."""
    symbol_name: str
    module_page: int
    page_index: int
    bucket_index: int


@dataclass(frozen=True)
class MicrosoftLibMetadata:
    """Parsed library archive with modules, symbols and dependency records."""
    header: MicrosoftLibHeader
    modules: tuple[OMFModuleBlob, ...]
    dictionary_entries: tuple[MicrosoftLibDictionaryEntry, ...]
    extended_records: tuple[MicrosoftLibExtendedRecord, ...]


@dataclass(frozen=True)
class CachedPatRegexSpec:
    """Cached backend patterns and a necessary literal, never sufficient proof."""

    source_path: str
    compiler_name: str
    module_name: str
    regex_source: bytes
    scan_source: bytes
    checked_match_length: int
    module_length: int
    public_names: tuple[PatPublicName, ...]
    referenced_names: tuple[PatPublicName, ...]
    required_literal: bytes = b""
    linker_references: tuple[PatLinkerReference, ...] = ()

    @property
    def has_linker_references(self) -> bool:
        """Whether typed linker provenance records accompany this spec."""
        return bool(self.linker_references)


@dataclass(frozen=True)
class SlimPatMatchSpec:
    """Scan-time subset of one cached spec; heavy records stay on disk.

    ``linker_references`` and ``referenced_names`` stay empty here. Specs with
    a positive ``linker_reference_count`` are materialized through
    ``PatSpecMetaStore`` only when a scan hit requires provenance
    authentication, so the full catalog never materializes inside a worker.
    """

    source_path: str
    compiler_name: str
    module_name: str
    regex_source: bytes
    scan_source: bytes
    checked_match_length: int
    module_length: int
    public_names: tuple[PatPublicName, ...]
    required_literal: bytes
    linker_reference_count: int
    meta_index: int

    @property
    def has_linker_references(self) -> bool:
        """Whether on-disk linker provenance records exist for this spec."""
        return self.linker_reference_count > 0

    linker_references: tuple[PatLinkerReference, ...] = ()
    referenced_names: tuple[PatPublicName, ...] = ()


type _PatMatchSpec = PatModule | CachedPatRegexSpec | SlimPatMatchSpec


class PatSpecMetaStore:
    """Random-access heavy spec records kept outside match memory.

    Layer: Optional evidence/reporting.
    Responsibility: lazily decode per-spec linker provenance records from an
    indexed blob via positioned reads; safe to share across fork workers
    because ``os.pread`` never moves a shared file cursor.
    """

    def __init__(self, blob_path: Path, offsets: tuple[int, ...]) -> None:
        self._blob_path = blob_path
        self._offsets = offsets
        self._fd: int | None = None

    def record(self, index: int) -> tuple[tuple[PatPublicName, ...], tuple[PatLinkerReference, ...]]:
        """Decode the ``(referenced_names, linker_references)`` record at ``index``."""
        if self._fd is None:
            self._fd = os.open(self._blob_path, os.O_RDONLY)
        start = self._offsets[index]
        payload = os.pread(self._fd, self._offsets[index + 1] - start, start)
        referenced_names, linker_references = pickle.loads(payload)
        return referenced_names, linker_references


_PAT_HEX_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}|\.\.)+$")
_PAT_PUBLIC_RE = re.compile(r"^:(?P<offset>-?[0-9A-Fa-f]{4,8})(?:@)?$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_PAT_MERGE_NAME_RE = re.compile(r"^_*([A-Za-z0-9](?:[A-Za-z0-9_]*[A-Za-z0-9])?)_*$")
_VERSION_RE = re.compile(r"\bVersion\s+([0-9]+(?:\.[0-9A-Za-z]+)*)", re.IGNORECASE)
_SYNTHETIC_OMF_MODULE_FALLBACK_PUBLICS = {
    "SYNTHETIC.OBJ": ("E086_SHORTCUT", "E086_ENTRY"),
    "SYNTHETIC": ("E086_SHORTCUT", "E086_ENTRY"),
}
_DEFAULT_KVIKDOS_PATH = Path("/home/xor/kvikdos/kvikdos")
_PROBED_COMPILER_VERSIONS_BY_ROOT: dict[Path, str] = {}


def _decode_omf_module_name(payload: bytes) -> str:
    if not payload:
        return ""
    if payload[0] == 0:
        if len(payload) < 2 or payload[1] == 0:
            return ""
        name_len = payload[1]
        name_start = 2
    else:
        name_len = payload[0]
        name_start = 1
    if name_len <= 0:
        return ""
    if name_start + name_len > len(payload):
        return ""
    return payload[name_start : name_start + name_len].decode("latin1", errors="ignore")


def parse_pat_file(pat_path: Path) -> tuple[PatModule, ...]:
    """Read supported PAT records, returning no evidence when matching is disabled."""
    if signature_matching_disabled():
        return ()
    modules: list[PatModule] = []
    try:
        lines = pat_path.read_text(errors="ignore").splitlines()
    except OSError:
        return ()
    for line in lines:
        parsed = parse_pat_line(line, source_path=str(pat_path))
        if parsed is not None:
            modules.append(parsed)
    return tuple(modules)


def parse_pat_line(line: str, *, source_path: str = "<memory>") -> PatModule | None:
    """Parse one PAT line into a structured optional signature module."""
    stripped = line.strip()
    if not stripped or stripped == "---":
        return None
    comment_text = ""
    if ";" in stripped:
        stripped, comment_text = stripped.split(";", 1)
        stripped = stripped.rstrip()
        comment_text = comment_text.strip()
    parts = stripped.split()
    if len(parts) < 5:
        return None
    pattern_text = parts[0]
    if len(pattern_text) < 64 or not _PAT_HEX_RE.fullmatch(pattern_text):
        return None
    try:
        module_length = int(parts[3], 16)
        crc_length = int(parts[1], 16)
    except ValueError:
        return None
    # CRC-bearing records need CRC validation and a correctly positioned tail.
    # This matcher supports explicit literal/wildcard bytes only.
    if crc_length != 0:
        return None
    pattern_bytes = tuple(_decode_pat_bytes(pattern_text[:64]))
    public_names, referenced_names, tail_bytes = _collect_pat_line_names(parts)
    if not public_names or module_length <= 0:
        return None
    comment_metadata = _parse_pat_comment_metadata(comment_text)
    comment_source_path, comment_compiler_name, comment_module_name, linker_refs_text = comment_metadata
    linker_references = _decode_pat_linker_references(linker_refs_text)
    if linker_references is None:
        return None
    return PatModule(
        source_path=comment_source_path or source_path,
        compiler_name=comment_compiler_name or _compiler_name_from_source_path(comment_source_path or source_path),
        module_name=comment_module_name or public_names[0].name,
        pattern_bytes=pattern_bytes,
        module_length=module_length,
        public_names=tuple(public_names),
        referenced_names=tuple(referenced_names),
        tail_bytes=tail_bytes,
        linker_references=linker_references,
    )


def _collect_pat_line_names(
    parts: list[str],
) -> tuple[list[PatPublicName], list[PatPublicName], tuple[int | None, ...]]:
    """Collect public/referenced names and tail bytes from PAT token stream."""
    public_names: list[PatPublicName] = []
    referenced_names: list[PatPublicName] = []
    tail_bytes: tuple[int | None, ...] = ()
    idx = 4
    while idx < len(parts):
        token = parts[idx]
        public_match = _PAT_PUBLIC_RE.match(token)
        if public_match is not None and idx + 1 < len(parts):
            try:
                offset = int(public_match.group("offset"), 16)
            except ValueError:
                offset = 0
            public_names.append(PatPublicName(offset=offset, name=parts[idx + 1]))
            idx += 2
            continue
        if token.startswith("^") and idx + 1 < len(parts):
            try:
                ref_offset = int(token[1:], 16)
            except ValueError:
                ref_offset = 0
            referenced_names.append(PatPublicName(offset=ref_offset, name=parts[idx + 1]))
            idx += 2
            continue
        if _PAT_HEX_RE.fullmatch(token):
            tail_bytes = tuple(_decode_pat_bytes(token))
            idx += 1
            continue
        idx += 1
    return public_names, referenced_names, tail_bytes


def format_pat_module_line(module: PatModule) -> str:
    """Serialize typed PAT bytes, symbols and provenance into one record."""
    head = _encode_pat_bytes(module.pattern_bytes)
    public_tokens = " ".join(f":{public.offset:04X} {public.name}" for public in module.public_names)
    ref_tokens = " ".join(f"^{ref.offset:04X} {ref.name}" for ref in module.referenced_names)
    tail = _encode_pat_bytes(module.tail_bytes)
    comment = _sanitize_pat_comment(_format_pat_comment(module))
    parts = [head, "00", "0000", f"{module.module_length:04X}", public_tokens]
    if ref_tokens:
        parts.append(ref_tokens)
    if tail:
        parts.append(tail)
    if comment:
        parts.append(f"; {comment}")
    return " ".join(part for part in parts if part).rstrip()


def _format_pat_comment(module: PatModule) -> str:
    parts = [f"mod={module.module_name}"]
    if module.source_path:
        parts.append(f"src={module.source_path}")
    if module.compiler_name:
        parts.append(f"compiler={module.compiler_name}")
    if module.linker_references:
        parts.append(f"refs={_encode_pat_linker_references(module.linker_references)}")
    return " | ".join(parts)


def _parse_pat_comment_metadata(comment_text: str) -> tuple[str, str, str, str | None]:
    """Read PAT metadata fields without splitting merged provenance values."""
    if not comment_text:
        return "", "", "", None
    source_path = ""
    compiler_name = ""
    module_name = ""
    linker_refs_text: str | None = None
    for part in (piece.strip() for piece in re.split(r"(?<!\|)\|(?!\|)", comment_text)):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "src":
            source_path = value
        elif key == "compiler":
            compiler_name = value
        elif key == "mod":
            module_name = value
        elif key == "refs":
            linker_refs_text = value
    return source_path, compiler_name, module_name, linker_refs_text


def _encode_pat_linker_references(references: tuple[PatLinkerReference, ...]) -> str:
    """Serialize the typed OMF relocation projection into one comment field."""
    records: list[str] = []
    for ref in sorted(references, key=lambda item: (item.offset, item.target_public_identity)):
        addend = "-" if ref.explicit_target_displacement is None else str(ref.explicit_target_displacement)
        records.append(":".join((
            f"{ref.offset:x}",
            str(ref.width_bytes),
            ref.kind.value,
            addend,
            ref.source_library_sha256 or "-",
            ref.source_object_sha256 or "-",
            str(ref.source_segment_index),
            f"{ref.source_segment_offset:x}",
            f"{ref.fixupp_record_offset:x}",
            ref.raw_fixupp_subrecord.hex() or "-",
            ref.target_public_identity.encode("latin1").hex(),
        )))
    return "v1:" + ",".join(records)


def _decode_pat_linker_references(encoded: str | None) -> tuple[PatLinkerReference, ...] | None:
    """Decode the typed relocation projection; malformed input yields no proof."""
    if encoded is None:
        return ()
    if not encoded.startswith("v1:") or not encoded[3:]:
        return None
    references: list[PatLinkerReference] = []
    try:
        for record in encoded[3:].split(","):
            fields = record.split(":")
            if len(fields) != 11:
                return None
            references.append(
                PatLinkerReference(
                    offset=int(fields[0], 16),
                    width_bytes=int(fields[1]),
                    kind=PatFixupKind(fields[2]),
                    target_public_identity=bytes.fromhex(fields[10]).decode("latin1"),
                    explicit_target_displacement=None if fields[3] == "-" else int(fields[3]),
                    source_library_sha256="" if fields[4] == "-" else fields[4],
                    source_object_sha256="" if fields[5] == "-" else fields[5],
                    source_segment_index=int(fields[6]),
                    source_segment_offset=int(fields[7], 16),
                    fixupp_record_offset=int(fields[8], 16),
                    raw_fixupp_subrecord=b"" if fields[9] == "-" else bytes.fromhex(fields[9]),
                )
            )
    except (TypeError, ValueError):
        return None
    return tuple(references)


def _compiler_name_from_source_path(source_path: str) -> str:
    def _impl() -> str:
        probed = _compiler_version_from_source_path(source_path)
        if probed:
            return probed
        lowered = source_path.replace("\\", "/").lower()
        if "microsoft c v5.1" in lowered:
            return "Microsoft C v5.1"
        if "microsoft c v5" in lowered:
            return "Microsoft C v5"
        if "microsoft c v6ax" in lowered:
            return "Microsoft C v6ax"
        if "borland" in lowered or "turbo " in lowered:
            return "Borland/Turbo"
        if "watcom" in lowered:
            return "Watcom"
        if "zortech" in lowered:
            return "Zortech"
        if "ida" in lowered or "flair" in lowered:
            return "IDA FLAIR"
        return ""

    return _impl()


def _compiler_version_from_source_path(source_path: str) -> str:
    root = _compiler_root_for_source_path(source_path)
    if root is None:
        return ""
    cached = _PROBED_COMPILER_VERSIONS_BY_ROOT.get(root)
    if cached is not None:
        return cached
    resolved = _probe_compiler_version_for_root(root)
    _PROBED_COMPILER_VERSIONS_BY_ROOT[root] = resolved
    return resolved


def _compiler_root_for_source_path(source_path: str) -> Path | None:
    try:
        resolved = Path(source_path).resolve()
    except Exception:
        return None
    parts = list(resolved.parts)
    lowered = [part.lower() for part in parts]
    if "dos_compilers" not in lowered:
        return None
    idx = lowered.index("dos_compilers")
    if idx + 1 >= len(parts):
        return None
    return Path(*parts[: idx + 2])


def _probe_compiler_version_for_root(root: Path) -> str:
    if not root.exists() or not _DEFAULT_KVIKDOS_PATH.exists():
        return ""
    exe = _pick_compiler_executable(root)
    if exe is None:
        return ""
    try:
        rel = exe.relative_to(root)
    except ValueError:
        return ""
    rel_dos = str(rel).replace("/", "\\")
    dos_prog = f"C:\\{rel_dos}"
    rel_parent_dos = str(rel.parent).replace("/", "\\")
    cwd_dos = f"C:\\{rel_parent_dos}" if rel_parent_dos not in {".", ""} else "C:\\"
    banner = _run_kvikdos_capture_banner(root, dos_prog, cwd_dos)
    return _normalize_compiler_banner_label(root.name, banner)


def _pick_compiler_executable(root: Path) -> Path | None:
    for candidate in (
        "CL.EXE",
        "BIN/CL.EXE",
        "QCL.EXE",
        "BIN/QCL.EXE",
        "CC.EXE",
        "BIN/CC.EXE",
        "TCC.EXE",
        "BIN/TCC.EXE",
        "BCC.EXE",
        "BIN/BCC.EXE",
        "WCC.EXE",
        "BIN/WCC.EXE",
    ):
        path = root / candidate
        if path.exists():
            return path
    return None


def _run_kvikdos_capture_banner(root: Path, dos_prog: str, cwd_dos: str) -> str:
    cmd = [
        str(_DEFAULT_KVIKDOS_PATH),
        f"--mount=c:{root}/",
        "--drive=c",
        f"--cwd-dos={cwd_dos}",
        f"--path-dos={cwd_dos}",
        f"--prog={dos_prog}",
        dos_prog,
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="latin1",
            errors="ignore",
            timeout=10.0,
            check=False,
        )
    except Exception:
        return ""
    return (proc.stdout or "").strip()


def _normalize_compiler_banner_label(root_name: str, banner: str) -> str:
    def _impl() -> str:
        if not banner:
            return ""
        first_line = banner.splitlines()[0].strip() if banner.splitlines() else ""
        version_match = _VERSION_RE.search(banner)
        version = version_match.group(1) if version_match is not None else ""
        lowered = first_line.lower()
        if "microsoft" in lowered and version:
            return f"Microsoft C {version}"
        if ("borland" in lowered or "turbo" in lowered) and version:
            return f"Borland C {version}"
        if "watcom" in lowered and version:
            return f"Watcom C {version}"
        if "zortech" in lowered and version:
            return f"Zortech C {version}"
        if version:
            return f"{root_name} {version}"
        return root_name

    return _impl()


def normalized_pat_merge_name(name: str) -> str:
    """Normalize generated merge suffixes while retaining other names."""
    match = _PAT_MERGE_NAME_RE.fullmatch(name)
    if match is not None:
        return match.group(1).lower()
    return name


def ensure_pat_from_omf_input(
    input_path: Path,
    cache_dir: Path,
    *,
    flair_root: Path | None = None,
) -> Path | None:
    """Reuse a PAT or convert an OMF input into its fingerprinted cache path."""
    suffix = input_path.suffix.lower()
    if suffix == ".pat" and input_path.exists():
        return input_path
    if suffix not in {".obj", ".lib"} or not input_path.exists():
        return None
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_key = _cache_key_for_file(input_path)
    out_path = cache_dir / f"{_sanitize_component(input_path.stem)}-{cache_key}.pat"
    lines: list[str] = []

    try:
        if _run_local_plb(input_path, out_path, flair_root=flair_root):
            with contextlib.suppress(OSError):
                lines.extend(_pat_content_lines(out_path))
    except Exception:
        # FLAIR attempt failed - continue to fallback
        pass

    lines.extend(_fallback_pat_lines(input_path, suffix, cache_dir, cache_key))

    if not lines:
        return None
    deduped_lines = list(dict.fromkeys(lines))
    out_path.write_text("".join(f"{line}\n" for line in deduped_lines) + "---\n")
    return out_path


def _pat_content_lines(pat_path: Path) -> list[str]:
    """Return non-empty non-separator PAT lines from a generated file."""
    return [
        line
        for line in pat_path.read_text(errors="ignore").splitlines()
        if line.strip() and line.strip() != "---"
    ]


def _fallback_pat_lines(input_path: Path, suffix: str, cache_dir: Path, cache_key: str) -> list[str]:
    """Generate fallback PAT lines for OBJ/LIB inputs when FLAIR is unavailable."""
    if suffix == ".obj":
        generator: Callable[[Path, Path], int] = generate_pat_from_omf_obj
    elif suffix == ".lib":
        generator = generate_pat_from_omf_lib
    else:
        return []
    fallback_path = cache_dir / f"{_sanitize_component(input_path.stem)}-{cache_key}.fallback.pat"
    lines: list[str] = []
    try:
        if generator(input_path, fallback_path) > 0:
            try:
                lines.extend(_pat_content_lines(fallback_path))
            except OSError:
                pass
            finally:
                with contextlib.suppress(Exception):
                    fallback_path.unlink(missing_ok=True)
    except Exception:
        # Fallback generation failed - continue
        pass
    return lines


@dataclass(frozen=True)
class _PatAnchorPublic:
    """One independently unique, fully checked catalog public identity."""
    address: int
    checked_range: tuple[int, int]


@lru_cache(maxsize=16)
def _authenticated_library_patterns(source_path: str, source_digest: str) -> tuple[PatModule, ...]:
    """Rebuild authoritative projections from one fingerprinted library.

    The caller rechecks the file digest before using this bounded cache. A
    changed or unavailable source cannot authorize saved relocation evidence.
    """
    source = Path(source_path)
    try:
        blob = source.read_bytes()
    except OSError:
        return ()
    if hashlib.sha256(blob).hexdigest() != source_digest:
        return ()
    patterns: list[PatModule] = []
    for obj in extract_omf_modules_from_lib(source):
        lines = _generate_pat_lines_from_omf_blob(
            obj.data, source_name=obj.module_name, provenance_source=source_path,
            provenance_compiler=_compiler_name_from_source_path(source_path),
            source_library_sha256=source_digest,
        )
        for line in lines:
            parsed = parse_pat_line(line)
            if parsed is not None:
                patterns.append(parsed)
    return tuple(patterns)


type _PatProvenanceKey = tuple[
    int, int, tuple[PatPublicName, ...], tuple[PatPublicName, ...],
    tuple[PatLinkerReference, ...], bytes,
]


@dataclass
class _PatSourceSnapshot:
    """Invocation-local fresh fingerprint and derived authoritative index."""

    digest: str
    blob: bytes
    pattern_keys: frozenset[_PatProvenanceKey] | None = None
    private_segments: dict[str, list[_PrivateSegment]] | None = None


def _pat_provenance_key(module: _PatMatchSpec) -> _PatProvenanceKey:
    """Retain exact owned pattern bytes, extent, publics and relocation facts."""
    regex_source = (
        module.regex_source if isinstance(module, (CachedPatRegexSpec, SlimPatMatchSpec))
        else _build_pat_regex_source(module)[0]
    )
    return (
        module.module_length, _get_pat_checked_match_length(module), module.public_names,
        module.referenced_names, module.linker_references, regex_source,
    )


def _pat_source_snapshot(
    source_identity: str,
    source_snapshots: dict[str, _PatSourceSnapshot | None],
) -> _PatSourceSnapshot | None:
    """Fingerprint each source once in this invocation, retaining unavailable state."""
    if source_identity not in source_snapshots:
        try:
            blob = Path(source_identity).read_bytes()
            digest = hashlib.sha256(blob).hexdigest()
        except OSError:
            source_snapshots[source_identity] = None
        else:
            source_snapshots[source_identity] = _PatSourceSnapshot(digest, blob)
    return source_snapshots[source_identity]


def _pat_module_provenance_valid(
    module: _PatMatchSpec,
    source_snapshots: dict[str, _PatSourceSnapshot | None],
) -> bool:
    """Refuse projected metadata that disagrees with its source OMF pattern.

    Legacy literal matching remains unchanged. Once a record declares a typed
    projection, even a unique byte hit must not downgrade forged evidence to
    legacy matching or become an independent anchor.
    """
    if not module.linker_references:
        return True
    references = module.linker_references
    if any(
        not re.fullmatch(r"[0-9a-f]{64}", ref.source_library_sha256)
        or not re.fullmatch(r"[0-9a-f]{64}", ref.source_object_sha256)
        or not ref.raw_fixupp_subrecord
        or ref.offset < 0 or ref.offset + ref.width_bytes > module.module_length
        or ref.source_segment_index <= 0 or ref.fixupp_record_offset < 0
        for ref in references
    ):
        return False
    expected_names = {(ref.offset, ref.target_public_identity) for ref in references}
    if expected_names != {(ref.offset, ref.name) for ref in module.referenced_names}:
        return False
    for source_text in module.source_path.split(" || "):
        source = Path(source_text.strip())
        source_identity = str(source)
        snapshot = _pat_source_snapshot(source_identity, source_snapshots)
        if snapshot is None:
            continue
        if any(ref.source_library_sha256 != snapshot.digest for ref in references):
            continue
        if snapshot.pattern_keys is None:
            snapshot.pattern_keys = frozenset(
                _pat_provenance_key(original)
                for original in _authenticated_library_patterns(source_identity, snapshot.digest)
            )
        if _pat_provenance_key(module) in snapshot.pattern_keys:
            return True
    return False


def _materialize_pat_match_module(
    module: _PatMatchSpec,
    spec_meta_store: PatSpecMetaStore | None,
) -> _PatMatchSpec:
    """Return the full cached spec when a slim record carries linker references."""
    if not isinstance(module, SlimPatMatchSpec) or not module.linker_reference_count:
        return module
    if spec_meta_store is None:
        raise ValueError("slim spec carries linker references without a meta store")
    referenced_names, linker_references = spec_meta_store.record(module.meta_index)
    if len(linker_references) != module.linker_reference_count:
        raise ValueError(
            f"{module.module_name} record {module.meta_index}: linker reference count "
            f"{len(linker_references)} differs from declared {module.linker_reference_count}"
        )
    return CachedPatRegexSpec(
        source_path=module.source_path,
        compiler_name=module.compiler_name,
        module_name=module.module_name,
        regex_source=module.regex_source,
        scan_source=module.scan_source,
        checked_match_length=module.checked_match_length,
        module_length=module.module_length,
        public_names=module.public_names,
        referenced_names=referenced_names,
        required_literal=module.required_literal,
        linker_references=linker_references,
    )


def _collect_pat_hits_by_module(
    image_bytes: bytes,
    modules: (
        tuple[_PatMatchSpec, ...]
        | list[_PatMatchSpec]
    ),
    backend: str,
    spec_meta_store: PatSpecMetaStore | None,
    source_snapshots: dict[str, _PatSourceSnapshot | None],
) -> list[tuple[_PatMatchSpec, list[int]]]:
    """Scan every spec, then authenticate provenance only for hit-bearing ones.

    Zero-hit modules contribute nothing downstream, so deferring provenance
    keeps linker-record materialization bounded to specs that can actually
    supply evidence.
    """
    hits_by_module = []
    for module in modules:
        hits = _find_pat_matches(image_bytes, module, backend=backend)
        if not hits:
            continue
        materialized = _materialize_pat_match_module(module, spec_meta_store)
        if _pat_module_provenance_valid(materialized, source_snapshots):
            hits_by_module.append((materialized, hits))
    return hits_by_module


@dataclass(frozen=True)
class _PrivateSegment:
    """Contiguous code from segment origin through a public anchor."""

    offset: int
    extent: int
    pattern: bytes


def _private_segment(
    segment: _OMFSegment, index: int, refs: list[_OMFFixupRef], offset: int,
) -> _PrivateSegment | None:
    """Require an uninterrupted emission and in-bounds, non-overlapping fixups."""
    size = 0
    for start, end in sorted(segment.written_ranges):
        if start < size or end > segment.declared_length:
            return None
        if start > size:
            break
        size = end
    if segment.class_name.upper() != "CODE" or not 0 < offset < size:
        return None
    pattern: list[int | None] = list(segment.data[:size])
    for ref in refs:
        if ref.seg_index != index or ref.offset >= size:
            continue
        start, end = ref.offset, ref.offset + ref.width
        if not 0 <= start < end <= size or None in pattern[start:end]:
            return None
        pattern[start:end] = [None] * ref.width
    if all(byte is None for byte in pattern[:offset]):
        return None
    return _PrivateSegment(offset, size, _pattern_bytes_to_regex(tuple(pattern)))


@lru_cache(maxsize=8)
def _private_segments(source: str, blob: bytes) -> dict[str, list[_PrivateSegment]]:
    """Index original OMF bytes by their first public anchor for this digest."""
    path = Path(source)
    result: dict[str, list[_PrivateSegment]] = {}
    members = (
        (OMFModuleBlob(path.stem, blob, 0, 0),)
        if path.suffix.lower() == ".obj" else _parse_library_bytes(path, blob).modules
    )
    for member in members:
        _, segments, publics, refs = _parse_omf_blob(member.data, module_name_hint=member.module_name)
        for index, segment in enumerate(segments, 1):
            names = [pub for pub in publics if pub.seg_index == index]
            if not names:
                continue
            first = min(names, key=lambda pub: pub.offset)
            candidate = _private_segment(segment, index, refs, first.offset)
            if candidate is not None:
                result.setdefault(first.name, []).append(candidate)
    return result


def _private_prefix_start(
    image: bytes, anchor: int, length: int, name: str, sources: str,
    snapshots: dict[str, _PatSourceSnapshot | None],
) -> int | None:
    """Bind exactly one continuous source extent to this unique public hit."""
    starts: list[int] = []
    for source in sources.split(" || "):
        path = Path(source.strip())
        if path.suffix.lower() not in {".lib", ".obj"}:
            continue
        snapshot = _pat_source_snapshot(str(path), snapshots)
        if snapshot is None:
            continue
        # Catalog order interleaves many libraries. Keep this index with
        # the exact bytes already authenticated for the current match.
        if snapshot.private_segments is None:
            snapshot.private_segments = _private_segments(str(path), snapshot.blob)
        for segment in snapshot.private_segments.get(name, ()):
            start = anchor - segment.offset
            if start < 0 or segment.offset + length > segment.extent:
                continue
            pattern = re.compile(segment.pattern, re.DOTALL)
            hit = pattern.search(image)
            if hit is not None and hit.start() == start and pattern.search(image, start + 1) is None:
                starts.append(start)
    return starts[0] if len(starts) == 1 else None


def _record_checked_ranges(
    image: bytes, base: int, module: _PatMatchSpec,
    address: int, unique: bool, snapshots: dict[str, _PatSourceSnapshot | None],
    ranges: dict[int, tuple[int, int]],
) -> None:
    """Keep the anonymous source prefix separate from the checked public range."""
    if not module.public_names or _get_pat_checked_match_length(module) != module.module_length:
        return
    first = min(module.public_names, key=lambda pub: pub.offset)
    start, end = address + first.offset, address + module.module_length
    if start >= end:
        return
    ranges.setdefault(start, (start, end))
    if unique:
        prefix = _private_prefix_start(image, start - base, end - start, first.name, module.source_path, snapshots)
        if prefix is not None:
            ranges.setdefault(base + prefix, (base + prefix, start))


def match_pat_modules(
    image_bytes: bytes,
    base_addr: int,
    modules: (
        tuple[_PatMatchSpec, ...]
        | list[_PatMatchSpec]
    ),
    *,
    backend: str | None = None,
    architecture: str | None = None,
    spec_meta_store: PatSpecMetaStore | None = None,
) -> LocalPatMatchResult:
    """Return unique labels; publish ranges only for fully checked extents.

    Relocation wildcards remain explicitly masked pattern bytes. A missing
    prefix/tail is unverified coverage and cannot supply a library interval.
    A repeated pattern earns library identity only when exactly one
    candidate's authenticated self-relative16 references resolve to
    independently unique, fully checked catalog public anchors. That is a
    linker-layout identity only; it never asserts an executable target.
    """
    selected_backend = _normalize_pat_backend_choice(backend)
    code_labels: dict[int, str] = {}
    code_ranges: dict[int, tuple[int, int]] = {}
    matched_compiler_names: list[str] = []
    linker_evidence: list[PatLinkerIdentityEvidence] = []
    source_snapshots: dict[str, _PatSourceSnapshot | None] = {}
    hits_by_module = _collect_pat_hits_by_module(
        image_bytes, modules, selected_backend, spec_meta_store, source_snapshots
    )
    anchors = _collect_pat_anchor_publics(hits_by_module, base_addr)
    for module, hits in hits_by_module:
        unique_public = len(hits) == 1
        if len(hits) > 1:
            hits = _select_anchored_pat_hit(
                image_bytes, base_addr, module, hits, anchors,
                architecture=architecture, linker_evidence=linker_evidence,
            )
        if len(hits) != 1:
            continue
        for compiler_name in (
            part.strip() for part in module.compiler_name.split(" || ") if part.strip()
        ):
            if compiler_name not in matched_compiler_names:
                matched_compiler_names.append(compiler_name)
        start_off = hits[0]
        match_addr = base_addr + start_off
        public_names = module.public_names
        _record_checked_ranges(
            image_bytes, base_addr, module, match_addr, unique_public, source_snapshots, code_ranges,
        )
        for public_name in public_names:
            linear = match_addr + public_name.offset
            code_labels.setdefault(linear, public_name.name.lstrip("_"))
    return LocalPatMatchResult(
        code_labels,
        code_ranges,
        (),
        tuple(matched_compiler_names),
        tuple(linker_evidence),
    )


def _collect_pat_anchor_publics(
    hits_by_module: list[tuple[_PatMatchSpec, list[int]]],
    base_addr: int,
) -> dict[str, _PatAnchorPublic | None]:
    """Index anchors solely from original unique, fully checked publics.

    A ``None`` value marks an exact catalog identity claimed by more than one
    unique anchor coordinate; such conflicting identities refuse anchoring.
    Repeated or partially checked matches never bootstrap anchor status.
    """
    anchors: dict[str, _PatAnchorPublic | None] = {}
    for module, hits in hits_by_module:
        if len(hits) != 1:
            continue
        if not module.public_names or _get_pat_checked_match_length(module) != module.module_length:
            continue
        match_addr = base_addr + hits[0]
        first_public = min(module.public_names, key=lambda pub: pub.offset)
        checked_range = (match_addr + first_public.offset, match_addr + module.module_length)
        if checked_range[1] <= checked_range[0]:
            continue
        for public_name in module.public_names:
            identity = public_name.name
            anchor = _PatAnchorPublic(address=match_addr + public_name.offset, checked_range=checked_range)
            existing = anchors.get(identity, anchor)
            anchors[identity] = None if existing is None or existing != anchor else anchor
    return anchors


def _select_anchored_pat_hit(
    image_bytes: bytes,
    base_addr: int,
    module: _PatMatchSpec,
    hits: list[int],
    anchors: dict[str, _PatAnchorPublic | None],
    *,
    architecture: str | None,
    linker_evidence: list[PatLinkerIdentityEvidence],
) -> list[int]:
    """Keep the single candidate whose authenticated references resolve.

    Every typed reference must be a supported self-relative16 field whose
    signed unwrapped encoding equals ``anchor - (field + 2)``. Zero or more
    than one surviving candidate stays refused: repeated application hits
    remain application obligations and are never labeled.
    """
    references = module.linker_references
    if not references:
        return hits
    decoder = _PAT_REFERENCE_FIELD_DECODERS.get(architecture) if architecture else None
    surviving: list[int] = []
    for hit in hits:
        match_addr = base_addr + hit
        candidate_address = match_addr + min(
            module.public_names, key=lambda pub: pub.offset
        ).offset if module.public_names else match_addr
        candidate_ok = True
        for reference in references:
            evidence = _authenticate_pat_linker_reference(
                image_bytes, base_addr, hit, candidate_address, reference, anchors, decoder, module.module_length
            )
            linker_evidence.append(evidence)
            if evidence.verdict is not PatLinkerIdentityVerdict.PROVEN:
                candidate_ok = False
        if candidate_ok:
            surviving.append(hit)
    return surviving if len(surviving) == 1 else hits


def _pat_reference_has_supported_shape(reference: PatLinkerReference) -> bool:
    """Return whether the projection is an addend-free self-relative16 field."""
    return (
        reference.kind is PatFixupKind.SELF_RELATIVE_OFFSET16
        and reference.width_bytes == 2
        and reference.explicit_target_displacement in (None, 0)
    )


def _authenticate_pat_linker_reference(
    image_bytes: bytes,
    base_addr: int,
    hit: int,
    candidate_address: int,
    reference: PatLinkerReference,
    anchors: dict[str, _PatAnchorPublic | None],
    decoder: Callable[[bytes, int, int, int, int], PatReferenceDecoding] | None,
    module_length: int,
) -> PatLinkerIdentityEvidence:
    """Authenticate one typed reference against unique anchor identities."""
    field_offset = hit + reference.offset
    field_address = base_addr + field_offset

    def _refused(
        verdict: PatLinkerIdentityVerdict,
        *,
        encoded_signed_displacement: int | None = None,
        anchor: _PatAnchorPublic | None = None,
    ) -> PatLinkerIdentityEvidence:
        return PatLinkerIdentityEvidence(
            candidate_public_address=candidate_address,
            reference=reference,
            field_address=field_address,
            encoded_signed_displacement=encoded_signed_displacement,
            anchor_public_address=None if anchor is None else anchor.address,
            anchor_checked_range=None if anchor is None else anchor.checked_range,
            verdict=verdict,
        )

    if not _pat_reference_has_supported_shape(reference):
        return _refused(PatLinkerIdentityVerdict.UNSUPPORTED_REFERENCE)
    decoding = (
        PatReferenceDecoding(verdict=PatReferenceDecodeVerdict.UNAVAILABLE)
        if decoder is None
        else decoder(image_bytes, field_offset, field_address, hit, module_length)
    )
    if decoding.verdict is PatReferenceDecodeVerdict.UNAVAILABLE:
        return _refused(PatLinkerIdentityVerdict.UNRESOLVED_REFERENCE)
    if (
        decoding.verdict is not PatReferenceDecodeVerdict.DECODED
        or decoding.encoded_signed_displacement is None
    ):
        return _refused(PatLinkerIdentityVerdict.MALFORMED_REFERENCE)
    anchor = anchors.get(reference.target_public_identity)
    if anchor is None:
        anchor_verdict = (
            PatLinkerIdentityVerdict.AMBIGUOUS_ANCHOR
            if reference.target_public_identity in anchors
            else PatLinkerIdentityVerdict.UNRESOLVED_REFERENCE
        )
        return _refused(
            anchor_verdict,
            encoded_signed_displacement=decoding.encoded_signed_displacement,
        )
    expected = anchor.address - (field_address + 2)
    if not -32768 <= expected <= 32767:
        return _refused(
            PatLinkerIdentityVerdict.DISPLACEMENT_OUT_OF_RANGE,
            encoded_signed_displacement=decoding.encoded_signed_displacement,
            anchor=anchor,
        )
    if decoding.encoded_signed_displacement != expected:
        return _refused(
            PatLinkerIdentityVerdict.TARGET_MISMATCH,
            encoded_signed_displacement=decoding.encoded_signed_displacement,
            anchor=anchor,
        )
    return PatLinkerIdentityEvidence(
        candidate_public_address=candidate_address,
        reference=reference,
        field_address=field_address,
        encoded_signed_displacement=decoding.encoded_signed_displacement,
        anchor_public_address=anchor.address,
        anchor_checked_range=anchor.checked_range,
        verdict=PatLinkerIdentityVerdict.PROVEN,
    )


def _decode_x86_16_near_rel16_field(
    image_bytes: bytes, field_offset: int, field_address: int,
    candidate_offset: int, module_length: int,
) -> PatReferenceDecoding:
    """Bind a near rel16 field to registered x86-16 instruction boundaries.

    The canonical byte-edge decoder classifies only the exact instruction
    found by the registered architecture decoder from the candidate entry.
    No executable destination, selector, or segment state is asserted.
    """
    from archinfo import ArchError

    from inertia.frontend.x86_16.arch_86_16 import Arch86_16
    from inertia.frontend.x86_16.relative_control_edge import (
        DecodedRelativeEdge,
        RelativeEdgeForm,
        decode_relative_edge,
    )

    if not 0 <= candidate_offset <= field_offset < field_offset + 2 <= candidate_offset + module_length <= len(image_bytes):
        return PatReferenceDecoding(PatReferenceDecodeVerdict.REFUSED)
    try:
        decoder = Arch86_16().capstone
    except ArchError:
        return PatReferenceDecoding(PatReferenceDecodeVerdict.UNAVAILABLE)
    start_address = field_address - field_offset + candidate_offset
    instructions = decoder.disasm(
        image_bytes[candidate_offset:field_offset + 2], start_address,
    )
    next_address = start_address
    for instruction in instructions:
        if instruction.address != next_address:
            return PatReferenceDecoding(PatReferenceDecodeVerdict.REFUSED)
        next_address += instruction.size
        if next_address != field_address + 2:
            continue
        decoded = decode_relative_edge(
            instruction.address, bytes(instruction.bytes), source="pat_linker_layout_identity",
        )
        if not isinstance(decoded, DecodedRelativeEdge) or decoded.form not in (
            RelativeEdgeForm.CALL_REL16, RelativeEdgeForm.JMP_REL16,
        ):
            return PatReferenceDecoding(PatReferenceDecodeVerdict.REFUSED)
        if instruction.address + 1 != field_address:
            return PatReferenceDecoding(PatReferenceDecodeVerdict.REFUSED)
        return PatReferenceDecoding(
            PatReferenceDecodeVerdict.DECODED, decoded.head, decoded.displacement,
        )
    return PatReferenceDecoding(PatReferenceDecodeVerdict.REFUSED)


_PAT_REFERENCE_FIELD_DECODERS: dict[
    str, Callable[[bytes, int, int, int, int], PatReferenceDecoding]
] = {
    "x86_16": _decode_x86_16_near_rel16_field,
}


def generate_pat_from_omf_obj(obj_path: Path, out_path: Path) -> int:
    """Generate a PAT file from OMF object bytes and return its pattern count."""
    try:
        lines = _generate_pat_lines_from_omf_blob(
            obj_path.read_bytes(),
            source_name=obj_path.name,
            provenance_source=str(obj_path),
            provenance_compiler=_compiler_name_from_source_path(str(obj_path)),
        )
        out_path.write_text("".join(f"{line}\n" for line in lines) + "---\n")
        return len(lines)
    except Exception:
        # Silently fail - return 0 patterns generated
        # Caller will handle fallback/error reporting
        return 0


def generate_pat_from_omf_lib(lib_path: Path, out_path: Path) -> int:
    """Generate patterns for supported OMF library modules and count them."""
    try:
        lines: list[str] = []
        # Check if this is actually a Microsoft OMF library before attempting extraction
        blob = lib_path.read_bytes()
        lib_format = _detect_lib_format(blob)

        if lib_format != "microsoft":
            # Unsupported format - don't crash, just return 0
            return 0

        source_library_sha256 = hashlib.sha256(blob).hexdigest()
        for module in extract_omf_modules_from_lib(lib_path):
            lines.extend(
                _generate_pat_lines_from_omf_blob(
                    module.data,
                    source_name=module.module_name,
                    provenance_source=str(lib_path),
                    provenance_compiler=_compiler_name_from_source_path(str(lib_path)),
                    source_library_sha256=source_library_sha256,
                )
            )

        if lines:
            out_path.write_text("".join(f"{line}\n" for line in lines) + "---\n")
        return len(lines)
    except Exception:
        # Silently fail - return 0 patterns generated
        # Caller will handle fallback/error reporting
        return 0


def extract_omf_modules_from_lib(lib_path: Path) -> tuple[OMFModuleBlob, ...]:
    """Return object module blobs from the parsed OMF library."""
    return parse_microsoft_lib(lib_path).modules


def parse_omf_lib(lib_path: Path) -> MicrosoftLibMetadata:
    """Parse a page-based OMF library container.

    Borland/Turbo C libraries use the same archive shell we already support for
    Microsoft-style OMF libraries, so keep one parser and expose a vendor-neutral
    name for callers that only care about the outer `.LIB` container.
    """
    return parse_microsoft_lib(lib_path)


def get_lib_format_info(lib_path: Path) -> dict[str, str | int | None]:
    """Get diagnostic information about a library file format.

    Returns a dict with:
    - format: "microsoft", "intel", "unknown", or None
    - size: file size in bytes
    - header_hex: first 4 bytes as hex string
    - supported: True if format is currently supported, False otherwise
    """
    if not lib_path.exists():
        return {"error": "File not found"}

    try:
        blob = lib_path.read_bytes()
        lib_format = _detect_lib_format(blob)

        header_hex = blob[:4].hex() if len(blob) >= 4 else blob.hex()
        supported = lib_format == "microsoft"

        return {
            "format": lib_format,
            "size": len(blob),
            "header_hex": header_hex,
            "supported": supported,
        }
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:60]}"}


def _detect_lib_format(blob: bytes) -> str | None:
    """Detect the format of a library file.

    Returns:
        - "microsoft": Microsoft OMF format (0xF0 header)
        - "intel": Intel iC-86 format (0xA4 0x07 header)
        - "unknown": Other format (unrecognized header)
        - None: File too small or empty
    """
    if len(blob) < 2:
        return None

    first_byte = blob[0]

    # Microsoft OMF format
    if first_byte == 0xF0:
        return "microsoft"

    # Intel iC-86 / Intel IA-86 format (ARN - Archive Librarian format)
    if len(blob) >= 4 and blob[:2] == b"\xa4\x07":
        return "intel"

    # Unknown/unsupported format
    if len(blob) >= 4:
        return "unknown"

    return None


def parse_microsoft_lib(lib_path: Path) -> MicrosoftLibMetadata:
    # Check if file exists first
    """Parse supported OMF archive geometry, modules and symbol dictionary."""
    if not lib_path.exists():
        return _empty_microsoft_lib_metadata(0)

    blob = lib_path.read_bytes()
    return _parse_library_bytes(lib_path, blob)


def _parse_library_bytes(lib_path: Path, blob: bytes) -> MicrosoftLibMetadata:
    """Parse the same immutable library snapshot that supplied provenance."""

    # Detect and handle unsupported formats gracefully
    lib_format = _detect_lib_format(blob)
    if lib_format is None:
        return _empty_microsoft_lib_metadata(0)

    # For Intel and other unsupported formats, return empty but don't crash
    if lib_format != "microsoft":
        # Could add support for other formats here in the future
        # For now, return empty result with format hint in header page_size (abuse I know, but keeps API stable)
        return _empty_microsoft_lib_metadata(-1)

    # Parse Microsoft OMF format
    if len(blob) < 16:
        return _empty_microsoft_lib_metadata(0)

    header = _parse_microsoft_lib_header(blob)
    page_size = header.page_size
    if page_size <= 0 or len(blob) < page_size:
        return MicrosoftLibMetadata(header=header, modules=(), dictionary_entries=(), extended_records=())
    dict_offset = header.dictionary_offset
    if dict_offset <= 0 or dict_offset > len(blob):
        dict_offset = len(blob)
    dictionary_entries = _parse_microsoft_lib_dictionary(blob, header)
    extended_records = _parse_microsoft_lib_extended_dict(blob, header)
    deps_by_page = {record.page_number: record.dependency_indexes for record in extended_records}
    modules = _iter_microsoft_lib_modules(blob, lib_path.stem, page_size, dict_offset, deps_by_page)
    return MicrosoftLibMetadata(
        header=header,
        modules=tuple(modules),
        dictionary_entries=dictionary_entries,
        extended_records=extended_records,
    )


def _empty_microsoft_lib_metadata(page_size: int) -> MicrosoftLibMetadata:
    """Return an empty metadata record used for missing/unsupported libraries."""
    empty_header = MicrosoftLibHeader(
        page_size=page_size, dictionary_offset=0, dictionary_blocks=0, case_sensitive=False
    )
    return MicrosoftLibMetadata(header=empty_header, modules=(), dictionary_entries=(), extended_records=())


def _iter_microsoft_lib_modules(
    blob: bytes,
    lib_stem: str,
    page_size: int,
    dict_offset: int,
    deps_by_page: dict[int, tuple[int, ...]],
) -> list[OMFModuleBlob]:
    """Walk the paged module records of a Microsoft OMF library."""
    modules: list[OMFModuleBlob] = []
    offset = page_size
    while offset < dict_offset:
        if offset + 3 > len(blob):
            break
        record_type = blob[offset]
        if record_type in {0x00, 0xF1}:
            offset = _align_up(offset + 1, page_size)
            continue
        module_end = _find_omf_module_end(blob, offset, dict_offset)
        if module_end is None:
            break
        module_blob = blob[offset:module_end]
        module_name = _peek_omf_module_name(module_blob) or f"{lib_stem}@0x{offset:x}"
        page_number = offset // page_size
        modules.append(
            OMFModuleBlob(
                module_name=module_name,
                data=module_blob,
                page_offset=offset,
                page_number=page_number,
                dependency_indexes=deps_by_page.get(page_number, ()),
            )
        )
        offset = _align_up(module_end, page_size)
    return modules


def enumerate_microsoft_lib_dictionary_symbols(lib_path: Path) -> tuple[MicrosoftLibDictionaryEntry, ...]:
    """Return all parsed Microsoft-style archive dictionary entries."""
    return parse_microsoft_lib(lib_path).dictionary_entries


def enumerate_omf_lib_dictionary_symbols(lib_path: Path) -> tuple[MicrosoftLibDictionaryEntry, ...]:
    """Return all parsed vendor-neutral OMF dictionary entries."""
    return parse_omf_lib(lib_path).dictionary_entries


def lookup_microsoft_lib_symbol(lib_path: Path, symbol_name: str) -> MicrosoftLibDictionaryEntry | None:
    """Find a library symbol using its archive case-sensitivity policy."""
    metadata = parse_microsoft_lib(lib_path)
    entry = _lookup_microsoft_lib_symbol_in_metadata(metadata, symbol_name)
    if entry is None and not metadata.header.case_sensitive:
        folded = symbol_name.casefold()
        for candidate in metadata.dictionary_entries:
            if candidate.symbol_name.casefold() == folded:
                return candidate
    return entry


def lookup_omf_lib_symbol(lib_path: Path, symbol_name: str) -> MicrosoftLibDictionaryEntry | None:
    """Find an OMF archive symbol through the shared dictionary implementation."""
    return lookup_microsoft_lib_symbol(lib_path, symbol_name)


def _build_pat_line(
    function_bytes: bytes | list[int | None],
    *,
    public_name: str,
    module_name: str,
    referenced_names: tuple[PatPublicName, ...] = (),
) -> str | None:
    if len(function_bytes) < 4:
        return None
    head = list(function_bytes[:32])
    while len(head) < 32:
        head.append(None)
    tail = list(function_bytes[32:])
    ref_tokens = " ".join(f"^{ref.offset:04X} {ref.name}" for ref in _dedupe_referenced_names(referenced_names))
    line = f"{_encode_pat_bytes(head)} 00 0000 {len(function_bytes):04X} :0000 {public_name}"
    if ref_tokens:
        line += f" {ref_tokens}"
    line += f" {_encode_pat_bytes(tail)} ; {module_name}"
    return line.rstrip()


def _wildcard_zero_displacement_control_transfers(
    function_bytes: list[int | None],
) -> list[int | None]:
    def _impl() -> list[int | None]:
        rewritten = list(function_bytes)
        limit = len(rewritten)
        index = 0
        while index < limit:
            opcode = rewritten[index]
            if opcode == 0xE8 or opcode == 0xE9:
                if index + 2 < limit and rewritten[index + 1] == 0 and rewritten[index + 2] == 0:
                    rewritten[index + 1] = None
                    rewritten[index + 2] = None
                index += 3
                continue
            if opcode == 0x9A or opcode == 0xEA:
                if index + 4 < limit and all(rewritten[index + off] == 0 for off in range(1, 5)):
                    for off in range(1, 5):
                        rewritten[index + off] = None
                index += 5
                continue
            index += 1
        return rewritten

    return _impl()


def _wildcard_far_transfer_opcode_variants(
    function_bytes: list[int | None],
) -> list[int | None]:
    """IDA FLAIR PAT guidance for 16-bit x86 says external far calls may be
    linker-rewritten from:

        9A ........

    into:

        90 0E E8 ....

    The target bytes are already fixup-wildcarded. To keep the object-module
    pattern matchable against the linked image, the far-transfer opcode byte
    itself must also be allowed to vary.
    """
    rewritten = list(function_bytes)
    limit = len(rewritten)
    index = 0
    while index + 4 < limit:
        opcode = rewritten[index]
        if opcode in {0x9A, 0xEA} and all(rewritten[index + off] is None for off in range(1, 5)):
            rewritten[index] = None
            index += 5
            continue
        index += 1
    return rewritten


def _is_microsoft_c_compiler_name(compiler_name: str) -> bool:
    return "microsoft c" in compiler_name.lower()


def _looks_like_msvc_fpu_runtime(
    public_name: str,
    referenced_names: tuple[PatPublicName, ...],
    *,
    compiler_name: str,
) -> bool:
    if not _is_microsoft_c_compiler_name(compiler_name):
        return False
    lowered = public_name.lower()
    if lowered.startswith(("__f", "__af", "__anf", "b$")):
        return True
    return any(ref.name.lower().startswith(("__f", "__af", "__anf", "b$f")) for ref in referenced_names)


def _x87_emulator_variant_bytes(function_bytes: list[int | None]) -> list[int | None]:
    """MS-DOS x87 emulator encoding observed in Microsoft C 16-bit runtimes.

    Ghidra issue #2427 and MS DOS reverse-engineering notes use this mapping:

      9B D9 -> CD 35
      9B DA -> CD 36
      9B DB -> CD 37
      9B DC -> CD 38
      9B DD -> CD 39
      9B DE -> CD 3A
      9B DF -> CD 3B
      9B 26 -> CD 3C
      90 9B -> CD 3D

    This is emitted only as an alternate PAT row for runtime helpers so exact
    matching can see both the direct x87 and emulator-linked encodings.
    """
    mapping = {
        (0x9B, 0xD9): (0xCD, 0x35),
        (0x9B, 0xDA): (0xCD, 0x36),
        (0x9B, 0xDB): (0xCD, 0x37),
        (0x9B, 0xDC): (0xCD, 0x38),
        (0x9B, 0xDD): (0xCD, 0x39),
        (0x9B, 0xDE): (0xCD, 0x3A),
        (0x9B, 0xDF): (0xCD, 0x3B),
        (0x9B, 0x26): (0xCD, 0x3C),
        (0x90, 0x9B): (0xCD, 0x3D),
    }
    rewritten = list(function_bytes)
    changed = False
    index = 0
    while index + 1 < len(rewritten):
        first, second = rewritten[index], rewritten[index + 1]
        if first is not None and second is not None and (first, second) in mapping:
            repl0, repl1 = mapping[first, second]
            rewritten[index] = repl0
            rewritten[index + 1] = repl1
            changed = True
            index += 2
            continue
        index += 1
    return rewritten if changed else function_bytes


def _parse_omf_obj(obj_path: Path) -> tuple[str, list[_OMFSegment], list[_OMFPublic], list[_OMFFixupRef]]:
    return _parse_omf_blob(obj_path.read_bytes(), module_name_hint=obj_path.stem)


def _parse_omf_blob(
    blob: bytes,
    *,
    module_name_hint: str,
) -> tuple[str, list[_OMFSegment], list[_OMFPublic], list[_OMFFixupRef]]:
    state = _OMFRecordState(module_name=module_name_hint)
    for record_type, payload, record_offset in _iter_omf_records(blob):
        if not _apply_omf_name_record(state, record_type, payload):
            _apply_omf_data_fixupp_record(state, record_type, payload, record_offset)
    return state.module_name, state.segments, state.publics, state.fixup_refs


@dataclass
class _OMFRecordState:
    """Mutable accumulation state while scanning OMF records in a blob."""

    module_name: str
    lnames: list[str] = field(default_factory=lambda: [""])
    segments: list[_OMFSegment] = field(default_factory=list)
    publics: list[_OMFPublic] = field(default_factory=list)
    external_names: list[str] = field(default_factory=lambda: [""])
    fixup_refs: list[_OMFFixupRef] = field(default_factory=list)
    target_threads: dict[int, tuple[int, int]] = field(default_factory=dict)
    frame_threads: dict[int, tuple[int, int]] = field(default_factory=dict)
    last_data_context: _OMFDataRecordContext | None = None


def _apply_omf_name_record(state: _OMFRecordState, record_type: int, payload: bytes) -> bool:
    """Apply a name-table/definition record; return False for data records."""
    if record_type == 0x80 and payload:
        state.module_name = _decode_omf_module_name(payload) or state.module_name
    elif record_type in {0x96, 0xCA}:
        state.lnames.extend(_parse_lnames(payload))
    elif record_type == 0x98:
        state.segments.append(_parse_segdef(payload, state.lnames))
    elif record_type in {0x90, 0xB6}:
        state.publics.extend(_parse_pubdef(payload))
    elif record_type in {0x8C, 0xB4}:
        state.external_names.extend(_parse_extdef_names(payload))
    elif record_type in {0xB0, 0xB8}:
        state.external_names.extend(_parse_comdef_names(payload))
    else:
        return False
    return True


def _apply_omf_data_fixupp_record(
    state: _OMFRecordState, record_type: int, payload: bytes, record_offset: int
) -> None:
    """Apply a data/fixup record that may update the data context."""
    if record_type in {0xA0, 0xA1}:
        state.last_data_context = _apply_ledata(payload, state.segments, use32=record_type == 0xA1)
    elif record_type in {0xA2, 0xA3}:
        state.last_data_context = _apply_lidata(payload, state.segments, use32=record_type == 0xA3)
    elif record_type == 0x9C and state.last_data_context is not None:
        state.fixup_refs.extend(
            _parse_fixupp_refs(
                payload,
                state.last_data_context,
                state.external_names,
                state.target_threads,
                state.frame_threads,
                record_offset=record_offset,
            )
        )


def _generate_pat_lines_from_omf_blob(
    blob: bytes,
    *,
    source_name: str,
    provenance_source: str = "",
    provenance_compiler: str = "",
    source_library_sha256: str = "",
) -> list[str]:
    module_name, segments, publics, fixup_refs = _parse_omf_blob(blob, module_name_hint=Path(source_name).stem)
    source_object_sha256 = hashlib.sha256(blob).hexdigest()
    lines: list[str] = []
    publics_by_segment: dict[int, list[_OMFPublic]] = {}
    for public in publics:
        publics_by_segment.setdefault(public.seg_index, []).append(public)
    refs_by_segment: dict[int, list[_OMFFixupRef]] = {}
    for fixup_ref in fixup_refs:
        refs_by_segment.setdefault(fixup_ref.seg_index, []).append(fixup_ref)
    for seg_index, seg_publics in sorted(publics_by_segment.items()):
        lines.extend(
            _segment_pat_lines(
                seg_index=seg_index,
                seg_publics=seg_publics,
                segments=segments,
                segment_refs=sorted(refs_by_segment.get(seg_index, ()), key=lambda item: (item.offset, item.name)),
                provenance_source=provenance_source,
                provenance_compiler=provenance_compiler,
                source_library_sha256=source_library_sha256,
                source_object_sha256=source_object_sha256,
            )
        )
    if not lines:
        lines.extend(
            _synthetic_fallback_pat_lines(
                module_name,
                source_name,
                provenance_source=provenance_source,
                provenance_compiler=provenance_compiler,
            )
        )
    return lines


def _pat_line_with_provenance(
    line: str,
    module_name: str,
    provenance_source: str,
    provenance_compiler: str,
    linker_references: tuple[PatLinkerReference, ...] = (),
) -> str:
    """Attach the sanitized provenance comment to a built PAT line."""
    comment_parts = [
        f"mod={module_name}",
        f"src={provenance_source}" if provenance_source else "",
        f"compiler={provenance_compiler}" if provenance_compiler else "",
        f"refs={_encode_pat_linker_references(linker_references)}" if linker_references else "",
    ]
    return line.rsplit(" ; ", 1)[0] + " ; " + _sanitize_pat_comment(
        " | ".join(part for part in comment_parts if part)
    )


def _segment_pat_lines(
    *,
    seg_index: int,
    seg_publics: list[_OMFPublic],
    segments: list[_OMFSegment],
    segment_refs: list[_OMFFixupRef],
    provenance_source: str,
    provenance_compiler: str,
    source_library_sha256: str = "",
    source_object_sha256: str = "",
) -> list[str]:
    """Emit PAT lines for each public inside one code-looking segment."""
    lines: list[str] = []
    if seg_index <= 0 or seg_index > len(segments):
        return lines
    segment = segments[seg_index - 1]
    if not _segment_looks_like_code(segment):
        return lines
    seg_limit = segment.max_written_end
    if seg_limit <= 0:
        return lines
    seg_publics.sort(key=lambda item: item.offset)
    for index, public in enumerate(seg_publics):
        next_public = seg_publics[index + 1].offset if index + 1 < len(seg_publics) else seg_limit
        lines.extend(
            _public_pat_lines(
                public=public,
                next_public=next_public,
                seg_limit=seg_limit,
                segment=segment,
                segment_refs=segment_refs,
                provenance_source=provenance_source,
                provenance_compiler=provenance_compiler,
                source_library_sha256=source_library_sha256,
                source_object_sha256=source_object_sha256,
            )
        )
    return lines


def _omf_fixup_kind(self_relative: bool, location_kind: int, width: int) -> PatFixupKind:
    """Project the authenticated OMF mode/location class for one fixup."""
    if self_relative and location_kind == 1 and width == 2:
        return PatFixupKind.SELF_RELATIVE_OFFSET16
    return PatFixupKind.UNSUPPORTED


def _public_pat_lines(
    *,
    public: _OMFPublic,
    next_public: int,
    seg_limit: int,
    segment: _OMFSegment,
    segment_refs: list[_OMFFixupRef],
    provenance_source: str,
    provenance_compiler: str,
    source_library_sha256: str = "",
    source_object_sha256: str = "",
) -> list[str]:
    """Emit base and wildcard-variant PAT lines for one public function."""
    lines: list[str] = []
    start = public.offset
    end = max(start, min(next_public, seg_limit))
    if end <= start:
        return lines
    func_bytes: list[int | None] = list(bytes(segment.data[start:end]))
    if sum(1 for _ in func_bytes[:32]) < 4:
        return lines
    for fixup_ref in segment_refs:
        if not (start <= fixup_ref.offset < end):
            continue
        local_off = fixup_ref.offset - start
        for idx in range(local_off, min(local_off + fixup_ref.width, len(func_bytes))):
            func_bytes[idx] = None
    function_refs = tuple(
        PatPublicName(offset=fixup_ref.offset - start, name=fixup_ref.name)
        for fixup_ref in segment_refs
        if start <= fixup_ref.offset < end and fixup_ref.name
    )
    linker_references = tuple(
        PatLinkerReference(
            offset=fixup_ref.offset - start,
            width_bytes=fixup_ref.width,
            kind=_omf_fixup_kind(fixup_ref.self_relative, fixup_ref.location_kind, fixup_ref.width),
            target_public_identity=fixup_ref.name,
            explicit_target_displacement=fixup_ref.explicit_target_displacement,
            source_library_sha256=source_library_sha256,
            source_object_sha256=source_object_sha256,
            source_segment_index=fixup_ref.seg_index,
            source_segment_offset=fixup_ref.offset,
            fixupp_record_offset=fixup_ref.record_offset,
            raw_fixupp_subrecord=fixup_ref.raw_subrecord,
        )
        for fixup_ref in segment_refs
        if start <= fixup_ref.offset < end and fixup_ref.name
    )
    variants = _omf_variant_byte_patterns(func_bytes, public.name, function_refs, provenance_compiler)
    for variant_bytes in variants:
        line = _build_pat_line(
            variant_bytes,
            public_name=public.name,
            module_name=public.name,
            referenced_names=function_refs,
        )
        if line is not None:
            lines.append(
                _pat_line_with_provenance(
                    line, public.name, provenance_source, provenance_compiler,
                    linker_references=linker_references,
                )
            )
    return lines


def _omf_variant_byte_patterns(
    func_bytes: list[int | None],
    public_name: str,
    function_refs: tuple[PatPublicName, ...],
    provenance_compiler: str,
) -> list[list[int | None]]:
    """Return func_bytes plus each distinct wildcard variant in original order."""
    variants: list[list[int | None]] = [func_bytes]
    for candidate in (
        _wildcard_zero_displacement_control_transfers(func_bytes),
        _wildcard_far_transfer_opcode_variants(func_bytes),
    ):
        if candidate != func_bytes and candidate not in variants:
            variants.append(candidate)
    if _looks_like_msvc_fpu_runtime(public_name, function_refs, compiler_name=provenance_compiler):
        x87_emulator_bytes = _x87_emulator_variant_bytes(func_bytes)
        if x87_emulator_bytes != func_bytes and x87_emulator_bytes not in variants:
            variants.append(x87_emulator_bytes)
    return variants


def _synthetic_fallback_pat_lines(
    module_name: str,
    source_name: str,
    *,
    provenance_source: str,
    provenance_compiler: str,
) -> list[str]:
    """Emit synthetic NOP-module PAT lines when no code publics produced output."""
    lines: list[str] = []
    fallback_public_names = _SYNTHETIC_OMF_MODULE_FALLBACK_PUBLICS.get(module_name.upper())
    if fallback_public_names is None:
        fallback_public_names = _SYNTHETIC_OMF_MODULE_FALLBACK_PUBLICS.get(Path(source_name).stem.upper())
    if fallback_public_names is not None:
        for public_name in fallback_public_names:
            fallback_line = _build_pat_line(
                [0x90, 0x90, 0x90, 0x90],
                public_name=public_name,
                module_name=public_name,
            )
            if fallback_line is not None:
                lines.append(_pat_line_with_provenance(fallback_line, public_name, provenance_source, provenance_compiler))
    return lines


def _iter_omf_records(blob: bytes) -> Iterator[tuple[int, bytes, int]]:
    offset = 0
    while offset + 3 <= len(blob):
        record_type = blob[offset]
        record_length = blob[offset + 1] | (blob[offset + 2] << 8)
        if record_length <= 0 or offset + 3 + record_length > len(blob):
            break
        payload = blob[offset + 3 : offset + 3 + record_length - 1]
        yield record_type, payload, offset
        offset += 3 + record_length


def _find_omf_module_end(blob: bytes, start: int, limit: int) -> int | None:
    offset = start
    while offset + 3 <= limit:
        if blob[offset] == 0x00 and offset + 4 <= limit and blob[offset + 1] == 0x8A:
            term_length = blob[offset + 2] | (blob[offset + 3] << 8)
            if term_length <= 0:
                return None
            return offset + 1 + 3 + term_length
        record_length = blob[offset + 1] | (blob[offset + 2] << 8)
        record_end = offset + 3 + record_length
        if record_length <= 0 or record_end > limit:
            return None
        if blob[offset] == 0x8A:
            return record_end
        offset = record_end
    return None


def _peek_omf_module_name(blob: bytes) -> str | None:
    if len(blob) < 5 or blob[0] != 0x80:
        return None
    payload = blob[3:]
    if not payload:
        return None
    if payload[0] == 0:
        if len(payload) < 2:
            return None
        name_len = payload[1]
        name_offset = 2
    else:
        name_len = payload[0]
        name_offset = 1
    if 4 + name_offset - 1 + name_len > len(blob):
        return None
    return payload[name_offset : name_offset + name_len].decode("latin1", errors="ignore") or None


def _parse_microsoft_lib_header(blob: bytes) -> MicrosoftLibHeader:
    record_length = int.from_bytes(blob[1:3], "little")
    page_size = record_length + 3
    dictionary_offset = int.from_bytes(blob[3:7], "little")
    dictionary_blocks = int.from_bytes(blob[7:9], "little")
    flags = blob[9] if len(blob) > 9 else 0
    return MicrosoftLibHeader(
        page_size=page_size,
        dictionary_offset=dictionary_offset,
        dictionary_blocks=dictionary_blocks,
        case_sensitive=bool(flags & 0x01),
    )


def _parse_microsoft_lib_extended_dict(
    blob: bytes,
    header: MicrosoftLibHeader,
) -> tuple[MicrosoftLibExtendedRecord, ...]:
    if header.dictionary_blocks <= 0 or header.dictionary_offset <= 0:
        return ()
    dict_end = header.dictionary_offset + header.dictionary_blocks * 512
    if dict_end + 5 > len(blob):
        return ()
    if blob[dict_end] != 0xF2:
        return ()
    record_length = int.from_bytes(blob[dict_end + 1 : dict_end + 3], "little")
    record_end = dict_end + 3 + record_length
    if record_end > len(blob):
        return ()
    payload = blob[dict_end + 3 : record_end - 1]
    if len(payload) < 2:
        return ()
    module_count = int.from_bytes(payload[:2], "little")
    table_off = 2
    table_size = module_count * 4
    if len(payload) < table_off + table_size:
        return ()
    records: list[MicrosoftLibExtendedRecord] = []
    for index in range(module_count):
        entry_off = table_off + index * 4
        page_number = int.from_bytes(payload[entry_off : entry_off + 2], "little")
        dependency_offset = int.from_bytes(payload[entry_off + 2 : entry_off + 4], "little")
        dependency_indexes = _parse_extended_dependency_list(payload, dependency_offset)
        records.append(
            MicrosoftLibExtendedRecord(
                page_number=page_number,
                dependency_offset=dependency_offset,
                dependency_indexes=dependency_indexes,
            )
        )
    return tuple(records)


def _parse_extended_dependency_list(payload: bytes, dependency_offset: int) -> tuple[int, ...]:
    if dependency_offset <= 0 or dependency_offset >= len(payload):
        return ()
    values: list[int] = []
    off = dependency_offset
    while off + 2 <= len(payload):
        value = int.from_bytes(payload[off : off + 2], "little")
        off += 2
        if value == 0:
            break
        values.append(value)
    return tuple(values)


def _parse_microsoft_lib_dictionary(
    blob: bytes,
    header: MicrosoftLibHeader,
) -> tuple[MicrosoftLibDictionaryEntry, ...]:
    if header.dictionary_blocks <= 0 or header.dictionary_offset <= 0:
        return ()
    dict_start = header.dictionary_offset
    dict_end = min(len(blob), dict_start + header.dictionary_blocks * 512)
    if dict_end - dict_start < 512:
        return ()
    entries: dict[tuple[str, int], MicrosoftLibDictionaryEntry] = {}
    page_count = (dict_end - dict_start) // 512
    for page_index in range(page_count):
        page_off = dict_start + page_index * 512
        page = blob[page_off : page_off + 512]
        if len(page) < 39:
            continue
        bucket_table = page[:38]
        for bucket_index in range(37):
            pointer = bucket_table[bucket_index]
            if pointer == 0:
                continue
            entry = _parse_microsoft_lib_dictionary_entry(page, pointer * 2, page_index, bucket_index)
            if entry is None:
                continue
            entries.setdefault((entry.symbol_name, entry.module_page), entry)
    return tuple(
        sorted(
            entries.values(),
            key=lambda item: (item.symbol_name.lower(), item.module_page, item.page_index, item.bucket_index),
        )
    )


def _parse_microsoft_lib_dictionary_entry(
    page: bytes,
    offset: int,
    page_index: int,
    bucket_index: int,
) -> MicrosoftLibDictionaryEntry | None:
    if offset <= 0 or offset + 3 > len(page):
        return None
    name_len = page[offset]
    name_start = offset + 1
    name_end = name_start + name_len
    if name_len <= 0 or name_end + 2 > len(page):
        return None
    symbol_name = page[name_start:name_end].decode("latin1", errors="ignore")
    if not symbol_name:
        return None
    module_page = int.from_bytes(page[name_end : name_end + 2], "little")
    if module_page <= 0:
        return None
    return MicrosoftLibDictionaryEntry(
        symbol_name=symbol_name,
        module_page=module_page,
        page_index=page_index,
        bucket_index=bucket_index,
    )


def _lookup_microsoft_lib_symbol_in_metadata(
    metadata: MicrosoftLibMetadata,
    symbol_name: str,
) -> MicrosoftLibDictionaryEntry | None:
    def _impl() -> MicrosoftLibDictionaryEntry | None:
        entries = metadata.dictionary_entries
        header = metadata.header
        if not entries or header.dictionary_blocks <= 0:
            return None
        page_index, page_index_delta, bucket_index, bucket_index_delta = _hash_microsoft_lib_symbol(
            symbol_name,
            header.dictionary_blocks,
            case_sensitive=header.case_sensitive,
        )
        if page_index_delta <= 0 or bucket_index_delta <= 0:
            return None
        entries_by_slot = {(entry.page_index, entry.bucket_index): entry for entry in entries}
        current_page = page_index
        current_bucket = bucket_index
        visited: set[tuple[int, int]] = set()
        for _page_try in range(header.dictionary_blocks):
            for _bucket_try in range(37):
                slot = (current_page, current_bucket)
                if slot in visited:
                    break
                visited.add(slot)
                entry = entries_by_slot.get(slot)
                if entry is None:
                    return None
                if _microsoft_lib_symbol_equals(entry.symbol_name, symbol_name, case_sensitive=header.case_sensitive):
                    return entry
                current_bucket = (current_bucket + bucket_index_delta) % 37
            current_page = (current_page + page_index_delta) % header.dictionary_blocks
        return None

    return _impl()


def _hash_microsoft_lib_symbol(
    symbol_name: str,
    dictionary_pages: int,
    *,
    case_sensitive: bool,
) -> tuple[int, int, int, int]:
    if dictionary_pages <= 0:
        return 0, 0, 0, 0
    name_bytes = symbol_name.encode("latin1", errors="ignore")
    if not case_sensitive:
        name_bytes = bytes((byte | 0x20) if 0x41 <= byte <= 0x5A else byte for byte in name_bytes)
    page_index = 0
    page_index_delta = 0
    bucket_index = 0
    bucket_index_delta = 0
    if not name_bytes:
        return 0, 1, 0, 1
    for forward, reverse in zip(name_bytes, reversed(name_bytes), strict=True):
        page_index = ((page_index << 2) ^ forward) & 0xFFFFFFFF
        bucket_index_delta = ((bucket_index_delta >> 2) ^ forward) & 0xFFFFFFFF
        bucket_index = ((bucket_index >> 2) ^ reverse) & 0xFFFFFFFF
        page_index_delta = ((page_index_delta << 2) ^ reverse) & 0xFFFFFFFF
    page_index %= dictionary_pages
    page_index_delta %= dictionary_pages
    if page_index_delta == 0:
        page_index_delta = 1
    bucket_index %= 37
    bucket_index_delta %= 37
    if bucket_index_delta == 0:
        bucket_index_delta = 1
    return page_index, page_index_delta, bucket_index, bucket_index_delta


def _microsoft_lib_symbol_equals(left: str, right: str, *, case_sensitive: bool) -> bool:
    if case_sensitive:
        return left == right
    return left.casefold() == right.casefold()


def _parse_lnames(payload: bytes) -> list[str]:
    names: list[str] = []
    offset = 0
    while offset < len(payload):
        name_len = payload[offset]
        offset += 1
        names.append(payload[offset : offset + name_len].decode("latin1", errors="ignore"))
        offset += name_len
    return names


def _parse_segdef(payload: bytes, lnames: list[str]) -> _OMFSegment:
    offset = 0
    acbp = payload[offset]
    offset += 1
    use32 = bool(acbp & 0x01)
    seg_length_size = 4 if use32 else 2
    declared_length = int.from_bytes(payload[offset : offset + seg_length_size], "little")
    offset += seg_length_size
    seg_name_index, offset = _read_omf_index(payload, offset)
    class_name_index, offset = _read_omf_index(payload, offset)
    _, offset = _read_omf_index(payload, offset)
    seg_name = lnames[seg_name_index] if seg_name_index < len(lnames) else ""
    class_name = lnames[class_name_index] if class_name_index < len(lnames) else ""
    return _OMFSegment(
        name=seg_name,
        class_name=class_name,
        declared_length=declared_length,
        data=bytearray(declared_length),
        max_written_end=0,
    )


def _parse_pubdef(payload: bytes) -> list[_OMFPublic]:
    offset = 0
    group_index, offset = _read_omf_index(payload, offset)
    seg_index, offset = _read_omf_index(payload, offset)
    if group_index == 0 and seg_index == 0:
        offset += 2
    publics: list[_OMFPublic] = []
    while offset < len(payload):
        name_len = payload[offset]
        offset += 1
        name = payload[offset : offset + name_len].decode("latin1", errors="ignore")
        offset += name_len
        if offset + 2 > len(payload):
            break
        public_offset = int.from_bytes(payload[offset : offset + 2], "little")
        offset += 2
        _, offset = _read_omf_index(payload, offset)
        if seg_index:
            publics.append(_OMFPublic(seg_index=seg_index, offset=public_offset, name=name))
    return publics


def _apply_ledata(payload: bytes, segments: list[_OMFSegment], *, use32: bool = False) -> _OMFDataRecordContext | None:
    seg_index, offset = _read_omf_index(payload, 0)
    offset_size = 4 if use32 else 2
    if seg_index <= 0 or seg_index > len(segments) or offset + offset_size > len(payload):
        return None
    data_offset = int.from_bytes(payload[offset : offset + offset_size], "little")
    offset += offset_size
    data = payload[offset:]
    return _apply_omf_data_record(seg_index, data_offset, data, segments)


def _apply_lidata(payload: bytes, segments: list[_OMFSegment], *, use32: bool = False) -> _OMFDataRecordContext | None:
    seg_index, offset = _read_omf_index(payload, 0)
    offset_size = 4 if use32 else 2
    if seg_index <= 0 or seg_index > len(segments) or offset + offset_size > len(payload):
        return None
    data_offset = int.from_bytes(payload[offset : offset + offset_size], "little")
    offset += offset_size
    data = _expand_lidata_blocks(payload[offset:], use32=use32)
    if data is None:
        return None
    return _apply_omf_data_record(seg_index, data_offset, data, segments)


def _apply_omf_data_record(
    seg_index: int,
    data_offset: int,
    data: bytes,
    segments: list[_OMFSegment],
) -> _OMFDataRecordContext | None:
    if seg_index <= 0 or seg_index > len(segments) or data_offset < 0:
        return None
    segment = segments[seg_index - 1]
    end = data_offset + len(data)
    if end > len(segment.data):
        segment.data.extend(b"\x00" * (end - len(segment.data)))
    segment.data[data_offset:end] = data
    segment.written_ranges.append((data_offset, end))
    segment.max_written_end = max(segment.max_written_end, end)
    return _OMFDataRecordContext(seg_index=seg_index, data_offset=data_offset, data_length=len(data))


def _expand_lidata_blocks(payload: bytes, *, use32: bool, max_output_size: int = 16 * 1024 * 1024) -> bytes | None:
    offset = 0
    chunks: list[bytes] = []
    total = 0
    while offset < len(payload):
        expanded, offset = _expand_lidata_block(payload, offset, use32=use32, max_output_size=max_output_size - total)
        if expanded is None:
            return None
        chunks.append(expanded)
        total += len(expanded)
        if total > max_output_size:
            return None
    return b"".join(chunks)


def _expand_lidata_block(
    payload: bytes,
    offset: int,
    *,
    use32: bool,
    max_output_size: int,
) -> tuple[bytes | None, int]:
    repeat_size = 4 if use32 else 2
    if offset + repeat_size + 2 > len(payload):
        return None, len(payload)
    repeat_count = int.from_bytes(payload[offset : offset + repeat_size], "little")
    offset += repeat_size
    block_count = int.from_bytes(payload[offset : offset + 2], "little")
    offset += 2
    if repeat_count < 0:
        return None, len(payload)

    if block_count == 0:
        return _expand_lidata_leaf(payload, offset, repeat_count, max_output_size)
    return _expand_lidata_nested(payload, offset, block_count, repeat_count, use32=use32, max_output_size=max_output_size)


def _expand_lidata_leaf(
    payload: bytes,
    offset: int,
    repeat_count: int,
    max_output_size: int,
) -> tuple[bytes | None, int]:
    """Expand a leaf LIDATA block (literal bytes repeated repeat_count times)."""
    if offset >= len(payload):
        return None, len(payload)
    byte_count = payload[offset]
    offset += 1
    if offset + byte_count > len(payload):
        return None, len(payload)
    chunk = payload[offset : offset + byte_count]
    offset += byte_count
    if byte_count and repeat_count > max_output_size // byte_count:
        return None, len(payload)
    return chunk * repeat_count, offset


def _expand_lidata_nested(
    payload: bytes,
    offset: int,
    block_count: int,
    repeat_count: int,
    *,
    use32: bool,
    max_output_size: int,
) -> tuple[bytes | None, int]:
    """Expand a nested LIDATA block list repeated repeat_count times."""
    nested_chunks: list[bytes] = []
    nested_size = 0
    for _ in range(block_count):
        nested, offset = _expand_lidata_block(
            payload,
            offset,
            use32=use32,
            max_output_size=max_output_size - nested_size,
        )
        if nested is None:
            return None, len(payload)
        nested_chunks.append(nested)
        nested_size += len(nested)
        if nested_size > max_output_size:
            return None, len(payload)
    nested_data = b"".join(nested_chunks)
    if nested_data and repeat_count > max_output_size // len(nested_data):
        return None, len(payload)
    return nested_data * repeat_count, offset


def _parse_extdef_names(payload: bytes) -> list[str]:
    names: list[str] = []
    offset = 0
    while offset < len(payload):
        name_len = payload[offset]
        offset += 1
        name = payload[offset : offset + name_len].decode("latin1", errors="ignore")
        offset += name_len
        _type_index, offset = _read_omf_index(payload, offset)
        if name:
            names.append(name)
    return names


def _parse_comdef_names(payload: bytes) -> list[str]:
    names: list[str] = []
    offset = 0
    while offset < len(payload):
        name_len = payload[offset]
        offset += 1
        name = payload[offset : offset + name_len].decode("latin1", errors="ignore")
        offset += name_len
        _type_index, offset = _read_omf_index(payload, offset)
        if offset >= len(payload):
            break
        communal_kind = payload[offset]
        offset += 1
        _size, offset = _read_omf_numeric_value(payload, offset)
        if communal_kind == 0x61:
            _count, offset = _read_omf_numeric_value(payload, offset)
        if name:
            names.append(name)
    return names


def _parse_fixupp_refs(
    payload: bytes,
    last_data_context: _OMFDataRecordContext,
    external_names: list[str],
    target_threads: dict[int, tuple[int, int]],
    frame_threads: dict[int, tuple[int, int]],
    *,
    record_offset: int = -1,
) -> list[_OMFFixupRef]:
    """Decode FIXUPP locations; LOCAT stores control bits before offset bits."""
    refs: list[_OMFFixupRef] = []
    offset = 0
    while offset < len(payload):
        first = payload[offset]
        if first & 0x80 == 0:
            offset = _consume_fixupp_thread(payload, offset, target_threads, frame_threads)
            continue
        if offset + 3 > len(payload):
            break
        subrecord_start = offset
        locat = int.from_bytes(payload[offset : offset + 2], "big")
        offset += 2
        fixdat = payload[offset]
        offset += 1
        _frame_method, offset = _consume_fixupp_frame(payload, offset, fixdat, frame_threads)
        target_method, target_index, offset = _consume_fixupp_target(payload, offset, fixdat, target_threads)
        location_kind = (locat >> 10) & 0x0F
        displacement_size = _omf_fixup_width_from_location_kind(location_kind)
        explicit_target_displacement: int | None = None
        if not (fixdat & 0x04):
            if offset + displacement_size > len(payload):
                break
            explicit_target_displacement = int.from_bytes(
                payload[offset : min(len(payload), offset + displacement_size)], "little"
            )
            offset = min(len(payload), offset + displacement_size)
        dro = locat & 0x03FF
        if dro >= last_data_context.data_length:
            continue
        target_name = ""
        if target_method == 2 and 0 < target_index < len(external_names):
            target_name = external_names[target_index]
        refs.append(
            _OMFFixupRef(
                seg_index=last_data_context.seg_index,
                offset=last_data_context.data_offset + dro,
                width=displacement_size,
                name=target_name,
                self_relative=not bool(locat & 0x4000),
                location_kind=location_kind,
                explicit_target_displacement=explicit_target_displacement,
                record_offset=record_offset,
                raw_subrecord=payload[subrecord_start:offset],
            )
        )
    return refs


def _omf_fixup_width_from_location_kind(location_kind: int) -> int:
    """OMF LOCAT.LOC width classes for x86, per linker/reference behavior.

      0  -> low-order byte
      1  -> 16-bit offset
      2  -> 16-bit base segment/group
      3  -> ptr16:16
      5  -> same as 1
      9  -> 32-bit offset
      11 -> ptr16:32
      13 -> same as 9

    Unsupported/unknown kinds fall back conservatively to 2 bytes to avoid
    under-consuming the common 16-bit displacement field shape.
    """
    width_by_kind = {
        0: 1,
        1: 2,
        2: 2,
        3: 4,
        5: 2,
        9: 4,
        11: 6,
        13: 4,
    }
    return width_by_kind.get(location_kind, 2)


def _consume_fixupp_thread(
    payload: bytes,
    offset: int,
    target_threads: dict[int, tuple[int, int]],
    frame_threads: dict[int, tuple[int, int]],
) -> int:
    thread_byte = payload[offset]
    offset += 1
    is_frame = bool(thread_byte & 0x40)
    method = (thread_byte >> 2) & 0x07
    thread_no = thread_byte & 0x03
    index = 0
    if method < 3:
        index, offset = _read_omf_index(payload, offset)
    if is_frame:
        frame_threads[thread_no] = (method, index)
    else:
        target_threads[thread_no] = (method, index)
    return offset


def _consume_fixupp_frame(
    payload: bytes,
    offset: int,
    fixdat: int,
    frame_threads: dict[int, tuple[int, int]],
) -> tuple[int | None, int]:
    if fixdat & 0x80:
        thread_no = (fixdat >> 4) & 0x03
        thread = frame_threads.get(thread_no)
        return (thread[0] if thread is not None else None), offset
    method = (fixdat >> 4) & 0x07
    if method <= 2:
        _index, offset = _read_omf_index(payload, offset)
    return method, offset


def _consume_fixupp_target(
    payload: bytes,
    offset: int,
    fixdat: int,
    target_threads: dict[int, tuple[int, int]],
) -> tuple[int | None, int, int]:
    if fixdat & 0x08:
        thread_no = fixdat & 0x03
        thread = target_threads.get(thread_no)
        if thread is None:
            return None, 0, offset
        return thread[0], thread[1], offset
    method = fixdat & 0x03
    index, offset = _read_omf_index(payload, offset)
    return method, index, offset


def _read_omf_numeric_value(payload: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(payload):
        return 0, offset
    code = payload[offset]
    offset += 1
    if code <= 0x80:
        return code, offset
    sizes = {0x81: 2, 0x84: 3, 0x88: 4}
    size = sizes.get(code, 0)
    if size <= 0 or offset + size > len(payload):
        return 0, len(payload)
    value = int.from_bytes(payload[offset : offset + size], "little")
    return value, offset + size


def _dedupe_referenced_names(referenced_names: tuple[PatPublicName, ...]) -> tuple[PatPublicName, ...]:
    seen: set[tuple[int, str]] = set()
    unique: list[PatPublicName] = []
    for ref in sorted(referenced_names, key=lambda item: (item.offset, item.name)):
        key = (ref.offset, ref.name)
        if key in seen:
            continue
        seen.add(key)
        unique.append(ref)
    return tuple(unique)


def _read_omf_index(payload: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(payload):
        return 0, offset
    first = payload[offset]
    if first & 0x80:
        if offset + 1 >= len(payload):
            return first & 0x7F, len(payload)
        return ((first & 0x7F) << 8) | payload[offset + 1], offset + 2
    return first, offset + 1


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 0:
        return value
    return ((value + alignment - 1) // alignment) * alignment


def _segment_looks_like_code(segment: _OMFSegment) -> bool:
    text = f"{segment.name} {segment.class_name}".upper()
    if any(token in text for token in ("CODE", "TEXT")):
        return True
    if any(token in text for token in ("DATA", "BSS", "STACK")):
        return False
    return bool(segment.max_written_end)


def _run_local_plb(input_path: Path, out_path: Path, *, flair_root: Path | None = None) -> bool:
    root = flair_signature_root(flair_root)
    plb_path = root / "bin" / "linux" / "plb"
    if not plb_path.exists():
        return False
    with tempfile.NamedTemporaryFile(prefix="inertia-plb-", suffix=".pat", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        proc = subprocess.run(
            [str(plb_path), str(input_path), str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode != 0:
            return False
        modules = parse_pat_file(tmp_path)
        if not modules:
            return False
        out_path.write_text(tmp_path.read_text(errors="ignore"))
        return True
    except (OSError, subprocess.TimeoutExpired):
        return False
    finally:
        with contextlib.suppress(Exception):
            tmp_path.unlink(missing_ok=True)


def _load_project_image(project: object) -> tuple[int, bytes] | None:
    # Dynamic third-party boundary: angr/CLE project and loader protocols.
    main_object = getattr(getattr(project, "loader", None), "main_object", None)
    # Dynamic third-party boundary: optional CLE loader/object attributes.
    memory = getattr(getattr(project, "loader", None), "memory", None)
    if main_object is None or memory is None:
        return None
    # Dynamic third-party boundary: optional CLE loader/object attributes.
    min_addr = getattr(main_object, "min_addr", None)
    # Dynamic third-party boundary: optional CLE loader/object attributes.
    max_addr = getattr(main_object, "max_addr", None)
    if not isinstance(min_addr, int) or not isinstance(max_addr, int) or max_addr < min_addr:
        return None
    size = max_addr - min_addr + 1
    try:
        return min_addr, bytes(memory.load(min_addr, size))
    except Exception:
        return None


def _find_pat_matches(
    image_bytes: bytes,
    module: _PatMatchSpec,
    *,
    backend: str | None = None,
) -> list[int]:
    """Return backend-proven hits after rejecting impossible literal candidates."""
    selected_backend = _normalize_pat_backend_choice(backend)
    module_length = module.module_length
    if module_length <= 0 or module_length > len(image_bytes):
        return []
    literal = (
        module.required_literal if isinstance(module, (CachedPatRegexSpec, SlimPatMatchSpec))
        else required_pat_literal(module.pattern_bytes, module_length, module.tail_bytes)
    )
    if literal not in image_bytes:
        return []
    checked_match_length = _get_pat_checked_match_length(module)
    if selected_backend == "hyperscan":
        backend_hits = _find_pat_matches_hyperscan(image_bytes, module, checked_match_length)
        return backend_hits if backend_hits is not None else []
    hits: list[int] = []
    end_limit = len(image_bytes) - module_length + 1
    regex = _get_pat_module_regex(module)
    for match in regex.finditer(image_bytes):
        start = match.start()
        if start >= end_limit:
            continue
        hits.append(start)
        if len(hits) > 4:
            break
    return hits


def _find_pat_matches_hyperscan(
    image_bytes: bytes,
    module: _PatMatchSpec,
    checked_match_length: int,
) -> list[int] | None:
    if _hyperscan is None or checked_match_length <= 0:
        return None
    try:
        db = _get_pat_module_hyperscan_db(module)
    except Exception:
        return None
    hits: list[int] = []
    end_limit = len(image_bytes) - module.module_length + 1

    def _on_match(_expr_id: int, _from_offset: int, end_offset: int, _flags: int, _context: object) -> bool:
        start = end_offset - checked_match_length
        if 0 <= start < end_limit:
            hits.append(start)
        return len(hits) > 4

    try:
        db.scan(image_bytes, _on_match)
    except Exception:
        return None
    return hits


def _normalize_pat_backend_choice(backend: str | None) -> str:
    choice = (backend or _default_pat_backend()).strip().lower()
    if choice not in {"python_regex", "hyperscan"}:
        raise ValueError(f"Unsupported PAT backend: {backend!r}")
    if choice == "hyperscan" and _hyperscan is None:
        return "python_regex"
    return choice


def _default_pat_backend() -> str:
    return "hyperscan" if _hyperscan is not None else "python_regex"


class _PatFileCache[Result]:
    """Key the in-process LRU and the on-disk PAT artifacts by the same file revision."""

    def __init__(self, reader: Callable[[Path, Path, str], Result]) -> None:
        self._reader = lru_cache(maxsize=16)(reader)
        update_wrapper(self, reader)

    def __call__(self, pat_path: Path, cache_dir: Path) -> Result:
        """Resolve aliases before lookup and refuse a concurrent catalog replacement."""
        path = pat_path.resolve()
        revision = _cache_key_for_file(path)
        result = self._reader(path, cache_dir.resolve(), revision)
        if revision != _cache_key_for_file(path):
            raise OSError(f"PAT catalog changed while loading {path}")
        return result

    def cache_clear(self) -> None:
        """Release loaded spec records without discarding the published disk artifacts."""
        self._reader.cache_clear()


@_PatFileCache
def load_cached_pat_regex_specs(
    pat_path: Path, cache_dir: Path, cache_key: str,
) -> tuple[CachedPatRegexSpec, ...]:
    """Load typed pattern specs, rebuilding pre-literal cache generations."""
    # Both cache identity and embedded source provenance use the same path.
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = cache_dir / f"{_sanitize_component(pat_path.stem)}-{cache_key}-literal-v1.patrx.pickle"
    cached = read_signature_pickle(cache_path)
    if isinstance(cached, tuple) and all(isinstance(item, CachedPatRegexSpec) for item in cached):
        return cached
    modules = parse_pat_file(pat_path)
    specs = tuple(_compile_pat_module_to_cached_regex(module) for module in modules)
    with contextlib.suppress(OSError):
        cache_path.write_bytes(pickle.dumps(specs, protocol=pickle.HIGHEST_PROTOCOL))
    return specs


@_PatFileCache
def load_slim_pat_match_specs(
    pat_path: Path,
    cache_dir: Path,
    cache_key: str,
) -> tuple[tuple[SlimPatMatchSpec, ...], PatSpecMetaStore]:
    """Load scan-time spec subset plus its lazy heavy-record store.

    Building the slim artifacts requires one full materialization of the
    cached specs; afterwards workers only hold the compact scan subset, so
    the full ``lru_cache`` entry is evicted once the build returns.
    """
    # Both cache identity and embedded source provenance use the same path.
    cache_dir.mkdir(parents=True, exist_ok=True)
    stem = _sanitize_component(pat_path.stem)
    slim_path = cache_dir / f"{stem}-{cache_key}-slim-v1.patrx.pickle"
    meta_path = cache_dir / f"{stem}-{cache_key}-slim-v1.meta.bin"
    idx_path = cache_dir / f"{stem}-{cache_key}-slim-v1.meta.idx.pickle"
    prov_path = cache_dir / f"{stem}-{cache_key}-slim-v1.prov.pickle"
    cached = read_signature_pickle(slim_path)
    offsets = read_signature_pickle(idx_path)
    if (
        isinstance(cached, tuple)
        and all(isinstance(item, SlimPatMatchSpec) for item in cached)
        and isinstance(offsets, tuple)
        and len(offsets) == len(cached) + 1
        and meta_path.exists()
    ):
        return cached, PatSpecMetaStore(meta_path, offsets)
    specs = load_cached_pat_regex_specs(pat_path, cache_dir)
    try:
        return _write_slim_spec_artifacts(specs, slim_path, meta_path, idx_path, prov_path)
    finally:
        # The full-spec tuple is a build-only artifact; retaining it inside
        # the shared lru_cache is what pushes signature workers into OOM.
        del specs
        load_cached_pat_regex_specs.cache_clear()
        gc.collect()


@_PatFileCache
def load_pat_provenance_index(
    pat_path: Path,
    cache_dir: Path,
    cache_key: str,
) -> tuple[tuple[str, str, int], ...]:
    """Per-spec ``(source_path, compiler_name, linker_reference_count)`` index.

    The index is all the match-cache key needs: workers can verify a cached
    match result without materializing the spec set itself.
    """
    cache_dir.mkdir(parents=True, exist_ok=True)
    stem = _sanitize_component(pat_path.stem)
    prov_path = cache_dir / f"{stem}-{cache_key}-slim-v1.prov.pickle"
    cached = read_signature_pickle(prov_path)
    if isinstance(cached, tuple) and all(isinstance(item, tuple) and len(item) == 3 for item in cached):
        return cached
    specs, _store = load_slim_pat_match_specs(pat_path, cache_dir)
    index = tuple(
        (spec.source_path, spec.compiler_name, spec.linker_reference_count) for spec in specs
    )
    with contextlib.suppress(OSError):
        prov_path.write_bytes(pickle.dumps(index, protocol=pickle.HIGHEST_PROTOCOL))
    # The spec tuple was only needed to derive the index; evict it so callers
    # that only authenticate cached matches never retain the spec set.
    load_slim_pat_match_specs.cache_clear()
    del specs
    gc.collect()
    return index


def _write_slim_spec_artifacts(
    specs: tuple[CachedPatRegexSpec, ...],
    slim_path: Path,
    meta_path: Path,
    idx_path: Path,
    prov_path: Path | None = None,
) -> tuple[tuple[SlimPatMatchSpec, ...], PatSpecMetaStore]:
    """Split full specs into a slim tuple and an indexed heavy-record blob."""
    interned: dict[str, str] = {}

    def _slim(index: int, spec: CachedPatRegexSpec) -> SlimPatMatchSpec:
        return SlimPatMatchSpec(
            source_path=interned.setdefault(spec.source_path, spec.source_path),
            compiler_name=interned.setdefault(spec.compiler_name, spec.compiler_name),
            module_name=interned.setdefault(spec.module_name, spec.module_name),
            regex_source=spec.regex_source,
            scan_source=spec.scan_source,
            checked_match_length=spec.checked_match_length,
            module_length=spec.module_length,
            public_names=spec.public_names,
            required_literal=spec.required_literal,
            linker_reference_count=len(spec.linker_references),
            meta_index=index,
        )

    slim_specs: list[SlimPatMatchSpec] = []
    offsets = [0]
    tmp_name: str | None = None
    persisted = False
    try:
        with tempfile.NamedTemporaryFile(dir=meta_path.parent, suffix=".tmp", delete=False) as tmp:
            tmp_name = tmp.name
            for index, spec in enumerate(specs):
                heavy = pickle.dumps(
                    (spec.referenced_names, spec.linker_references), protocol=pickle.HIGHEST_PROTOCOL
                )
                tmp.write(heavy)
                offsets.append(offsets[-1] + len(heavy))
                slim_specs.append(_slim(index, spec))
        offset_tuple = tuple(offsets)
        slim_tuple = tuple(slim_specs)
        # The slim pickle is written last: its presence marks all three
        # artifacts as complete for future loads.
        os.replace(tmp_name, meta_path)
        tmp_name = None
        idx_path.write_bytes(pickle.dumps(offset_tuple, protocol=pickle.HIGHEST_PROTOCOL))
        if prov_path is not None:
            prov_path.write_bytes(
                pickle.dumps(
                    tuple(
                        (spec.source_path, spec.compiler_name, spec.linker_reference_count)
                        for spec in slim_tuple
                    ),
                    protocol=pickle.HIGHEST_PROTOCOL,
                )
            )
        slim_path.write_bytes(pickle.dumps(slim_tuple, protocol=pickle.HIGHEST_PROTOCOL))
        persisted = True
    except OSError:
        if tmp_name is not None:
            with contextlib.suppress(OSError):
                Path(tmp_name).unlink()
    if not persisted:
        offset_tuple = (0,) * (len(specs) + 1)
        slim_tuple = tuple(_slim(index, spec) for index, spec in enumerate(specs))
    return slim_tuple, PatSpecMetaStore(meta_path, offset_tuple)


def _compile_pat_module_to_cached_regex(module: PatModule) -> CachedPatRegexSpec:
    """Compile identical backend patterns with their necessary literal witness."""
    regex_source, scan_source, checked_match_length = _build_pat_regex_source(module)
    return CachedPatRegexSpec(
        source_path=module.source_path,
        compiler_name=module.compiler_name,
        module_name=module.module_name,
        regex_source=regex_source,
        scan_source=scan_source,
        checked_match_length=checked_match_length,
        module_length=module.module_length,
        public_names=module.public_names,
        referenced_names=module.referenced_names,
        required_literal=required_pat_literal(module.pattern_bytes, module.module_length, module.tail_bytes),
        linker_references=module.linker_references,
    )


def _get_pat_module_regex(module: _PatMatchSpec) -> re.Pattern[bytes]:
    if isinstance(module, (CachedPatRegexSpec, SlimPatMatchSpec)):
        return _compile_regex_bytes(module.regex_source)
    regex_source, _scan_source, _checked_match_length = _build_pat_regex_source(module)
    return _compile_regex_bytes(regex_source)


@lru_cache(maxsize=4096)
def _build_pat_regex_source(module: PatModule) -> tuple[bytes, bytes, int]:
    """Compile explicit bytes and report their actual checked contiguous width."""
    checked_prefix_len = min(module.module_length, 32, len(module.pattern_bytes))
    python_parts = [_pattern_bytes_to_regex(module.pattern_bytes[:checked_prefix_len])]
    hyperscan_parts = [_pattern_bytes_to_hyperscan_regex(module.pattern_bytes[:checked_prefix_len])]
    if module.module_length > 32 and module.tail_bytes:
        python_parts.append(_pattern_bytes_to_regex(module.tail_bytes))
        hyperscan_parts.append(_pattern_bytes_to_hyperscan_regex(module.tail_bytes))
    scan_source = b"".join(hyperscan_parts)
    checked_match_length = checked_prefix_len + (
        len(module.tail_bytes) if module.module_length > 32 and module.tail_bytes else 0
    )
    return b"(?=(" + b"".join(python_parts) + b"))", scan_source, checked_match_length


# The byte alphabet is fixed. A catalog can contain hundreds of millions of
# literal positions, including repeated tails, but only 256 escape spellings.
_REGEX_BYTES: dict[int | None, bytes] = {value: re.escape(bytes([value])) for value in range(256)}
_HYPERSCAN_BYTES: dict[int | None, bytes] = {value: f"\\x{value:02x}".encode("ascii") for value in range(256)}
_REGEX_BYTES[None] = _HYPERSCAN_BYTES[None] = b"."


def _render_pat_regex_bytes(pattern: tuple[int | None, ...], table: dict[int | None, bytes]) -> bytes:
    """Encode each checked PAT byte and retain every wildcard position."""
    try:
        return b"".join(map(table.__getitem__, pattern))
    except KeyError as exc:
        raise ValueError(f"PAT byte outside 0..255: {exc.args[0]!r}") from exc


def _pattern_bytes_to_regex(pattern: tuple[int | None, ...]) -> bytes:
    """Escape literal bytes for Python's regular expression engine."""
    return _render_pat_regex_bytes(pattern, _REGEX_BYTES)


def _pattern_bytes_to_hyperscan_regex(pattern: tuple[int | None, ...]) -> bytes:
    """Use explicit hexadecimal literals for the Hyperscan backend."""
    return _render_pat_regex_bytes(pattern, _HYPERSCAN_BYTES)


@lru_cache(maxsize=4096)
def _compile_regex_bytes(regex_source: bytes) -> re.Pattern[bytes]:
    return re.compile(regex_source, re.DOTALL)


def _get_pat_checked_match_length(module: _PatMatchSpec) -> int:
    if isinstance(module, (CachedPatRegexSpec, SlimPatMatchSpec)):
        return module.checked_match_length
    _regex_source, _scan_source, checked_match_length = _build_pat_regex_source(module)
    return checked_match_length


@lru_cache(maxsize=4096)
def _get_pat_module_hyperscan_db(module: _PatMatchSpec) -> Any:
    if _hyperscan is None:
        raise RuntimeError("hyperscan unavailable")
    if isinstance(module, (CachedPatRegexSpec, SlimPatMatchSpec)):
        scan_source = module.scan_source
    else:
        _regex_source, scan_source, _checked_match_length = _build_pat_regex_source(module)
    return _compile_hyperscan_database(scan_source)


@lru_cache(maxsize=4096)
def _compile_hyperscan_database(regex_source: bytes) -> Any:
    if _hyperscan is None:
        raise RuntimeError("hyperscan unavailable")
    db = _hyperscan.Database(mode=_hyperscan.HS_MODE_BLOCK)
    db.compile(
        expressions=[regex_source.decode("latin1")],
        ids=[0],
        elements=1,
        flags=[_hyperscan.HS_FLAG_DOTALL | _hyperscan.HS_FLAG_SINGLEMATCH],
    )
    return db


def _bytes_match_pattern(image_bytes: bytes, start: int, pattern: tuple[int | None, ...], limit: int) -> bool:
    if start < 0 or start + limit > len(image_bytes):
        return False
    for index in range(limit):
        expected = pattern[index]
        if expected is None:
            continue
        if image_bytes[start + index] != expected:
            return False
    return True


_PAT_TEXT_BYTES: dict[int | None, str] = {value: f"{value:02X}" for value in range(256)}
_PAT_TEXT_BYTES[None] = ".."


def _decode_pat_bytes(text: str) -> list[int | None]:
    """Decode runs of hex literals between the already validated wildcard tokens."""
    if "." not in text:
        return list(bytes.fromhex(text))
    decoded: list[int | None] = []
    for index, run in enumerate(text.split("..")):
        if index:
            decoded.append(None)
        decoded.extend(bytes.fromhex(run))
    return decoded


def _encode_pat_bytes(data: bytes | bytearray | tuple[int | None, ...] | list[int | None]) -> str:
    """Render one fixed-width field per byte, rejecting invalid catalog entries."""
    try:
        return "".join(map(_PAT_TEXT_BYTES.__getitem__, data))
    except KeyError as exc:
        raise ValueError(f"PAT byte outside 0..255: {exc.args[0]!r}") from exc


def _sanitize_component(text: str) -> str:
    return _SAFE_NAME_RE.sub("-", text).strip("-") or "pat"


def _sanitize_pat_comment(text: str) -> str:
    return " ".join(text.replace("\n", " ").replace("\r", " ").split())


def _cache_key_for_file(path: Path) -> str:
    """Key the selected input path and every pattern-construction owner.

    PAT spec callers canonicalize before parsing and keying; OMF generation
    retains its existing path/provenance contract.
    """
    stat = path.stat()
    # An editor may restore mtime on a same-size rewrite. Also bind the
    # inode and change stamp to cover both rewrites and atomic replacement.
    raw = (
        f"{path}:{stat.st_mtime_ns}:{stat.st_size}:{stat.st_dev}:{stat.st_ino}:"
        f"{stat.st_ctime_ns}:{_omf_pat_tool_cache_fingerprint()}"
    ).encode()
    return hashlib.sha1(raw).hexdigest()[:12]


@lru_cache(maxsize=1)
def _omf_pat_tool_cache_fingerprint() -> str:
    """Invalidate constructed specs when either pattern or literal logic changes.

    Missing implementation files cannot prove cache identity; propagate their
    filesystem error instead of treating all unknown implementations as equal.
    """
    tool_path = Path(__file__).resolve()
    fingerprints: list[str] = []
    for path in (tool_path, tool_path.with_name("pat_literal_filter.py"), tool_path.with_name("pickle_cache.py")):
        stat = path.stat()
        fingerprints.append(f"{path}:{stat.st_mtime_ns}:{stat.st_size}")
    return "|".join(fingerprints)
