"""Build and query compiler/library signatures as optional evidence.

Layer: Optional evidence/reporting.
Responsibility: provide optional compiler signature evidence without owning semantic recovery.
"""

from __future__ import annotations

import fcntl
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from inertia.cli.cache import (
    DECOMPILATION_CACHE_DIR,
    _cache_file_fingerprint,
    _cache_source_digest,
    _load_cache_json,
    _store_cache_json,
)
from tools.signatures.omf_pat import (
    CachedPatRegexSpec,
    LocalPatMatchResult,
    PatFixupKind,
    PatLinkerIdentityEvidence,
    PatLinkerIdentityVerdict,
    PatLinkerReference,
    PatModule,
    PatPublicName,
    PatSpecMetaStore,
    SlimPatMatchSpec,
    ensure_pat_from_omf_input,
    format_pat_module_line,
    load_pat_provenance_index,
    load_slim_pat_match_specs,
    match_pat_modules,
    normalized_pat_merge_name,
    parse_pat_file,
)
from tools.signatures.signature_matching_policy import (
    signature_match_scan_read_only,
    signature_matching_disabled,
)

_SIGNATURE_MATCH_CACHE_COMPONENTS = (
    Path(__file__).resolve(),
    Path(__file__).resolve().with_name("omf_pat.py"),
    Path(__file__).resolve().with_name("pat_literal_filter.py"),
    Path(__file__).resolve().with_name("pickle_cache.py"),
    Path(__file__).resolve().parents[2] / "inertia/frontend/x86_16/relative_control_edge.py",
    Path(__file__).resolve().parents[2] / "inertia/frontend/x86_16/arch_86_16.py",
)


@dataclass(frozen=True)
class SignatureCatalogBuildResult:
    """Summary of inputs imported into an optional signature catalog."""

    output_path: Path
    input_count: int
    imported_module_count: int
    unique_module_count: int
    duplicate_module_count: int
    source_paths: tuple[Path, ...]


def discover_signature_inputs(
    roots: list[Path] | tuple[Path, ...],
    *,
    recursive: bool = True,
) -> tuple[Path, ...]:
    """Return PAT/OBJ/LIB inputs selected for optional signature catalog import."""
    inputs: list[Path] = []
    seen: set[Path] = set()
    suffixes = {".pat", ".obj", ".lib"}
    for root in roots:
        root = root.resolve()
        if root.is_file():
            if root.suffix.lower() in suffixes and root not in seen:
                seen.add(root)
                inputs.append(root)
            continue
        if not root.is_dir():
            continue
        inputs.extend(_iter_dir_signature_inputs(root, suffixes, recursive, seen))
    return tuple(inputs)


def _iter_dir_signature_inputs(
    root: Path,
    suffixes: set[str],
    recursive: bool,
    seen: set[Path],
) -> list[Path]:
    """Collect signature inputs under one directory root."""
    inputs: list[Path] = []
    iterator = root.rglob("*") if recursive else root.glob("*")
    generated = {".inertia_pat_cache", ".signature_catalog_cache", ".zip_catalog_cache", "__pycache__"}
    for candidate in sorted(iterator):
        if not candidate.is_file():
            continue
        if candidate.suffix.lower() not in suffixes:
            continue
        if not generated.isdisjoint(candidate.relative_to(root).parts):
            continue
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        inputs.append(resolved)
    return inputs


def build_signature_catalog(
    roots: list[Path] | tuple[Path, ...],
    output_path: Path,
    *,
    recursive: bool = True,
    flair_root: Path | None = None,
    cache_dir: Path | None = None,
    library_only: bool = False,
) -> SignatureCatalogBuildResult:
    """Build a catalog, optionally requiring archive provenance for runtime use."""

    def _impl() -> SignatureCatalogBuildResult:
        discovered = discover_signature_inputs(roots, recursive=recursive)
        resolved_output = output_path.resolve()
        selected_inputs = tuple(path for path in discovered if path.resolve() != resolved_output)
        effective_cache_dir = cache_dir or (resolved_output.parent / ".signature_catalog_cache")
        effective_cache_dir.mkdir(parents=True, exist_ok=True)

        unique_modules: dict[tuple[object, ...], PatModule] = {}
        imported_module_count = 0
        duplicate_module_count = 0
        for input_path in selected_inputs:
            pat_path = ensure_pat_from_omf_input(input_path, effective_cache_dir, flair_root=flair_root)
            if pat_path is None:
                continue
            for module in parse_pat_file(pat_path):
                if library_only and not any(
                    Path(source.strip()).suffix.lower() == ".lib"
                    for source in module.source_path.split(" || ")
                ):
                    continue
                imported_module_count += 1
                key = (
                    module.pattern_bytes,
                    module.module_length,
                    _normalized_pat_name_key(module.public_names),
                    _normalized_pat_name_key(module.referenced_names),
                    module.tail_bytes,
                    module.linker_references,
                )
                if key in unique_modules:
                    duplicate_module_count += 1
                    unique_modules[key] = _merge_pat_module_provenance(unique_modules[key], module)
                    continue
                unique_modules[key] = module

        ordered_modules = sorted(
            unique_modules.values(),
            key=lambda module: (
                module.module_name.lower(),
                module.module_length,
                tuple((public.offset, public.name) for public in module.public_names),
                tuple((ref.offset, ref.name) for ref in module.referenced_names),
                tuple(-1 if byte is None else byte for byte in module.tail_bytes),
                _pat_linker_reference_sort_key(module.linker_references),
            ),
        )
        resolved_output.parent.mkdir(parents=True, exist_ok=True)
        resolved_output.write_text(
            "".join(f"{format_pat_module_line(module)}\n" for module in ordered_modules) + "---\n"
        )
        return SignatureCatalogBuildResult(
            output_path=resolved_output,
            input_count=len(selected_inputs),
            imported_module_count=imported_module_count,
            unique_module_count=len(ordered_modules),
            duplicate_module_count=duplicate_module_count,
            source_paths=selected_inputs,
        )

    return _impl()


def _merge_pat_module_provenance(existing: PatModule, incoming: PatModule) -> PatModule:
    source_paths = _merge_provenance_values(existing.source_path, incoming.source_path)
    compiler_names = _merge_provenance_values(existing.compiler_name, incoming.compiler_name)
    return PatModule(
        source_path=source_paths,
        compiler_name=compiler_names,
        module_name=existing.module_name,
        pattern_bytes=existing.pattern_bytes,
        module_length=existing.module_length,
        public_names=existing.public_names,
        referenced_names=existing.referenced_names,
        tail_bytes=existing.tail_bytes,
        linker_references=existing.linker_references,
    )


def _pat_linker_reference_sort_key(
    references: tuple[PatLinkerReference, ...],
) -> tuple[tuple[object, ...], ...]:
    """Order typed references deterministically for catalog emission."""
    return tuple(
        (
            ref.offset,
            ref.width_bytes,
            ref.kind.value,
            ref.target_public_identity,
            -1 if ref.explicit_target_displacement is None else ref.explicit_target_displacement,
            ref.source_library_sha256,
            ref.source_object_sha256,
            ref.source_segment_index,
            ref.source_segment_offset,
            ref.fixupp_record_offset,
            ref.raw_fixupp_subrecord,
        )
        for ref in references
    )


def _normalized_pat_name_key(names: tuple[PatPublicName, ...]) -> tuple[tuple[int, str], ...]:
    return tuple((entry.offset, normalized_pat_merge_name(entry.name)) for entry in names)


def _merge_provenance_values(left: str, right: str) -> str:
    values: list[str] = []
    for raw in (left, right):
        for value in (part.strip() for part in raw.split(" || ") if part.strip()):
            if value not in values:
                values.append(value)
    return " || ".join(values)


def match_signature_catalog(
    catalog_path: Path,
    binary_path: Path,
    project: object,
    *,
    backend: str | None = None,
    cache_dir: Path | None = None,
    compiler_names: tuple[str, ...] = (),
) -> LocalPatMatchResult:
    """Match an optional signature catalog against a loaded angr project image."""
    if signature_matching_disabled():
        return LocalPatMatchResult({}, {}, ())
    if not catalog_path.exists():
        return LocalPatMatchResult({}, {}, ())
    loaded_image = _load_project_image(project)
    if loaded_image is None:
        return LocalPatMatchResult({}, {}, ())
    image_bytes, min_addr = loaded_image
    architecture = registered_pat_architecture(project)
    effective_cache_dir = cache_dir or (DECOMPILATION_CACHE_DIR / "signature_catalog_specs")
    provenance_index = _filtered_provenance_index(catalog_path, effective_cache_dir, compiler_names)
    cache_key = _signature_catalog_match_cache_key(
        catalog_path=catalog_path,
        binary_path=binary_path,
        backend=backend,
        compiler_names=compiler_names,
        architecture=architecture,
        provenance_sources=tuple(sorted({
            path.strip() for sources, _, count in provenance_index for path in sources.split(" || ")
            if path.strip() and (count > 0 or Path(path.strip()).suffix.lower() in {".lib", ".obj"})
        })),
    )
    if cache_key is not None:
        cached = _load_cache_json("signature_catalog_match", cache_key)
        cached_result = _decode_signature_catalog_match(cached)
        if cached_result is not None:
            return cached_result

    if signature_match_scan_read_only():
        return LocalPatMatchResult({}, {}, ())
    specs, spec_meta_store = _load_filtered_catalog_specs(catalog_path, effective_cache_dir, compiler_names)
    if not specs:
        return LocalPatMatchResult({}, {}, ())
    pat_match = match_pat_modules(
        image_bytes,
        min_addr,
        specs,
        backend=backend,
        architecture=architecture,
        spec_meta_store=spec_meta_store,
    )
    source_formats = ("signature_catalog",) if pat_match.code_labels or pat_match.code_ranges else ()
    result = LocalPatMatchResult(
        pat_match.code_labels,
        pat_match.code_ranges,
        source_formats,
        pat_match.matched_compiler_names,
        pat_match.linker_evidence,
    )
    if cache_key is not None:
        _store_cache_json("signature_catalog_match", cache_key, _encode_signature_catalog_match(result))
    return result


def _load_project_image(project: object) -> tuple[bytes, int] | None:
    """Return (image_bytes, min_addr) for the project main object, or None."""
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
        image_bytes = bytes(memory.load(min_addr, size))
    except Exception:
        return None
    return image_bytes, min_addr


def _filtered_provenance_index(
    catalog_path: Path,
    cache_dir: Path,
    compiler_names: tuple[str, ...],
) -> tuple[tuple[str, str, int], ...]:
    """Light per-spec provenance index narrowed by the compiler-name filter."""
    # A miss also builds the regex and metadata files. Serialize only that
    # lookup for this catalog. Scanning different binaries remains parallel.
    with catalog_path.open("rb") as catalog:
        fcntl.flock(catalog.fileno(), fcntl.LOCK_EX)
        index = load_pat_provenance_index(catalog_path, cache_dir)
    normalized_filters = _normalized_compiler_filters(compiler_names)
    if not normalized_filters:
        return index
    filtered = tuple(
        entry for entry in index if _compiler_name_matches(entry[1], normalized_filters)
    )
    return filtered or index


def _normalized_compiler_filters(compiler_names: tuple[str, ...]) -> tuple[str, ...]:
    ignored_filters = {"ida flair", "flair", "unknown"}
    return tuple(
        name.strip().lower()
        for name in compiler_names
        if name and name.strip() and name.strip().lower() not in ignored_filters
    )


def _compiler_name_matches(compiler_name: str, normalized_filters: tuple[str, ...]) -> bool:
    candidate = compiler_name.strip().lower()
    return bool(candidate) and any(
        compiler_filter in candidate or candidate in compiler_filter
        for compiler_filter in normalized_filters
    )


def _load_filtered_catalog_specs(
    catalog_path: Path,
    cache_dir: Path | None,
    compiler_names: tuple[str, ...],
) -> tuple[tuple[CachedPatRegexSpec | SlimPatMatchSpec, ...], PatSpecMetaStore]:
    """Load the slim scan-time spec subset, narrowed by compiler-name filters."""
    # Pattern specs depend on the catalog and builder, not the executable.
    # Fresh per-case artifact directories must not force repeated parsing.
    effective_cache_dir = cache_dir or (DECOMPILATION_CACHE_DIR / "signature_catalog_specs")
    specs, spec_meta_store = load_slim_pat_match_specs(catalog_path, effective_cache_dir)
    if not specs:
        return specs, spec_meta_store
    filtered_specs = _filter_specs_by_compiler_names(specs, compiler_names)
    if filtered_specs:
        specs = filtered_specs
    return specs, spec_meta_store


def registered_pat_architecture(project: object) -> str | None:
    """Select identity decoding only for the registered 16-bit frontend arch."""
    from inertia.frontend.x86_16.arch_86_16 import Arch86_16

    # Dynamic third-party boundary: callers supply angr-compatible projects.
    architecture = getattr(project, "arch", None)
    return "x86_16" if isinstance(architecture, Arch86_16) else None


def _signature_catalog_match_cache_key(
    *,
    catalog_path: Path,
    binary_path: Path,
    backend: str | None,
    compiler_names: tuple[str, ...],
    architecture: str | None = None,
    provenance_sources: tuple[str, ...] = (),
) -> dict[str, object] | None:
    binary_fingerprint = _cache_file_fingerprint(binary_path)
    catalog_fingerprint = _cache_file_fingerprint(catalog_path)
    if binary_fingerprint is None or catalog_fingerprint is None:
        return None
    return {
        "schema": 3,
        "kind": "signature_catalog_match",
        "binary": binary_fingerprint,
        "catalog": catalog_fingerprint,
        "backend": (backend or "").strip().lower(),
        "compiler_names": tuple(compiler_names),
        "architecture": architecture,
        "provenance_sources": {
            source: _cache_file_fingerprint(Path(source)) for source in provenance_sources
        },
        "components": _cache_source_digest(_SIGNATURE_MATCH_CACHE_COMPONENTS),
    }


def _encode_signature_catalog_match(result: LocalPatMatchResult) -> dict[str, object]:
    return {
        "code_labels": {str(addr): name for addr, name in result.code_labels.items()},
        "code_ranges": {str(addr): [span[0], span[1]] for addr, span in result.code_ranges.items()},
        "source_formats": list(result.source_formats),
        "matched_compiler_names": list(result.matched_compiler_names),
        "linker_evidence": [_encode_pat_linker_evidence(item) for item in result.linker_evidence],
    }


def _encode_pat_linker_evidence(item: PatLinkerIdentityEvidence) -> dict[str, object]:
    """Serialize one linker identity record with its typed verdict."""
    return {
        "candidate_public_address": item.candidate_public_address,
        "field_address": item.field_address,
        "encoded_signed_displacement": item.encoded_signed_displacement,
        "anchor_public_address": item.anchor_public_address,
        "anchor_checked_range": (
            None if item.anchor_checked_range is None else list(item.anchor_checked_range)
        ),
        "verdict": item.verdict.value,
        "reference": {
            "offset": item.reference.offset,
            "width_bytes": item.reference.width_bytes,
            "kind": item.reference.kind.value,
            "target_public_identity": item.reference.target_public_identity,
            "explicit_target_displacement": item.reference.explicit_target_displacement,
            "source_library_sha256": item.reference.source_library_sha256,
            "source_object_sha256": item.reference.source_object_sha256,
            "source_segment_index": item.reference.source_segment_index,
            "source_segment_offset": item.reference.source_segment_offset,
            "fixupp_record_offset": item.reference.fixupp_record_offset,
            "raw_fixupp_subrecord": item.reference.raw_fixupp_subrecord.hex(),
        },
    }


def _decode_pat_linker_evidence(payload: object) -> tuple[PatLinkerIdentityEvidence, ...] | None:
    """Decode cached linker identity records; malformed data yields no proof."""
    if not isinstance(payload, (tuple, list)):
        return None
    decoded: list[PatLinkerIdentityEvidence] = []
    try:
        for item in payload:
            if not isinstance(item, dict):
                return None
            raw_reference = item["reference"]
            if not isinstance(raw_reference, dict):
                return None
            raw_range = item["anchor_checked_range"]
            if raw_range is not None and not (
                isinstance(raw_range, list)
                and len(raw_range) == 2
                and all(isinstance(value, int) for value in raw_range)
            ):
                return None
            decoded.append(
                PatLinkerIdentityEvidence(
                    candidate_public_address=int(cast(int, item["candidate_public_address"])),
                    reference=PatLinkerReference(
                        offset=int(cast(int, raw_reference["offset"])),
                        width_bytes=int(cast(int, raw_reference["width_bytes"])),
                        kind=PatFixupKind(cast(str, raw_reference["kind"])),
                        target_public_identity=cast(str, raw_reference["target_public_identity"]),
                        explicit_target_displacement=cast(
                            "int | None", raw_reference["explicit_target_displacement"]
                        ),
                        source_library_sha256=cast(str, raw_reference["source_library_sha256"]),
                        source_object_sha256=cast(str, raw_reference["source_object_sha256"]),
                        source_segment_index=int(cast(int, raw_reference["source_segment_index"])),
                        source_segment_offset=int(cast(int, raw_reference["source_segment_offset"])),
                        fixupp_record_offset=int(cast(int, raw_reference["fixupp_record_offset"])),
                        raw_fixupp_subrecord=bytes.fromhex(
                            cast(str, raw_reference["raw_fixupp_subrecord"])
                        ),
                    ),
                    field_address=int(cast(int, item["field_address"])),
                    encoded_signed_displacement=cast("int | None", item["encoded_signed_displacement"]),
                    anchor_public_address=cast("int | None", item["anchor_public_address"]),
                    anchor_checked_range=(
                        None if raw_range is None else (cast(int, raw_range[0]), cast(int, raw_range[1]))
                    ),
                    verdict=PatLinkerIdentityVerdict(cast(str, item["verdict"])),
                )
            )
    except (KeyError, TypeError, ValueError):
        return None
    return tuple(decoded)


def _decode_signature_catalog_match(payload: dict[str, object] | None) -> LocalPatMatchResult | None:
    if not isinstance(payload, dict):
        return None
    raw_labels = payload.get("code_labels")
    raw_ranges = payload.get("code_ranges")
    if not isinstance(raw_labels, dict) or not isinstance(raw_ranges, dict):
        return None
    decoded = _decode_match_label_range_maps(raw_labels, raw_ranges)
    if decoded is None:
        return None
    code_labels, code_ranges = decoded
    raw_formats = payload.get("source_formats", ())
    if not isinstance(raw_formats, (tuple, list)):
        return None
    raw_compilers = payload.get("matched_compiler_names", ())
    if not isinstance(raw_compilers, (tuple, list)):
        return None
    linker_evidence = _decode_pat_linker_evidence(payload.get("linker_evidence", ()))
    if linker_evidence is None:
        return None
    source_formats = tuple(value for value in raw_formats if isinstance(value, str))
    matched_compiler_names = tuple(value for value in raw_compilers if isinstance(value, str))
    return LocalPatMatchResult(
        code_labels, code_ranges, source_formats, matched_compiler_names, linker_evidence
    )


def _decode_match_label_range_maps(
    raw_labels: dict[object, object],
    raw_ranges: dict[object, object],
) -> tuple[dict[int, str], dict[int, tuple[int, int]]] | None:
    """Decode the label and range maps from a cached match payload."""
    code_labels: dict[int, str] = {}
    code_ranges: dict[int, tuple[int, int]] = {}
    try:
        for addr_text, name in raw_labels.items():
            if not isinstance(name, str):
                return None
            code_labels[int(cast(str, addr_text))] = name
        for addr_text, span in raw_ranges.items():
            if not (isinstance(span, list) and len(span) == 2 and all(isinstance(value, int) for value in span)):
                return None
            code_ranges[int(cast(str, addr_text))] = (span[0], span[1])
    except (TypeError, ValueError):
        return None
    return code_labels, code_ranges


def _filter_specs_by_compiler_names(
    specs: tuple[CachedPatRegexSpec | SlimPatMatchSpec, ...],
    compiler_names: tuple[str, ...],
) -> tuple[CachedPatRegexSpec | SlimPatMatchSpec, ...]:
    def _impl() -> tuple[CachedPatRegexSpec | SlimPatMatchSpec, ...]:
        normalized_filters = _normalized_compiler_filters(compiler_names)
        if not normalized_filters:
            return ()
        filtered: list[CachedPatRegexSpec | SlimPatMatchSpec] = []
        for spec in specs:
            if _compiler_name_matches(spec.compiler_name, normalized_filters):
                filtered.append(spec)
        return tuple(filtered)

    return _impl()
