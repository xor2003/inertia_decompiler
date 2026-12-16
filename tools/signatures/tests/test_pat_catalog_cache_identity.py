"""Catalog pattern caches follow catalog identity, not binary artifact paths."""
import fcntl
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

import tools.signatures.omf_pat as omf_pat
import tools.signatures.pat_literal_filter as pat_literal_filter
import tools.signatures.pickle_cache as pickle_cache
import tools.signatures.signature_catalog as signature_catalog


def test_catalog_match_identity_covers_existing_parser_and_literal_owners():
    """Matching cache invalidation must retain both relocated dependencies."""
    components = signature_catalog._SIGNATURE_MATCH_CACHE_COMPONENTS
    assert components == (
        Path(signature_catalog.__file__).resolve(),
        Path(omf_pat.__file__).resolve(),
        Path(pat_literal_filter.__file__).resolve(),
        Path(pickle_cache.__file__).resolve(),
        Path(signature_catalog.__file__).resolve().parents[2] / "inertia/frontend/x86_16/relative_control_edge.py",
        Path(signature_catalog.__file__).resolve().parents[2] / "inertia/frontend/x86_16/arch_86_16.py",
    )
    assert all(path.is_file() for path in components)


def test_pattern_cache_key_canonicalizes_relative_catalog_path(tmp_path, monkeypatch):
    catalog = tmp_path / "catalog.pat"
    catalog.write_text("90" * 32 + " 00 0000 0001 :0000 function\n---\n")
    monkeypatch.chdir(tmp_path)
    cache_dir = tmp_path / "specs"
    first = omf_pat.load_cached_pat_regex_specs(Path("catalog.pat"), cache_dir)
    second = omf_pat.load_cached_pat_regex_specs(catalog, cache_dir)
    assert first == second
    assert first[0].source_path == str(catalog)
    assert len(tuple(cache_dir.glob("*.patrx.pickle"))) == 1


def test_catalog_specs_reused_across_binary_artifact_directories(tmp_path, monkeypatch):
    catalog = tmp_path / "catalog.pat"
    catalog.write_text("---\n")
    seen = []

    def load_specs(path, cache_dir):
        assert path == catalog
        seen.append(cache_dir)
        return (), omf_pat.PatSpecMetaStore(tmp_path / "absent.bin", (0,))

    monkeypatch.setattr(signature_catalog, "load_slim_pat_match_specs", load_specs)
    monkeypatch.setattr(signature_catalog, "_load_cache_json", lambda *_args: None)
    project = SimpleNamespace(loader=SimpleNamespace(
        main_object=SimpleNamespace(min_addr=0, max_addr=3),
        memory=SimpleNamespace(load=lambda *_args: b"\x90" * 4),
    ))
    for name in ("first", "second"):
        directory = tmp_path / name
        directory.mkdir()
        binary = directory / "program.exe"
        binary.write_bytes(b"\x90" * 4)
        signature_catalog.match_signature_catalog(catalog, binary, project)
    assert len(seen) == 2
    assert seen[0] == seen[1]
    explicit = tmp_path / "explicit"
    signature_catalog.match_signature_catalog(catalog, binary, project, cache_dir=explicit)
    assert seen[-1] == explicit


@pytest.mark.parametrize("dependency", ["pat_literal_filter.py", "pickle_cache.py"])
def test_pattern_cache_identity_includes_literal_implementation(tmp_path, monkeypatch, dependency):
    tool = tmp_path / "omf_pat.py"
    helper = tmp_path / dependency
    tool.write_text("# pattern implementation\n")
    (tmp_path / "pat_literal_filter.py").write_text("# literal implementation\n")
    (tmp_path / "pickle_cache.py").write_text("# cache decoder implementation\n")
    helper.write_text("# original literal implementation\n")
    monkeypatch.setattr(omf_pat, "__file__", str(tool))
    omf_pat._omf_pat_tool_cache_fingerprint.cache_clear()
    try:
        before = omf_pat._omf_pat_tool_cache_fingerprint()
        helper.write_text("# changed literal implementation with distinct size\n")
        omf_pat._omf_pat_tool_cache_fingerprint.cache_clear()
        assert omf_pat._omf_pat_tool_cache_fingerprint() != before
        helper.unlink()
        omf_pat._omf_pat_tool_cache_fingerprint.cache_clear()
        with pytest.raises(FileNotFoundError):
            omf_pat._omf_pat_tool_cache_fingerprint()
    finally:
        omf_pat._omf_pat_tool_cache_fingerprint.cache_clear()

def test_concurrent_catalog_scans_build_one_provenance_index(tmp_path, monkeypatch):
    """Concurrent cold matches must never publish competing pattern indexes."""
    catalog = tmp_path / "runtime.pat"
    catalog.write_text("90" * 32 + " 00 0000 0001 :0000 function\n---\n")
    specs = tmp_path / "specs"
    started = Event()
    second_attempt = Event()
    original_lock = fcntl.flock
    original_write = omf_pat._write_slim_spec_artifacts
    builds = []

    def observe_lock(fd, operation):
        if started.is_set():
            second_attempt.set()
        return original_lock(fd, operation)

    def publish(*args, **kwargs):
        builds.append(1)
        started.set()
        assert second_attempt.wait(3), "concurrent match did not join the catalog lock"
        return original_write(*args, **kwargs)

    monkeypatch.setattr(fcntl, "flock", observe_lock)
    monkeypatch.setattr(omf_pat, "_write_slim_spec_artifacts", publish)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(signature_catalog._filtered_provenance_index, catalog, specs, ())
        assert started.wait(3)
        second = pool.submit(signature_catalog._filtered_provenance_index, catalog, specs, ())
        assert first.result() == second.result()
        assert len(first.result()) == 1
    assert len(builds) == 1


def test_pattern_readers_recheck_same_size_edits_in_process_and_on_disk(tmp_path):
    catalog = tmp_path / "catalog.pat"
    text = "90" * 32 + " 00 0000 0001 :0000 first ; mod=first | src=/rt.lib\n---\n"
    catalog.write_text(text)
    cache_dir = tmp_path / "specs"

    def read():
        (provenance,) = omf_pat.load_pat_provenance_index(catalog, cache_dir)
        (slim,), store = omf_pat.load_slim_pat_match_specs(catalog, cache_dir)
        assert store.record(slim.meta_index)[1] == ()
        (full,) = omf_pat.load_cached_pat_regex_specs(catalog, cache_dir)
        return provenance[0], slim.module_name, full.module_name

    old = catalog.stat()
    assert read() == ("/rt.lib", "first", "first")
    catalog.write_text(text.replace("first", "other").replace("/rt.lib", "/nt.lib"))
    os.utime(catalog, ns=(old.st_atime_ns, old.st_mtime_ns))
    assert catalog.stat().st_size == old.st_size
    assert read() == ("/nt.lib", "other", "other")
    omf_pat.load_cached_pat_regex_specs.cache_clear()
    omf_pat.load_slim_pat_match_specs.cache_clear()
    omf_pat.load_pat_provenance_index.cache_clear()
    assert read() == ("/nt.lib", "other", "other")


@pytest.mark.parametrize("pattern", [
    (), (None,), (None, None), (None, 0, 255, None, None, 171, None),
    tuple(range(256)), (None, *range(256), None),
])
def test_pat_text_roundtrip_preserves_each_literal_and_wildcard(pattern):
    expected = "".join(".." if item is None else f"{item:02X}" for item in pattern)
    assert omf_pat._encode_pat_bytes(pattern) == expected
    assert tuple(omf_pat._decode_pat_bytes(expected.lower())) == pattern


@pytest.mark.parametrize("invalid", [-1, 256])
def test_catalog_writer_rejects_non_byte_patterns(invalid):
    with pytest.raises(ValueError):
        omf_pat._encode_pat_bytes((None, invalid))
