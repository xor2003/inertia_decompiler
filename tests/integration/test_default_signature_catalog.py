from __future__ import annotations

import fcntl
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import inertia.cli.default_signature_catalog as default_signature_catalog
from tools.signatures import omf_pat, signature_catalog


def test_default_signature_catalog_reuses_existing_catalog_without_rescan(monkeypatch, tmp_path):
    default_signature_catalog.default_signature_catalog_path.cache_clear()
    repo_root = tmp_path / "repo"
    catalog_root = repo_root / "signature_catalogs"
    catalog_root.mkdir(parents=True)
    (catalog_root / "base.pat").write_text("---\n")

    build_calls: list[tuple[Path, ...]] = []

    def _fake_build_signature_catalog(roots, output_path, *, recursive, cache_dir, library_only):
        assert library_only
        build_calls.append(tuple(Path(root) for root in roots))
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text("---\n")

    monkeypatch.setattr(signature_catalog, "build_signature_catalog", _fake_build_signature_catalog)

    first = default_signature_catalog.default_signature_catalog_path(repo_root)
    second = default_signature_catalog.default_signature_catalog_path(repo_root)
    (catalog_root / "user_added.pat").write_text("---\n")
    third = default_signature_catalog.default_signature_catalog_path(repo_root)

    assert first is not None
    assert second == first
    assert third == first
    assert len(build_calls) == 1

def _runtime_catalog_input(repo: Path, name: str = "first") -> Path:
    """Create one library-backed catalog entry and preserve exact binary identity."""
    path = repo / "signature_catalogs/runtime.pat"
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"558BECC3{'90' * 28} 00 0000 0020 :0000 {name} ; mod={name} | src=/rt.lib\n---\n")
    return path


def _fresh_request(repo: Path) -> Path:
    """Simulate a new CLI process without discarding any on-disk cache entries."""
    lookup = default_signature_catalog.default_signature_catalog_path
    lookup.cache_clear()
    result = lookup(repo)
    assert result is not None
    return result


def test_catalog_uses_real_inputs_and_ignores_generated_zip_mirrors(tmp_path):
    original = _runtime_catalog_input(tmp_path)
    root = original.parent
    mirror = root / ".zip_catalog_cache" / "key" / "runtime.pat"
    mirror.parent.mkdir(parents=True)
    mirror.write_bytes(original.read_bytes())
    assert signature_catalog.discover_signature_inputs((root,)) == (original,)
    assert signature_catalog.discover_signature_inputs((mirror,)) == (mirror,)
    assert signature_catalog.discover_signature_inputs((mirror.parent,)) == (mirror,)


def test_changed_catalog_input_invalidates_warm_cache_with_same_size_and_mtime(tmp_path):
    source = _runtime_catalog_input(tmp_path)
    output = _fresh_request(tmp_path)
    assert ":0000 first " in output.read_text()
    before = source.stat()
    _runtime_catalog_input(tmp_path, "other")
    os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert source.stat().st_size == before.st_size
    assert _fresh_request(tmp_path) == output
    assert ":0000 other " in output.read_text()


def test_identical_rebuild_keeps_pattern_cache_identity(tmp_path, monkeypatch):
    _runtime_catalog_input(tmp_path)
    output = _fresh_request(tmp_path)
    before = output.stat()
    monkeypatch.setenv("INERTIA_REBUILD_SIGNATURE_CATALOG", "1")
    assert _fresh_request(tmp_path) == output
    assert output.stat().st_ino == before.st_ino
    assert output.stat().st_mtime_ns == before.st_mtime_ns


def test_incomplete_rebuild_never_replaces_published_catalog(tmp_path, monkeypatch, caplog):
    _runtime_catalog_input(tmp_path)
    output = _fresh_request(tmp_path)
    previous = output.read_bytes()

    def fail(_roots, output_path, **_kwargs):
        output_path.write_bytes(b"partial")
        raise OSError("incomplete PAT output")

    monkeypatch.setattr(signature_catalog, "build_signature_catalog", fail)
    monkeypatch.setenv("INERTIA_REBUILD_SIGNATURE_CATALOG", "1")
    lookup = default_signature_catalog.default_signature_catalog_path
    lookup.cache_clear()
    assert lookup(tmp_path) is None
    assert output.read_bytes() == previous
    assert "incomplete PAT output" in caplog.text


def test_concurrent_catalog_misses_build_once(tmp_path, monkeypatch):
    """Both callers enter on a cold cache, and only one builder may publish."""
    _runtime_catalog_input(tmp_path)
    lookup = default_signature_catalog.default_signature_catalog_path
    lookup.cache_clear()
    original = signature_catalog.build_signature_catalog
    real_lock = fcntl.flock
    attempts = []
    builds = []
    both_waiting = Event()

    def record_lock(fd, mode):
        if mode == fcntl.LOCK_EX:
            attempts.append(fd)
            if len(attempts) == 2:
                both_waiting.set()
        return real_lock(fd, mode)

    def build(*args, **kwargs):
        builds.append(args[1])
        assert both_waiting.wait(3), "second cold caller did not enter the build lock"
        return original(*args, **kwargs)

    monkeypatch.setattr(fcntl, "flock", record_lock)
    monkeypatch.setattr(signature_catalog, "build_signature_catalog", build)
    with ThreadPoolExecutor(max_workers=2) as pool:
        outputs = list(pool.map(lookup, (tmp_path, tmp_path)))
    assert len(attempts) == 2
    assert len(builds) == 1
    assert outputs[0] is not None and outputs[0] == outputs[1]
    assert ":0000 first " in outputs[0].read_text()


def test_replaced_catalog_refreshes_loaded_specs(tmp_path):
    """A warm process must never attach the old pattern after refreshing a catalog."""
    source = _runtime_catalog_input(tmp_path)
    output = _fresh_request(tmp_path)
    cache = tmp_path / "specs"

    def names():
        ((library, _, _),) = omf_pat.load_pat_provenance_index(output, cache)
        (slim,), _store = omf_pat.load_slim_pat_match_specs(output, cache)
        (full,) = omf_pat.load_cached_pat_regex_specs(output, cache)
        return library, slim.module_name, full.module_name

    assert names() == ("/rt.lib", "first", "first")
    source.write_text(source.read_text().replace("first", "other").replace("/rt.lib", "/nt.lib"))
    assert _fresh_request(tmp_path) == output
    assert ":0000 other " in output.read_text()
    assert names() == ("/nt.lib", "other", "other")
