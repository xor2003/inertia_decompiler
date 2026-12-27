"""Per-cohort build receipts and the -pipe portability probe.

Regression targets: serial module builds must retain independent build
metadata, tampered artifacts must trigger an honest rebuild, and the pipe flag
must be probed against the selected compiler rather than assumed.
"""

import hashlib
import json
import os
import shutil

import pytest

from inertia.native_bundle import verified_bundle_directory
from tools.dev.build_cython_vex import _compile_args, _pipe_supported, _verified_cache_hit_8616, build

pytestmark = pytest.mark.skipif(
    os.environ.get("SKIP_NATIVE_BUILD_TESTS") == "1",
    reason="native toolchain builds disabled",
)

_TINY = """# cython: language_level=3
def answer() -> int:
    return 42
"""


def _source(tmp_path, name: str):
    path = tmp_path / f"{name}.py"
    path.write_text(_TINY)
    return path


def _receipts(cache):
    return sorted(cache.glob("*/receipt.json"))


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_two_modules_retain_independent_receipts(tmp_path):
    cache = tmp_path / "cache"
    one = build(source=_source(tmp_path, "mod_one"), module="mod_one", cache=cache)
    two = build(source=_source(tmp_path, "mod_two"), module="mod_two", cache=cache)
    receipts = _receipts(cache)
    assert len(receipts) == 2
    names = set()
    for receipt_path in receipts:
        body = json.loads(receipt_path.read_text())
        artifact = cache / body["extension"]
        assert artifact.is_file()
        assert _digest(artifact) == body["extension_sha256"]
        assert body["receipt_schema"] == 1
        assert "pipe_supported" in body and "cython" in body
        names.add(artifact.name)
    assert names == {one.name, two.name}
    assert (cache / "active.json").is_file()


def test_verified_receipt_returns_early_without_cythonize(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    source = _source(tmp_path, "mod_hit")
    first = build(source=source, module="mod_hit", cache=cache)

    class TranslationRequested(Exception):
        """A cache miss reached the Cython compiler."""

    def _boom(*args, **kwargs):
        raise TranslationRequested

    monkeypatch.setattr("Cython.Build.cythonize", _boom)
    second = build(source=source, module="mod_hit", cache=cache)
    assert second == first

    monkeypatch.setenv("CFLAGS", os.environ.get("CFLAGS", "") + " -DINERTIA_CACHE_VARIANT=1")
    with pytest.raises(TranslationRequested):
        build(source=source, module="mod_hit", cache=cache)


def test_force_bypasses_verified_receipt(tmp_path):
    cache = tmp_path / "cache"
    source = _source(tmp_path, "mod_force")
    first = build(source=source, module="mod_force", cache=cache)
    receipt = _receipts(cache)[0]
    before = json.loads(receipt.read_text())["built_epoch_s"]
    # The installer prunes generated C after activation, even within one process.
    shutil.rmtree(receipt.parent / "cgen")
    second = build(source=source, module="mod_force", cache=cache, force=True)
    assert second == first
    assert json.loads(receipt.read_text())["built_epoch_s"] >= before


def test_tampered_artifact_rebuilds(tmp_path):
    cache = tmp_path / "cache"
    source = _source(tmp_path, "mod_tamper")
    artifact = build(source=source, module="mod_tamper", cache=cache)
    original = artifact.read_bytes()
    artifact.write_bytes(original + b"tampered")
    rebuilt = build(source=source, module="mod_tamper", cache=cache)
    assert rebuilt == artifact
    assert rebuilt.read_bytes() == original
    receipt = json.loads(_receipts(cache)[0].read_text())
    assert _digest(rebuilt) == receipt["extension_sha256"]


def test_legacy_cohort_without_receipt_rebuilds(tmp_path):
    cache = tmp_path / "cache"
    source = _source(tmp_path, "mod_legacy")
    artifact = build(source=source, module="mod_legacy", cache=cache)
    receipt_path = _receipts(cache)[0]
    receipt_path.unlink()
    # Interrupted Cython output can have a newer timestamp than its source.
    generated = next((receipt_path.parent / "cgen").rglob("mod_legacy.c"))
    generated.write_text("#if 1\n")
    again = build(source=source, module="mod_legacy", cache=cache)
    assert again == artifact
    assert receipt_path.is_file()
    body = json.loads(receipt_path.read_text())
    assert body["receipt_schema"] == 1
    assert body["source_sha256"]


def test_swapped_receipt_from_other_module_rejected(tmp_path, monkeypatch):
    """A receipt naming another module/cohort must never be a cache hit."""
    cache = tmp_path / "cache"
    source_a = _source(tmp_path, "mod_alpha")
    source_b = tmp_path / "mod_beta.py"
    source_b.write_text(_TINY.replace("42", "43"))
    build(source=source_a, module="mod_alpha", cache=cache)
    build(source=source_b, module="mod_beta", cache=cache)
    receipts = _receipts(cache)
    assert len(receipts) == 2
    bodies = [json.loads(r.read_text()) for r in receipts]
    receipts[0].write_text(json.dumps(bodies[1], indent=2) + "\n")
    receipts[1].write_text(json.dumps(bodies[0], indent=2) + "\n")

    class _Rebuilt(Exception):
        pass

    import Cython.Build

    monkeypatch.setattr(Cython.Build, "cythonize", lambda *a, **k: (_ for _ in ()).throw(_Rebuilt()))
    with pytest.raises(_Rebuilt):
        build(source=source_a, module="mod_alpha", cache=cache)


def test_escaping_extension_path_never_accepted_or_unlinked(tmp_path):
    """Receipt extension paths escaping the cohort are refused and untouched."""
    cache = tmp_path / "cache"
    source = _source(tmp_path, "mod_escape")
    artifact = build(source=source, module="mod_escape", cache=cache)
    receipt_path = _receipts(cache)[0]
    body = json.loads(receipt_path.read_text())
    # Rewrite the receipt to point at an artifact outside the cohort.
    foreign = tmp_path / "foreign.so"
    foreign.write_bytes(b"foreign-bytes")
    body["extension"] = "../foreign.so"
    body["extension_sha256"] = hashlib.sha256(b"foreign-bytes").hexdigest()
    receipt_path.write_text(json.dumps(body, indent=2) + "\n")

    from tools.dev.build_cython_vex import _drop_unverified_outputs_8616

    cohort = receipt_path.parent
    identity = {k: v for k, v in body.items() if k not in ("receipt_schema", "built_epoch_s", "extension", "extension_sha256")}
    hit, recorded = _verified_cache_hit_8616(
        receipt_path=receipt_path, source=source, cache=cache,
        cohort=cohort, identity=identity,
    )
    assert hit is None
    _drop_unverified_outputs_8616(cohort, recorded)
    assert foreign.is_file()  # escaping path must never be unlinked
    # Rebuild restores the honest artifact.
    rebuilt = build(source=source, module="mod_escape", cache=cache)
    assert rebuilt == artifact


def test_active_manifest_refreshed_on_hit(tmp_path):
    """A->B->A: the A cache hit must republish active.json for module A."""
    cache = tmp_path / "cache"
    source_a = _source(tmp_path, "mod_aaa")
    source_b = tmp_path / "mod_bbb.py"
    source_b.write_text(_TINY.replace("42", "43"))
    build(source=source_a, module="mod_aaa", cache=cache)
    cold_manifest = (cache / "active.json").read_bytes()
    build(source=source_b, module="mod_bbb", cache=cache)
    active = json.loads((cache / "active.json").read_text())
    assert active["module"] == "mod_bbb"
    hit = build(source=source_a, module="mod_aaa", cache=cache)
    active = json.loads((cache / "active.json").read_text())
    assert active["module"] == "mod_aaa"
    assert hit.name.startswith("mod_aaa")
    assert verified_bundle_directory(cache / "active.json", cache, source_a, "mod_aaa") == hit.parent
    assert (cache / "active.json").read_bytes() == cold_manifest


@pytest.mark.parametrize("contents", [b"[]", b"null", b"false", b"1", bytes([255])])
def test_invalid_receipt_cannot_activate_a_native_extension(tmp_path, contents: bytes) -> None:
    """Malformed receipts carry neither a usable build nor a safe removal path."""
    receipt = tmp_path / "receipt.json"
    receipt.write_bytes(contents)
    assert _verified_cache_hit_8616(
        receipt_path=receipt, source=tmp_path / "a.py", cache=tmp_path, cohort=tmp_path, identity={},
    ) == (None, None)


def test_boolean_receipt_schema_cannot_authorize_reuse(tmp_path) -> None:
    """JSON true must not be confused with a version-one build receipt."""
    artifact = tmp_path / "a.so"
    artifact.write_bytes(b"native")
    receipt = tmp_path / "receipt.json"
    receipt.write_text(json.dumps({
        "receipt_schema": True, "extension": artifact.name, "extension_sha256": _digest(artifact),
    }))
    hit, recorded = _verified_cache_hit_8616(
        receipt_path=receipt, source=tmp_path / "a.py", cache=tmp_path, cohort=tmp_path, identity={},
    )
    assert hit is None
    assert recorded == artifact


def test_pipe_probe_accepts_real_cc():
    assert _pipe_supported("cc") or _pipe_supported("gcc")


def test_pipe_probe_rejects_unsupported_and_missing():
    assert _pipe_supported("/bin/false") is False
    assert _pipe_supported(str(os.devnull) + "-nonexistent-cc") is False


def test_compile_args_preserve_base_and_append_pipe(monkeypatch):
    monkeypatch.setattr("tools.dev.build_cython_vex._pipe_supported", lambda c: True)
    args, ok = _compile_args("cc")
    assert ok and args[-1] == "-pipe" and args[:-1] == ["-O2", "-g0"]
    monkeypatch.setattr("tools.dev.build_cython_vex._pipe_supported", lambda c: False)
    args, ok = _compile_args("cc")
    assert not ok and args == ["-O2", "-g0"]
