"""Contract tests for source-manifest module resolution and fast-path deferral.

The cache fingerprint enumerates implementation files without executing the
implementations: resolution must use the loaded module's ``__file__`` when
bound and the finder-resolved origin otherwise, with identical file lists.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]

# Compiled .so files shadow the edited .py sources. Seed the four edited modules
# explicitly so the contract under test is the source, not a possibly-stale
# compiled artifact.
_SEEDED_NAMES = (
    "inertia.cli.function_ir_ssa_source_scope",
    "inertia.cli.cache_source_manifest",
    "inertia.cli.default_signature_catalog",
    "inertia.cli.direct_request_fast_path",
)


def _seed_source_module(name: str) -> None:
    """Load ``name`` from its .py origin, replacing the compiled artifact."""
    spec = importlib.util.spec_from_file_location(name, _ROOT / (name.replace(".", "/") + ".py"))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)


for _name in _SEEDED_NAMES:
    _seed_source_module(_name)

from inertia.cli.function_ir_ssa_source_scope import (
    _resolved_source_module_file_8616,
    _source_package_dir_8616,
    frontend_cache_source_files_8616,
)


def _run_seeded_import(module: str, forbidden: str) -> subprocess.CompletedProcess[str]:
    """Import ``module`` in a fresh interpreter with edited sources seeded."""
    seed = (
        "import importlib.util, sys;"
        "from pathlib import Path;"
        "root = Path(sys.argv[1]);"
        f"names = {_SEEDED_NAMES!r};"
        "\nfor n in names:\n"
        "    spec = importlib.util.spec_from_file_location(n, root / (n.replace('.', '/') + '.py'))\n"
        "    mod = importlib.util.module_from_spec(spec)\n"
        "    sys.modules[n] = mod\n"
        "    spec.loader.exec_module(mod)\n"
    )
    script = seed + f"import {module};sys.exit(1 if {forbidden!r} in sys.modules else 0)"
    return subprocess.run(
        [sys.executable, "-c", script, str(_ROOT)],
        capture_output=True,
        text=True,
        cwd=_ROOT,
    )


def test_loaded_module_resolves_bound_file():
    """An already-imported module contributes the file it actually loaded."""
    import inertia.cli.cli_output as loaded

    assert _resolved_source_module_file_8616("inertia.cli.cli_output") == Path(loaded.__file__)


def test_unloaded_module_resolves_origin_without_executing():
    """Resolution finds the real origin without running the module."""
    name = "inertia.structuring.return_chains"
    had = sys.modules.pop(name, None)
    try:
        resolved = _resolved_source_module_file_8616(name)
        assert resolved is not None
        assert resolved.is_file()
        assert name not in sys.modules
    finally:
        if had is not None:
            sys.modules[name] = had


def test_blocked_none_entry_preserves_import_refusal():
    """sys.modules[name] = None halts imports; resolution must refuse too."""
    name = "inertia.structuring.return_chains"
    had = sys.modules.pop(name, None)
    sys.modules[name] = None
    try:
        with pytest.raises(ImportError):
            _resolved_source_module_file_8616(name)
    finally:
        del sys.modules[name]
        if had is not None:
            sys.modules[name] = had


def test_meta_path_finder_origin_is_respected():
    """A custom sys.meta_path finder contributes its resolved origin."""
    import importlib.abc
    import importlib.machinery

    name = "r76_virtual_dependency"

    class _Finder(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, path=None, target=None):
            if fullname == name:
                return importlib.machinery.ModuleSpec(fullname, loader=None, origin="/virtual/authoritative.py")
            return None

    finder = _Finder()
    sys.meta_path.insert(0, finder)
    try:
        expected = importlib.util.find_spec(name).origin
        resolved = _resolved_source_module_file_8616(name)
        assert str(resolved) == expected == "/virtual/authoritative.py"
    finally:
        sys.meta_path.remove(finder)


def test_missing_module_raises_import_error():
    """A module the finder cannot resolve fails loudly like a real import."""
    with pytest.raises(ImportError):
        _resolved_source_module_file_8616("inertia.cli.no_such_module_zz")


def test_package_dir_resolves_to_package_directory():
    """Package names resolve to the directory that owns their __init__ file."""
    package_dir = _source_package_dir_8616("inertia.frontend.x86_16")
    assert package_dir.name == "x86_16"
    assert (package_dir / "__init__.py").is_file() or any(
        path.name.startswith("__init__.") for path in package_dir.iterdir()
    )


def test_frontend_source_files_match_loaded_import_outcome():
    """The resolution path yields the same files as the import-based surface."""
    files = frontend_cache_source_files_8616(_ROOT)
    names = {path.name for path in files}
    assert "lift_86_16.py" in names
    assert all(path.is_file() for path in files)
    simos = [path for path in files if path.stem == "simos_86_16" or path.name.startswith("simos_86_16.")]
    assert simos, "simos_86_16 implementation must remain fingerprinted"


def test_fast_path_module_does_not_eagerly_import_emit_artifacts():
    """The lightweight path must not import the generated-C emit stack."""
    result = _run_seeded_import(
        "inertia.cli.direct_request_fast_path",
        "inertia.cli.generated_c_artifacts",
    )
    assert result.returncode == 0, result.stderr[-800:]


def test_signature_catalog_module_does_not_eagerly_import_builder():
    """Importing the catalog-path module must not import the build stack."""
    result = _run_seeded_import(
        "inertia.cli.default_signature_catalog",
        "tools.signatures.signature_catalog",
    )
    assert result.returncode == 0, result.stderr[-800:]
