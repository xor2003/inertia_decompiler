"""Repository-wide pytest component selection.

Layer: Test infrastructure.
Responsibility: attach reviewed component ownership before pytest selection;
refuse compiled modules that shadow test sources before collection starts.

Package ownership contract (canonical tools/dev package):
Layer: Tooling.
Owns development infrastructure, gates, and focused test support for repository tooling.
Do not perform decompiler pipeline semantics or CLI/reporting ownership here.
"""

from __future__ import annotations

import fnmatch
import json
import os
from collections.abc import Sequence
from importlib.machinery import EXTENSION_SUFFIXES
from pathlib import Path

import pytest

from tools.dev.component_catalog import derive_test_catalog, load_components

ROOT: Path = Path(__file__).resolve().parents[2]
CATALOG: Path = ROOT / "reference" / "test-components.json"
COMPONENTS: dict[str, str] = {component.name: component.description for component in load_components()}
OWNERSHIP_KEY: pytest.StashKey[dict[str, tuple[str, ...]]] = pytest.StashKey()
IMPORT_MISMATCH_OPT_OUT: str = "PY_IGNORE_IMPORTMISMATCH"


def load_component_catalog(path: Path) -> dict[str, tuple[str, ...]]:
    """Validate the explicit component-to-module catalog and reverse its index."""
    # Legacy catalogs remain supported for isolated plugin controls and callers.
    # The live repository consumes its authoritative split declarations.
    directory = path.parent / "components"
    document = derive_test_catalog(load_components(directory)) if directory.is_dir() else json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != set(COMPONENTS):
        raise ValueError("component catalog must list exactly the registered components")
    owners: dict[str, list[str]] = {}
    for component, paths in document.items():
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise ValueError(f"{component}: expected a list of relative module paths")
        if len(paths) != len(set(paths)):
            raise ValueError(f"{component}: duplicate module path")
        for module in paths:
            if not module.endswith(".py") or Path(module).is_absolute() or ".." in Path(module).parts:
                raise ValueError(f"{component}: invalid module path {module!r}")
            owners.setdefault(module, []).append(component)
    return {module: tuple(labels) for module, labels in owners.items()}


def compiled_test_twins(root: Path, patterns: Sequence[str]) -> tuple[Path, ...]:
    """Return compiled modules that shadow a collected test source under ``root``.

    Python imports a compiled module ahead of the source beside it, so pytest
    then rejects that test source with ``import file mismatch``. Compiled
    modules beside ordinary sources are the normal build layout and are not
    reported. Hidden directories hold caches and scratch copies, not tests.
    """
    twins: list[Path] = []
    for directory, subdirectories, files in os.walk(root):
        subdirectories[:] = sorted(
            name for name in subdirectories if not name.startswith(".") and name != "__pycache__"
        )
        for name in sorted(files):
            if not name.endswith(tuple(EXTENSION_SUFFIXES)):
                continue
            source = Path(directory, f"{name.split('.', 1)[0]}.py")
            if source.is_file() and any(fnmatch.fnmatchcase(source.name, pattern) for pattern in patterns):
                twins.append(source.with_name(name))
    return tuple(twins)


def test_source_roots(config: pytest.Config) -> tuple[Path, ...]:
    """Return the directories that may hold collected test sources.

    These are the configured test paths, the parents of explicitly requested
    paths and, for a request without arguments from a directory inside the
    repository other than its root, that invocation directory (pytest then
    collects below it while inheriting the repository configuration). The
    root directory stands in when nothing else is given. Order is first-seen.
    """
    root = Path(config.rootpath)
    roots = [root / entry for entry in config.getini("testpaths")]
    requested = tuple(config.option.file_or_dir)
    roots.extend(
        path if path.is_dir() else path.parent
        for path in (Path(argument).resolve() for argument in requested)
    )
    invocation = Path(config.invocation_params.dir)
    if not requested and invocation != root and invocation.is_relative_to(root):
        roots.append(invocation)
    if not roots:
        roots.append(root)
    return tuple(dict.fromkeys(roots))


def pytest_configure(config: pytest.Config) -> None:
    """Register component markers and load ownership once per pytest process."""
    for name, description in COMPONENTS.items():
        config.addinivalue_line("markers", f"{name}: {description}")
    try:
        config.stash[OWNERSHIP_KEY] = load_component_catalog(CATALOG)
    except (ValueError, OSError) as error:
        raise pytest.UsageError(f"Invalid test component catalog: {error}") from error
    twins = tuple(
        twin
        for root in test_source_roots(config)
        for twin in compiled_test_twins(root, tuple(config.getini("python_files")))
    )
    if twins and os.environ.get(IMPORT_MISMATCH_OPT_OUT) != "1":
        raise pytest.UsageError(
            "Compiled modules shadow test sources, so pytest cannot collect them "
            f"(remove the stale twin, or set {IMPORT_MISMATCH_OPT_OUT}=1 to run the compiled tests):\n"
            + "\n".join(str(twin) for twin in twins)
        )


@pytest.hookimpl(tryfirst=True)  # type: ignore[untyped-decorator]  # Pluggy preserves the typed hook.
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Label all items before -m filtering; reject unowned repository tests.

    Explicit component marks can classify a new module or specialize mixed
    tests. Catalog marks are additive. Existing skip/resource marks are kept.
    External and generated scratch tests are outside the repository inventory.
    """
    ownership = config.stash[OWNERSHIP_KEY]
    missing: set[str] = set()
    for item in items:
        path = Path(item.path).resolve()
        if not path.is_relative_to(ROOT):
            continue
        relative = path.relative_to(ROOT)
        if any(part.startswith((".", "pytest-of-")) for part in relative.parts):
            continue
        if relative.parts[0] == "vendor":
            continue
        for component in ownership.get(relative.as_posix(), ()):
            item.add_marker(component)
        if not any(mark.name in COMPONENTS for mark in item.iter_markers()):
            missing.add(relative.as_posix())
    if missing:
        raise pytest.UsageError(
            "Tests without component ownership (update the owning declaration in reference/components/ "
            "or add explicit component markers):\n" + "\n".join(sorted(missing))
        )
