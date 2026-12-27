# cython: language_level=3, infer_types=True
"""Shared MonkeyType paths and filters for the decompiler type ratchet.

Layer: CLI/fallback/reporting.
Responsibility: owns shared MonkeyType paths and repository code filters.
"""

from __future__ import annotations

from pathlib import Path
from types import CodeType

import cython
from monkeytype.config import default_code_filter

REPO_ROOT: Path = Path(__file__).resolve().parents[2]
MONKEYTYPE_CACHE_DIR: Path = REPO_ROOT / ".cache" / "monkeytype"
MONKEYTYPE_DB_PATH: Path = MONKEYTYPE_CACHE_DIR / "monkeytype.sqlite3"
MONKEYTYPE_STUBS_DIR: Path = MONKEYTYPE_CACHE_DIR / "stubs"

_TRACEABLE_PACKAGES: tuple[str, ...] = (
    "inertia.alias",
    "inertia.cli",
    "inertia.frontend.x86_16",
)
TRACEABLE_ROOTS: tuple[Path, ...] = (
    *(REPO_ROOT.joinpath(*package.split(".")) for package in _TRACEABLE_PACKAGES),
    REPO_ROOT / "angr_platforms" / "angr_platforms" / "X86_16",
    REPO_ROOT / "scripts",
)

TRACEABLE_FILES: tuple[Path, ...] = (
    REPO_ROOT / "decompile.py",
    REPO_ROOT / "monkeytype_config.py",
)

DEFAULT_MONKEYTYPE_TEST_TARGETS: tuple[str, ...] = (
    "tests/integration/test_x86_16_access_trait_arrays.py",
    "tests/integration/test_x86_16_access_trait_policy.py",
    "tests/integration/test_x86_16_access_trait_strides.py",
    "tests/postprocess/test_x86_16_decompiler_postprocess_utils.py",
    "tests/alias/test_x86_16_segmented_memory.py",
    "tests/validation/test_x86_16_tail_validation.py",
    "tests/lowering/test_x86_16_type_equivalence_classes.py",
)

DEFAULT_STUB_MODULE_PREFIXES: tuple[str, ...] = (
    *_TRACEABLE_PACKAGES,
    "decompile",
)


@cython.ccall
def ensure_monkeytype_dirs() -> None:
    """Create the MonkeyType cache and stub output directories."""
    MONKEYTYPE_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    MONKEYTYPE_STUBS_DIR.mkdir(parents=True, exist_ok=True)


def is_traceable_repo_path(path: Path) -> cython.bint:
    """Return whether a file path belongs to traceable decompiler code."""
    try:
        resolved = path.resolve()
    except FileNotFoundError:
        resolved = path
    if resolved in TRACEABLE_FILES:
        return True
    return any(root in resolved.parents for root in iter(TRACEABLE_ROOTS))


@cython.ccall
def monkeytype_code_filter(code: CodeType) -> cython.bint:
    """Return whether MonkeyType should trace a code object from this repo."""
    if not default_code_filter(code):
        return False
    filename = code.co_filename
    if not isinstance(filename, str) or not filename:
        return False
    return is_traceable_repo_path(Path(filename))


def _valid_module_name(module: str) -> bool:
    """Require a nonempty identifier at each level of a dotted Python name."""
    return all(part.isidentifier() for part in module.split("."))


def _module_matches(module: str, prefixes: tuple[str, ...]) -> bool:
    """Match dotted Python names without treating a single-file entry as a package."""
    if not _valid_module_name(module):
        return False
    for prefix in prefixes:
        if module == prefix or (prefix != "decompile" and module.startswith(prefix + ".")):
            return True
    return False


def parse_list_modules_output(text: str, prefixes: tuple[str, ...] = DEFAULT_STUB_MODULE_PREFIXES) -> tuple[str, ...]:
    """Return unique matching MonkeyType module names in lexical order."""
    names = {line.strip() for line in text.splitlines()}
    return tuple(sorted(name for name in names if _module_matches(name, prefixes)))


@cython.ccall
def stub_path_for_module(module_name: str) -> Path:
    """Return the local stub-cache path for a Python module name."""
    parts = module_name.split(".")
    if not _valid_module_name(module_name):
        raise ValueError(f"Invalid Python module name {module_name!r}")
    return MONKEYTYPE_STUBS_DIR.joinpath(*parts).with_suffix(".pyi")


@cython.ccall
def source_path_for_module(module_name: str) -> Path | None:
    """Return the repository source path for a traceable module name."""
    if not _module_matches(module_name, DEFAULT_STUB_MODULE_PREFIXES):
        return None
    source = REPO_ROOT.joinpath(*module_name.split("."))
    initializer = source / "__init__.py"
    if module_name != "decompile" and initializer.is_file():
        return initializer
    return source.with_suffix(".py")


def source_line_count(path: Path) -> cython.longlong:
    """Return the number of text lines in a source file."""
    with path.open("r", encoding="utf-8") as handle:
        return sum(1 for _ in iter(handle))
