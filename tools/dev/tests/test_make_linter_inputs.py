"""Keep shared Make linter scopes as paths, never pytest node selectors."""

import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SEGMENT_OWNER = "inertia/ir/native_segment_live_out.py"


@pytest.mark.parametrize("target", ["ruff", "ty"])
def test_make_linter_receives_paths_and_segment_owner(target: str) -> None:
    command = subprocess.run(
        ["make", "--no-print-directory", "-n", target, "Q=", f"PYTHON={sys.executable}"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False, timeout=30,
    )
    assert command.returncode == 0, command.stderr
    arguments = shlex.split(command.stdout)
    assert SEGMENT_OWNER in arguments
    assert not [argument for argument in arguments if "::" in argument]


def test_unused_file_scan_includes_canonical_namespace() -> None:
    """Moved project owners remain inside the routine dead-file scan roots."""
    command = subprocess.run(
        ["make", "--no-print-directory", "-n", "unused-python-files", "Q=", "BASTA=basta"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=False, timeout=30,
    )
    assert command.returncode == 0, command.stderr
    arguments = shlex.split(command.stdout.replace("\\\n", " "))
    assert {"inertia", "tools"} <= set(arguments)


def _ruff_codes(source: str) -> set[str]:
    result = subprocess.run(
        [sys.executable, "-m", "ruff", "check", "--no-fix", "--output-format=json",
         "--config", str(REPO_ROOT / "pyproject.toml"),
         "--stdin-filename", "inertia/cli/policy_probe.py", "-"],
        input=source, cwd=REPO_ROOT, capture_output=True, text=True,
        check=False, timeout=30,
    )
    assert result.returncode in (0, 1), result.stderr
    return {finding["code"] for finding in json.loads(result.stdout)}


@pytest.mark.parametrize(
    ("source", "required"),
    [
        ("value = undefined_name\n", {"F821", "D100"}),
        ("def calculate(value):\n    return value\n", {"ANN001", "ANN201", "D103"}),
        ("def calculate(values: list[int] = []) -> int:\n    return len(values)\n", {"B006"}),
        ('def calculate() -> int:\n    """ """\n    return 0\n', {"D419"}),
        ("def calculate(value: int) -> int:\n" + "".join(
            f"    if value == {number}:\n        return {number}\n" for number in range(12)
        ) + "    return -1\n", {"C901"}),
        ("def calculate(value: int) -> bool:\n"
         "    if value == 2 or value == 3 or value == 4 or value == 5 or value == 6 or value == 7:\n"
         "        return True\n    return False\n", {"PLR0916"}),
    ],
)
def test_ruff_preserves_safety_and_maintainability_checks(source: str, required: set[str]) -> None:
    assert required <= _ruff_codes(source)


def test_ruff_allows_readable_literals_and_explicit_control_flow() -> None:
    source = '''"""Layer: Tooling. Responsibility: demonstrate readable control flow"""


def classify(width: int, values: list[int]) -> list[int]:
    """Collect values matching a register width without requiring section boilerplate"""
    if width == 16:
        target = 32
    else:
        target = 8
    output = []
    for value in values:
        output.append(value + target)
    return output
'''
    assert not _ruff_codes(source)


@pytest.mark.parametrize("extra", [(), ("--unsafe-fixes",)])
def test_ruff_preserves_cython_imports_and_aliases(extra: tuple[str, ...]) -> None:
    """Constrain automatic edits while retaining review diagnostics in the native tree."""
    source = '''"""Cython lint policy fixture."""
import typing
import cython
import os, sys

Counts = typing.TypeAliasType("Counts", list[int])
RESULT = iter((os.name or ())), sys.version
'''
    expected = source.replace("import os, sys", "import os\nimport sys").replace(
        "iter((os.name or ()))", "iter(os.name or ())"
    )
    result = subprocess.run(
        [sys.executable, "-m", "ruff", "check", "--fix", *extra,
         "--stdin-filename", "inertia/cli/policy_probe.py", "-"],
        input=source, cwd=REPO_ROOT, capture_output=True, text=True, check=False, timeout=30,
    )
    assert result.stdout == expected, result.stderr
    assert result.returncode == 1
    assert {"F401", "I001", "UP040"} <= _ruff_codes(result.stdout)


@pytest.mark.parametrize(
    ("target", "policy", "override"),
    [
        ("lint-iteration", None, ""),
        ("ruff-files-fix", '[lint]\nfixable = ["ALL"]', ""),
        ("ruff-fix", '[lint]\nfixable = ["E401", "UP034"]\nextend-fixable = ["F401"]', ""),
        ("ruff-all-fix", "valid", "--config pyproject.toml"),
        ("lint-iteration", "valid", "--fixable=F401"),
        ("lint-iteration", "nested", ""),
        ("linters-hard", None, ""),
        ("ruff-policy-check", "malformed = [", ""),
        ("ruff-policy-check", "valid", ""),
        ("ruff-files-fix", "valid", ""),
    ],
)
def test_make_guards_native_sources_before_ruff_writes(
    tmp_path: Path, target: str, policy: str | None, override: str,
) -> None:
    """A failed preflight must preserve the original bytes even when Ruff could fix them."""
    for name in ("Makefile", "pyproject.toml"):
        shutil.copyfile(REPO_ROOT / name, tmp_path / name)
    for name in ("tools/compiler_toolchain/coverage.mk", "reference/components.mk"):
        include = tmp_path / name
        include.parent.mkdir(parents=True)
        include.touch()
    (tmp_path / "tools/dev").symlink_to(REPO_ROOT / "tools/dev", target_is_directory=True)
    sample = tmp_path / "inertia/cli/demo.py"
    sample.parent.mkdir(parents=True)
    original = b'"""Fixture."""\nimport os, sys\n'
    sample.write_bytes(original)
    config = tmp_path / "inertia/ruff.toml"
    if policy in {"valid", "nested"}:
        shutil.copyfile(REPO_ROOT / "inertia/ruff.toml", config)
    elif policy is not None:
        config.write_text(policy)
    if policy == "nested":
        sample.with_name(".ruff.toml").write_text('[lint]\nfixable = ["ALL"]')
    relative = sample.relative_to(tmp_path)
    result = subprocess.run(
        ["make", "--no-print-directory", target, f"PYTHON={sys.executable}", f"FILES={relative}",
         f"QA_RUFF_TARGETS={relative}", f"PY_FILES_ALL={relative}", f"RUFF_OUTPUT_FLAGS=--output-format=json {override}"],
        cwd=tmp_path, capture_output=True, text=True, check=False, timeout=30,
    )
    if policy == "valid" and not override:
        if target == "ruff-policy-check":
            assert result.returncode == 0, result.stderr
        else:
            assert b"import os\nimport sys" in sample.read_bytes()
            assert result.returncode != 0
            assert "F401" in {finding["code"] for finding in json.loads(result.stdout)}
        return
    assert sample.read_bytes() == original
    assert result.returncode != 0
    assert "ruff-policy-check:" in result.stderr
