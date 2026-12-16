"""Keep shared Make linter scopes as paths, never pytest node selectors."""

import json
import shlex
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
