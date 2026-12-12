"""Ensure scoped ty checks preserve types from unselected project modules."""

import json
import subprocess
import sys
from pathlib import Path


def test_scoped_import_contracts(tmp_path: Path) -> None:
    """Each provider must reject only the invalid return in its consumer."""
    providers = {
        "inertia.cli.cache_io": "CacheIoAction",
        "inertia.semantics.callsite_summary": "CallsiteReturnShape8616",
        "inertia.ir.native_stack_anchor": "NativeStackAnchor8616",
    }
    consumers = []
    for module, symbol in providers.items():
        consumer = tmp_path / f"consumer_{symbol}.py"
        consumer.write_text(
            f"from {module} import {symbol}\n"
            f"def identity(value: {symbol}) -> {symbol}:\n    return value\n"
            f"def invalid() -> {symbol}:\n    return 1\n",
            encoding="utf-8",
        )
        consumers.append(consumer)
    result = subprocess.run(
        [sys.executable, "-m", "ty", "check", "--output-format", "sarif",
         "--error-on-warning", *consumers],
        cwd=Path(__file__).resolve().parents[3], capture_output=True, text=True,
        timeout=30, check=False,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    findings = json.loads(result.stdout)["runs"][0]["results"]
    actual = []
    for finding in findings:
        location = finding["locations"][0]["physicalLocation"]
        actual.append((location["artifactLocation"]["uri"], location["region"]["startLine"], finding["ruleId"]))
    assert sorted(actual) == sorted((path.as_uri(), 5, "invalid-explicit-return") for path in consumers)
