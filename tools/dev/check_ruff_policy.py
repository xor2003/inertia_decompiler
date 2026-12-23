"""Guard Make-driven Ruff edits of Cython sources.

Layer: Tooling.
Responsibility: refuse configurations that bypass the reviewed native fix list.
"""

from __future__ import annotations

import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path

_POLICY = Path("inertia/ruff.toml")
_CONFIG_NAMES = {"ruff.toml", ".ruff.toml", "pyproject.toml"}
_OVERRIDES = {"--config", "--isolated", "--fixable", "--extend-fixable", "--unsafe-fixes"}


def _require_readable_tree(error: OSError) -> None:
    """Propagate traversal failures instead of skipping unverified subtrees."""
    raise error


def _check_fix_list() -> None:
    """Keep the same two reviewed rules regardless of their order in TOML."""
    with _POLICY.open("rb") as stream:
        config = tomllib.load(stream)
    if config.get("extend") != "../pyproject.toml":
        raise ValueError(f"{_POLICY} must extend ../pyproject.toml")
    lint = config.get("lint")
    if not isinstance(lint, dict):
        raise ValueError(f"{_POLICY} requires a [lint] table")
    rules = lint.get("fixable")
    if not isinstance(rules, list) or len(rules) != 2 or "E401" not in rules or "UP034" not in rules:
        raise ValueError(f"{_POLICY} must restrict automatic edits to E401 and UP034")
    with Path("pyproject.toml").open("rb") as stream:
        shared = tomllib.load(stream)["tool"]["ruff"]
    for settings in (config, lint, shared, shared.get("lint", {})):
        if settings.get("extend-fixable"):
            raise ValueError("extend-fixable can expand the Cython fix list")


def _check_discovery() -> None:
    """Reject shadowing configuration before Ruff discovers a different policy."""
    for parent, _, files in _POLICY.parent.walk(on_error=_require_readable_tree):
        for name in _CONFIG_NAMES.intersection(files):
            path = parent / name
            if path != _POLICY:
                raise ValueError(f"{path} can shadow {_POLICY}")


def main(flags: Sequence[str]) -> int:
    """Check the flags and configuration before Ruff can modify files."""
    for flag in flags:
        option = flag.partition("=")[0]
        if option in _OVERRIDES:
            print(f"ruff-policy-check: forbidden Ruff override {option}", file=sys.stderr)
            return 1
    try:
        _check_fix_list()
        _check_discovery()
    except (OSError, ValueError, KeyError) as error:
        print(f"ruff-policy-check: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
