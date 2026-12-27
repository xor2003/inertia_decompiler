from __future__ import annotations

from pathlib import Path

import pytest

import inertia.cli.monkeytype_tools as monkeytype_tools


@pytest.mark.parametrize("name", [
    "decompile", "inertia.cli.runtime_support", "inertia.alias.alias_model",
    "inertia.frontend.x86_16.public_api",
])
def test_monkeytype_code_filter_accepts_repo_python_sources(name: str) -> None:
    """Source lookup and filtering must agree in an arbitrary checkout."""
    source = monkeytype_tools.REPO_ROOT.joinpath(*name.split(".")).with_suffix(".py")
    assert source.is_file()
    assert monkeytype_tools.is_traceable_repo_path(source)
    assert monkeytype_tools.source_path_for_module(name) == source


def test_traceable_package_points_to_its_initializer() -> None:
    source = monkeytype_tools.source_path_for_module("inertia.cli")
    assert source == monkeytype_tools.REPO_ROOT / "inertia" / "cli" / "__init__.py"
    assert source.is_file()


def test_monkeytype_code_filter_rejects_external_sources(tmp_path: Path) -> None:
    root = monkeytype_tools.REPO_ROOT
    assert not monkeytype_tools.is_traceable_repo_path(root / ".venv/lib/site-packages/monkeytype/cli.py")
    assert not monkeytype_tools.is_traceable_repo_path(root / "inertia.cli/runtime_support.py")
    assert not monkeytype_tools.is_traceable_repo_path(tmp_path / "inertia/alias/alias_model.py")


@pytest.mark.parametrize("name", ["inertia_extra.cli", "inertia.cli.", "inertia.cli../abs", "decompile.tests"])
def test_unsupported_names_do_not_resolve_to_sources(name: str) -> None:
    assert monkeytype_tools.source_path_for_module(name) is None
    assert monkeytype_tools.parse_list_modules_output(name) == ()


def test_monkeytype_code_filter_uses_code_filename(monkeypatch):
    monkeypatch.setattr(monkeytype_tools, "default_code_filter", lambda code: True)

    repo_code = compile("value = 1", str(monkeytype_tools.REPO_ROOT / "inertia" / "cli" / "runtime_support.py"), "exec")
    external_code = compile("value = 1", "/tmp/random_script.py", "exec")

    assert monkeytype_tools.monkeytype_code_filter(repo_code)
    assert not monkeytype_tools.monkeytype_code_filter(external_code)


def test_parse_list_modules_output_filters_and_sorts_modules():
    output = "\n".join(
        [
            "pytest",
            "inertia.cli.runtime_support",
            "inertia.alias.alias_model",
            "decompile",
            "inertia.cli.runtime_support",
            "other.module",
        ]
    )
    assert monkeytype_tools.parse_list_modules_output(output) == (
        "decompile",
        "inertia.alias.alias_model",
        "inertia.cli.runtime_support",
    )


def test_stub_path_for_module_uses_monkeytype_stub_cache():
    stub_path = monkeytype_tools.stub_path_for_module("inertia.cli.runtime_support")
    assert stub_path == monkeytype_tools.MONKEYTYPE_STUBS_DIR / "inertia" / "cli" / "runtime_support.pyi"


def test_default_monkeytype_targets_cover_phase7_tests():
    targets = monkeytype_tools.DEFAULT_MONKEYTYPE_TEST_TARGETS
    assert all((monkeytype_tools.REPO_ROOT / path).is_file() for path in targets)
    assert "tests/integration/test_x86_16_access_trait_policy.py" in targets
    assert "tests/integration/test_x86_16_access_trait_arrays.py" in targets
    assert "tests/alias/test_x86_16_segmented_memory.py" in targets
    assert "tests/validation/test_x86_16_tail_validation.py" in targets


@pytest.mark.parametrize("module", ["inertia.cli.", "inertia.cli../abs"])
def test_stub_cache_refuses_malformed_module_names(module: str) -> None:
    with pytest.raises(ValueError):
        monkeytype_tools.stub_path_for_module(module)
