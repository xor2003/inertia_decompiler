"""Unavailable required tools must remain failures with actionable setup hints."""

import pytest

import inertia.cli.recompile_check as recompile_check


@pytest.mark.parametrize("tool", ["kvikdos", "compiler"])
def test_missing_dos_toolchain_reports_installation_source(monkeypatch, tmp_path, tool):
    kvikdos = tmp_path / "kvikdos"
    if tool != "kvikdos":
        kvikdos.write_text("", encoding="utf-8")
    monkeypatch.setenv("INERTIA_KVIKDOS_PATH", str(kvikdos))
    monkeypatch.setenv("INERTIA_MSC51_ROOT", str(tmp_path / "absent-compiler"))
    monkeypatch.setattr(recompile_check.subprocess, "run",
                        lambda *_args, **_kwargs: pytest.fail("unavailable tools must not launch a process"))
    result = recompile_check._check_c_recompiles_msc51_8616("int f(void) { return 0; }", target="msc-dos")
    assert result.outcome is recompile_check.RecompileCheckOutcome.TOOLCHAIN_UNAVAILABLE
    assert not result.passed
    repository = "xor2003/kvikdos" if tool == "kvikdos" else "davidly/dos_compilers"
    setting = "INERTIA_KVIKDOS_PATH" if tool == "kvikdos" else "INERTIA_MSC51_ROOT"
    assert f"https://github.com/{repository}" in result.stderr
    assert setting in result.stderr
