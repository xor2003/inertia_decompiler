"""Direct-address failure output must read the binary at its original address."""

from types import SimpleNamespace
from unittest.mock import create_autospec

import pytest

from inertia.cli import cli_core


@pytest.mark.parametrize("local", [0x1000, 0x12540])
def test_direct_failure_uses_original_image_coordinates(monkeypatch, local):
    original = 0x12540
    image = object()
    calls = []
    result = SimpleNamespace(status="validation_failed", payload="failed", tail_validation=None,
                             block_count=1, byte_count=8)
    run = cli_core._DirectAddrCliRun8616(
        context=create_autospec(cli_core._DirectAddrCliContext8616, instance=True), args=SimpleNamespace(binary="demo.exe"), project=image,
        direct_project=image if original == local else object(), direct_display_addr=original,
        func=SimpleNamespace(addr=local, name="demo"), direct_result=result,
    )

    def window(project, addr):
        calls.append(("window", project, addr))
        return addr, addr + 8

    def diagnostic(_tail, **kwargs):
        calls.append(("diagnostic", kwargs["function_addr"]))
        return ()

    monkeypatch.setattr(cli_core, "_emit_tail_validation_for_function_run_or_uncollected", lambda *a, **k: None)
    monkeypatch.setattr(cli_core, "_infer_linear_disassembly_window", window)
    monkeypatch.setattr(cli_core, "_format_asm_range", lambda *args: calls.append(("asm", *args)))
    monkeypatch.setattr(cli_core, "_format_tail_validation_diagnostic", diagnostic)
    monkeypatch.setattr(cli_core, "_probe_lift_break", lambda *args: calls.append(("probe", *args)))
    run._phase_direct_emit_batch_8616_part0_8616_b11()
    assert calls == [
        ("window", image, original),
        ("asm", image, original, original + 8),
        ("diagnostic", original),
        ("probe", image, original),
    ]


@pytest.mark.parametrize("stage", ["decompilation", "structuring", None])
def test_direct_timeout_preserves_worker_stage_and_effective_limit(monkeypatch, capsys, stage):
    """Retain the worker stage and allotted time even when CLI and worker budgets differ."""
    import json

    from inertia.cli.cli_terminal_status import CliTerminalStatus, read_terminal_status

    monkeypatch.setattr(cli_core, "_emit_tail_validation_snapshot_or_uncollected", lambda *args, **kwargs: None)
    result = SimpleNamespace(status="timeout", payload="worker deadline", failure_stage=stage, tail_validation=None)
    run = cli_core._DirectAddrCliRun8616(
        context=create_autospec(cli_core._DirectAddrCliContext8616, instance=True), args=SimpleNamespace(binary="demo.exe", timeout=60),
        direct_display_addr=0x12540, direct_decompile_timeout=48, direct_result=result,
        func=SimpleNamespace(addr=0x1000, name="demo"),
    )
    assert run._phase_direct_serial_gate_8616() == 3
    output = capsys.readouterr()
    assert "function recovery" not in output.out
    assert f"stage={stage or 'unknown'}" in output.out
    assert "worker limit=48s" in output.out
    assert read_terminal_status(output.err) is CliTerminalStatus.TIMEOUT
    prefix = "[inertia-direct-timeout] "
    records = [json.loads(line.removeprefix(prefix)) for line in output.err.splitlines() if line.startswith(prefix)]
    assert records == [{
        "schema": 1, "function_addr": 0x12540, "stage": stage,
        "requested_seconds": 60, "worker_limit_seconds": 48,
    }]
