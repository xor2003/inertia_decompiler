"""Richer discovery must retain explicit bounds and analysis policy."""

from types import SimpleNamespace
from unittest.mock import Mock

import angr
import pytest

import inertia.cli.cli_function_discovery as discovery
from inertia.frontend.x86_16.arch_86_16 import Arch86_16


@pytest.mark.parametrize("truncated", [False, True])
def test_small_exact_candidate_keeps_bounds_and_policy(monkeypatch, truncated):
    project = angr.load_shellcode(b"\x90\xc3" + b"\x90" * 14, arch=Arch86_16(), load_address=0x1000)
    block = SimpleNamespace(instruction_addrs=(0x1000,) if truncated else (0x1000, 0x1001), size=1 if truncated else 2)
    function = SimpleNamespace(addr=0x1000, project=project, blocks=(block,))
    pair = (SimpleNamespace(), function)
    richer = Mock(return_value=SimpleNamespace(functions={0x1000: function}))
    seed = Mock()
    monkeypatch.setattr(discovery, "seed_calling_conventions", seed)
    monkeypatch.setattr(discovery, "_pick_function_lean", Mock(return_value=pair))
    monkeypatch.setattr(project, "analyses", SimpleNamespace(CFGFast=richer))
    monkeypatch.setattr(discovery, "_function_recovery_score", lambda function: (1, 16))
    monkeypatch.setattr(discovery, "_recovery_score_good_enough", lambda score: True)
    result = discovery._recover_candidate_function_pair(
        project, candidate_addr=0x1000, image_end=0x2000, metadata=None,
        project_entry=0x1800, region_span=0x400, exact_region=(0x1000, 0x1010),
        seed_calling_conventions_enabled=False,
    )
    assert result == pair
    assert richer.call_count == (2 if truncated else 0)
    for call in richer.call_args_list:
        assert call.kwargs["regions"] == [(0x1000, 0x1010)]
    seed.assert_not_called()
    if truncated:
        assert [call.kwargs["data_references"] for call in richer.call_args_list] == [False, True]


@pytest.mark.parametrize("enabled", [False, True])
def test_richer_picker_obeys_seeding_policy(monkeypatch, enabled):
    function = SimpleNamespace(addr=0x1000)
    cfg = SimpleNamespace(functions={0x1000: function})
    project = SimpleNamespace(
        arch=SimpleNamespace(name="AMD64"),
        analyses=SimpleNamespace(CFGFast=lambda **kwargs: cfg),
    )
    seed = Mock()
    monkeypatch.setattr(discovery, "seed_calling_conventions", seed)
    assert discovery._pick_function(project, 0x1000, seed_calling_conventions_enabled=enabled) == (cfg, function)
    assert seed.call_count == int(enabled)
