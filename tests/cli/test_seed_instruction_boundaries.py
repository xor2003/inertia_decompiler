"""EXE ranking must distinguish reached instructions from bytes in their operands."""

from types import SimpleNamespace
from typing import cast

import angr
import pytest

from inertia.cli import cli_function_discovery as discovery
from inertia.frontend.x86_16.arch_86_16 import Arch86_16

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize(
    ("prefix", "payload", "target", "keep"),
    [
        ("", "c7 46 e8 01 00 b8 46 c3 c3", 6, False),
        ("", "90 90 e8 01 00 b8 46 c3 c3", 6, True),
        ("", "c7 46 e8 01 00 90 59 c3", 6, False),
        # A conditional jump gives the embedded CALL its own entry.
        ("75 02", "c7 46 e8 01 00 90 59 c3", 8, True),
        # An indirect jump leaves the next instruction ownership unknown.
        ("ff e0", "c7 46 e8 01 00 90 59 c3", 8, True),
        # Backward short JMP whose signed displacement masquerades as a CALL.
        ("90 " * 72, "eb e8 b8 ff 00 c3", 4, False),
        # A separate real call to the same address must survive.
        ("e8 08 00 90 90", "c7 46 e8 01 00 90 59 c3", 11, True),
        # Discover operand bytes in a direct callee, too.
        ("e8 01 00 c3", "c7 46 e8 01 00 90 59 c3", 10, False),
    ],
)
def test_near_call_seed_requires_possible_source(monkeypatch, prefix, payload, target, keep):
    """Independent entry evidence wins over displacement and target alignment."""
    base = 0x1000
    code = bytes.fromhex(prefix + " " + payload)
    image = SimpleNamespace(
        max_addr=base + len(code) - 1,
        linked_base=base,
        memory=SimpleNamespace(load=lambda *_: code),
        mz_segment_spans=(),
    )
    project = SimpleNamespace(
        entry=base, arch=Arch86_16(), loader=SimpleNamespace(main_object=image),
    )

    def no_cfg(*_args, **_kwargs):
        raise KeyError("no entry CFG")

    monkeypatch.setattr(discovery, "_pick_function_lean", no_cfg)
    monkeypatch.setattr(discovery, "_linear_disassembly", lambda *_args, **_kwargs: [])
    candidate = cast(angr.Project, project)
    ranked = cast(list[int], discovery._rank_exe_function_seeds(candidate))
    traced = discovery.trace_16bit_seed_candidates(
        candidate, code, linked_base=base, windows=[(base, base + len(code))],
    )
    assert (base + target in traced.call_targets) is keep
    assert (base + target in ranked) is keep
    assert (base + target in discovery._entry_window_seed_targets(candidate, code, linked_base=base)) is keep
