"""Scoped callee demands must include earlier calls without demanding future ones."""

from dataclasses import replace

import pytest

from inertia.frontend.x86_16.frontend_direct_callsite_index import (
    DecodedDirectCallsite8616,
    DecodedDirectCallsiteIndex8616,
    DecodedDirectCallsiteIndexStats8616,
)
from inertia.ir import declared_selector_scoped_callee as owner
from inertia.ir.core import IRBlock, IRFunctionArtifact, IRInstr
from inertia.ir.entry_domain_call_preservation import Real16InvocationSource8616
from tests.ir.test_declared_function_entry_domain import _world

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("repeat_target", [False, True])
@pytest.mark.parametrize("split_blocks", [False, True])
def test_scoped_demand_collects_cfg_prerequisites_only(monkeypatch, split_blocks, repeat_target):
    """A missing later callee needs earlier call proofs, independent of address order."""
    first = IRInstr("CALL", None, (), addr=0x300)
    selected = IRInstr("CALL", None, (), addr=0x100)
    sibling = IRInstr("CALL", None, (), addr=0x180)
    future = IRInstr("CALL", None, (), addr=0x200)
    demands = (selected, sibling) if repeat_target else (selected,)
    if split_blocks:
        blocks = (
            IRBlock(0x300, (first,), successor_addrs=(0x100,)),
            IRBlock(0x100, demands, successor_addrs=(0x200,)),
            IRBlock(0x200, (future,)),
        )
    else:
        blocks = (IRBlock(0x300, (first, *demands, future)),)
    artifact = IRFunctionArtifact(0x300, blocks)
    grouped = {}
    for target, sites in ((0x1000, (first,)), (0x1001, demands), (0x1002, (future,))):
        indexed = []
        for row in sites:
            assert row.addr is not None
            indexed.append(DecodedDirectCallsite8616(0x300, (), 0, row.addr, target))
        grouped[target] = tuple(indexed)
    count = 2 + len(demands)
    stats = DecodedDirectCallsiteIndexStats8616(count, count, count, count, 0)
    project, boot, link = _world()
    source = Real16InvocationSource8616(boot, None, DecodedDirectCallsiteIndex8616(grouped, stats))
    root = replace(link, artifact=artifact)
    observed = []

    def collect(_project, _artifact, _boundary, *, direct_target_resolver, selected_callsites):
        observed.append(selected_callsites)
        return ()

    monkeypatch.setattr(owner, "_exact_boundary_for_8616",
                        lambda _project, addr: None if addr == 0x1001 else object())
    monkeypatch.setattr(owner, "_premise_target_resolver_8616", lambda _project: object())
    monkeypatch.setattr(owner, "collect_entry_domain_call_preservations_8616", collect)
    owner.ScopedSelectorCollection8616(project, source, root).collect()
    expected = {0x300, 0x100, 0x180} if repeat_target else {0x300, 0x100}
    assert observed == [frozenset(expected)]
