"""Layer: tests. Responsibility: preserve native CFG partitions and byte census."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import inertia.ir.real16_invocation_domain as dom
from tests.ir.test_callee_local_feasibility import world
from tests.ir.test_x86_16_invocation_domain_boundaries import (
    _assert_ledger_closed,
    _assert_proven,
    _boot,
    _prove_stub,
)


def test_invocation_census_accepts_native_split_before_branch_target() -> None:
    """A MOV prefix ends at another branch's target, before natural decode ends."""
    code = bytes.fromhex("31c0 7403 bb3412 90 e8c5ff c3")
    premise, _project, raw = _prove_stub(_boot(code), code, 0x1038)
    prefix = next(block for block in raw.blocks if block.addr == 0x1034)
    assert {instruction.addr for instruction in prefix.instrs} == {0x1034}
    assert prefix.successor_addrs == (0x1037,)
    _assert_proven(premise)
    _assert_ledger_closed(premise)


def test_census_rejects_dropped_suffix_with_unchanged_frontend_extent(tmp_path: Path) -> None:
    """Removing the final IR row must leave the two-byte frontend obligation intact."""
    ctx, proof = world(tmp_path, bytes.fromhex("90 c3"))
    coverage = proof.callee.coverage
    block, = coverage.artifact.blocks
    boundary = coverage.boundary
    assert boundary is not None
    assert {row.addr for row in block.instrs} == {block.addr, block.addr + 1}
    assert dom._census_block_bytes_8616(ctx, block, stop_after=None, boundary=boundary) is None

    shorter = replace(block, instrs=tuple(row for row in block.instrs if row.addr == block.addr))
    failure = dom._census_block_bytes_8616(ctx, shorter, stop_after=None, boundary=boundary)
    assert failure is dom.Real16InvocationFailure8616.PATH_DECODE_MISMATCH
