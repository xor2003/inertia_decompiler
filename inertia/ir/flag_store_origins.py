"""Relate byte-store origins across the two flag policies of the same block.

Layer: IR.
Responsibility: transport only complete ordered store pairs across a flag-only lift.
Owns typed Value, Address, Condition, instruction facts, and lossless normalization.
Do not perform alias-state ownership, widening, lowering/materialization,
structuring, rewrite, postprocess, or CLI/reporting work here.
"""

from __future__ import annotations

from collections import defaultdict

import angr
import pyvex

from inertia.ir.status_flag_lift_context import architectural_status_flag_replay_8616


def _store_indices(block: pyvex.IRSB) -> dict[int, list[int]]:
    """Retain every native store, disqualifying mixed widths and byte orders."""
    sites: dict[int, list[int]] = defaultdict(list)
    address = None
    for index, stmt in enumerate(block.statements):
        if isinstance(stmt, pyvex.IRStmt.IMark):
            address = stmt.addr
        elif isinstance(stmt, pyvex.IRStmt.Store) and address is not None:
            byte = stmt.end == "Iend_LE" and stmt.data.result_size(block.tyenv) == 8
            sites[address].append(index if byte else -1)
    return sites


def paired_byte_store_indices_8616(native: pyvex.IRSB, active: pyvex.IRSB) -> dict[tuple[int, int], int]:
    """Map native statement numbers to active ones under unchanged machine marks."""
    def marks(block: pyvex.IRSB) -> list[tuple[int, int, int]]:
        return [(s.addr, s.len, s.delta) for s in block.statements if isinstance(s, pyvex.IRStmt.IMark)]

    if marks(native) != marks(active):
        return {}
    current = _store_indices(active)
    result = {}
    for addr, original in _store_indices(native).items():
        lifted = current.get(addr, [])
        if len(original) == len(lifted) == 2 and min(original + lifted) >= 0:
            for old, new in zip(original, lifted, strict=True):
                result[addr, old] = new
    return result


def replay_store_indices_8616(project: angr.Project, address: int) -> dict[tuple[int, int], int]:
    """Use one exact byte sequence for both views of a CFG-optimized block."""
    active = project.factory.block(address)
    data = active.bytes
    optimized = active.vex
    if not data or not isinstance(optimized, pyvex.IRSB):
        return {}
    with architectural_status_flag_replay_8616() as suspended:
        if not suspended:
            return {}
        native = project.factory.block(address, byte_string=data, size=len(data)).vex
    if not isinstance(native, pyvex.IRSB):
        return {}
    return paired_byte_store_indices_8616(native, optimized)
