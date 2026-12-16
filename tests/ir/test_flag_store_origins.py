"""Byte-store identities survive an authenticated flag-only relift."""

from types import SimpleNamespace

import pytest
import pyvex

from inertia.ir.flag_store_origins import paired_byte_store_indices_8616

pytestmark = pytest.mark.decompiler


def _block(skip, high=True):
    noop = pyvex.IRStmt.NoOp()
    byte = pyvex.IRExpr.Const(pyvex.const.U8(0))
    address = pyvex.IRExpr.Const(pyvex.const.U32(0x20))
    store = pyvex.IRStmt.Store(address, byte, "Iend_LE")
    statements = [pyvex.IRStmt.IMark(0x10, 3, 0), *([noop] * skip), pyvex.IRStmt.IMark(0x13, 1, 0), store, noop]
    if high:
        statements.append(store)
    return SimpleNamespace(statements=statements, tyenv=None)


@pytest.mark.parametrize("high,expected", [(True, {(0x13, 6): 3, (0x13, 8): 5}), (False, {})])
def test_ordered_stores_require_two_complete_lifts(high, expected):
    assert paired_byte_store_indices_8616(_block(4), _block(1, high)) == expected
