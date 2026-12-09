"""Native parent return state restored by DOSBox ordinary process exit."""

import pytest

from inertia.frontend.real16_dosbox_int21_frame import DosBoxInt21Registers8616
from inertia.frontend.real16_dosbox_parent_return import (
    DosboxParentReturn,
    DosboxParentReturnRefusal,
    restore_dosbox_parent,
)

pytestmark = pytest.mark.dosunit

_CHILD_FIELDS = bytes.fromhex("c82000f000001801100118011801")
_PARENT_STACK = bytes.fromhex("e6058ec8")
_SAVED_WORDS = bytes.fromhex("004bfe0500001e060000000000008ec88ec8")


@pytest.mark.parametrize("code", (255, 4))
def test_restore_parent_matches_native_bitnbr_exit(code: int) -> None:
    """The released child yields the captured parent frame and DOS exit status."""
    assert restore_dosbox_parent(0x193, _CHILD_FIELDS, _PARENT_STACK, _SAVED_WORDS, code) == DosboxParentReturn(
        parent_psp=0x118,
        ss=0xC88E,
        sp=0x05F8,
        registers=DosBoxInt21Registers8616(0x4B00, 0x05FE, 0, 0x061E, 0, 0, 0, 0xC88E, 0xC88E),
        vectors=_CHILD_FIELDS[:12],
        frame=bytes.fromhex("c82000f00272"),
        return_status=bytes((code, 0)),
    )


def test_restore_parent_checks_native_register_order_and_sp_wrap() -> None:
    """All saved word positions and the 16-bit frame pointer remain distinct."""
    saved = b"".join(number.to_bytes(2, "little") for number in range(1, 10))
    result = restore_dosbox_parent(0x193, _CHILD_FIELDS, bytes.fromhex("fcff8ec8"), saved, 0)
    assert isinstance(result, DosboxParentReturn)
    assert result.sp == 0x000E
    assert result.registers.saved_words() == tuple(range(1, 10))


def test_restore_parent_refuses_truncation_and_self_parent() -> None:
    """Unavailable input bytes and a non-child PSP cannot produce a return projection."""
    assert restore_dosbox_parent(0x193, _CHILD_FIELDS, _PARENT_STACK, _SAVED_WORDS[:-1], 255) is (
        DosboxParentReturnRefusal.INVALID_CAPTURE
    )
    assert restore_dosbox_parent(0x118, _CHILD_FIELDS, _PARENT_STACK, _SAVED_WORDS, 255) is (
        DosboxParentReturnRefusal.NO_DISTINCT_PARENT
    )
