"""Frozen launcher first-resize observations for the PSP-owned final block."""

import pytest

from inertia.frontend.real16_kvikdos_resize import (
    KvikdosResizeRefusal,
    KvikdosResizeTermination,
    kvikdos_initial_resize,
)

INITIAL = bytes.fromhex("5a0001009f0000b24b56314b50523047")
TAIL = bytes.fromhex("5a0000848e7b10b24b56314b50523047")


def test_simple_resize_effects() -> None:
    response = kvikdos_initial_resize(es=0x100, ax=0x4aff, bx=0x107b, header=INITIAL)
    assert (response.ax, response.bx, response.carry) == (0x4aff, 0x107b, False)
    assert (response.free_header.segment, response.free_header.data) == (0x117b, TAIL)
    assert response.allocated_header.data == bytes.fromhex("4d00017b100000b24b56314b50523047")
    assert response.allocated_header.segment == 0xff


@pytest.mark.parametrize("bx, ax, carry", [(0x9f00, 0x4a31, False), (0x9f01, 8, True), (0xffff, 8, True)])
def test_no_change_or_growth_error(bx: int, ax: int, carry: bool) -> None:
    response = kvikdos_initial_resize(es=0x100, ax=0x4a31, bx=bx, header=INITIAL)
    assert (response.ax, response.bx, response.carry) == (ax, 0x9f00, carry)
    assert response.free_header is None and response.allocated_header is None


def test_one_paragraph_tail_terminates_host() -> None:
    assert kvikdos_initial_resize(es=0x100, ax=0x4a00, bx=0x9eff, header=INITIAL) is (
        KvikdosResizeTermination.INVALID_FREE_BLOCK
    )


def test_foreign_or_changed_block_refuses() -> None:
    assert kvikdos_initial_resize(es=0x192, ax=0x4a00, bx=2, header=INITIAL) is KvikdosResizeRefusal.OTHER_BLOCK
    for index in range(len(INITIAL)):
        mutated = bytearray(INITIAL)
        mutated[index] ^= 1
        assert kvikdos_initial_resize(es=0x100, ax=0x4a00, bx=2, header=bytes(mutated)) is (
            KvikdosResizeRefusal.INITIAL_HEADER_UNPROVEN
        )


@pytest.mark.parametrize("value", [False, 1.25, -1, 0x10000])
@pytest.mark.parametrize("field", ["es", "ax", "bx"])
def test_resize_requires_exact_words(field: str, value: object) -> None:
    words = {"es": 0x100, "ax": 0x4a00, "bx": 1, field: value}
    with pytest.raises(ValueError, match="complete ES, AX and BX"):
        kvikdos_initial_resize(header=INITIAL, **words)
