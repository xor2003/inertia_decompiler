"""Native conventional MCB release at ordinary DOS process exit."""

import pytest

from inertia.frontend.real16_dosbox_arena_release import (
    DosboxArenaReleaseRefusal,
    release_dosbox_process_arena,
)
from inertia.frontend.real16_dosbox_resize import DosboxMcbEntry

pytestmark = pytest.mark.dosunit


def _mcb(segment: int, marker: str, owner: int, size: int) -> DosboxMcbEntry:
    return DosboxMcbEntry(segment, marker.encode() + owner.to_bytes(2, "little") + size.to_bytes(2, "little") + b"retained   ")


@pytest.mark.parametrize(("child_size", "tail_segment", "tail_size"), [(4224, 4627, 36331), (4338, 4741, 36217)])
def test_native_child_exit_coalesces_to_parent_arena(child_size: int, tail_segment: int, tail_size: int) -> None:
    """Reproduce both authenticated BITNBR allocations and DOSBox's final chain."""
    prefix = (_mcb(367, "M", 8, 1), _mcb(369, "M", 0, 4), _mcb(374, "M", 64, 16))
    chain = (
        *prefix,
        _mcb(391, "M", 403, 10),
        _mcb(402, "M", 403, child_size),
        _mcb(tail_segment, "Z", 0, tail_size),
    )
    assert release_dosbox_process_arena(chain, 403) == (*prefix, _mcb(391, "Z", 0, 40567))


def test_release_preserves_live_owner_between_free_runs() -> None:
    """Free and merge each run while retaining the next live block at its exact address."""
    keep = _mcb(0x205, "M", 0x206, 1)
    chain = (
        _mcb(0x200, "M", 0, 1),
        _mcb(0x202, "M", 0x203, 2),
        keep,
        _mcb(0x207, "Z", 0x203, 1),
    )
    assert release_dosbox_process_arena(chain, 0x203) == (
        _mcb(0x200, "M", 0, 4), keep, _mcb(0x207, "Z", 0, 1),
    )


def test_release_refuses_unproved_conventional_chain() -> None:
    """Refuse a gap and an arena without the declared process's own PSP block."""
    gap = (_mcb(0x200, "M", 0x201, 1), _mcb(0x203, "Z", 0, 1))
    assert release_dosbox_process_arena(gap, 0x201) is DosboxArenaReleaseRefusal.INVALID_CHAIN
    assert release_dosbox_process_arena((_mcb(0x200, "Z", 0, 1),), 0x201) is (
        DosboxArenaReleaseRefusal.MISSING_PROCESS_BLOCK
    )
