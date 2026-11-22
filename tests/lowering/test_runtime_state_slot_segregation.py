"""Runtime-state slot segregation: flags and esp must not share 0x1_0018."""
from __future__ import annotations


def test_flags_and_esp_runtime_slots_do_not_collide() -> None:
    """Parent red: two runtime states must occupy distinct linear addresses.

    ``packed_flags_state`` reserved ``0x1_0018`` — the same linear
    address the GP register-state table assigns to ``esp``. Any consumer
    keying runtime state by address conflates the flags word with the
    stack pointer; the two reservations must be distinct.
    """
    from inertia.lowering.gp_register_state import (
        _RUNTIME_GP_STATE_ADDRESSES_8616,
    )
    from inertia.lowering.packed_flags_state import _RUNTIME_FLAGS_ADDRESS_8616

    gp_addresses = frozenset(_RUNTIME_GP_STATE_ADDRESSES_8616.values())
    assert _RUNTIME_FLAGS_ADDRESS_8616 not in gp_addresses, (
        f"flags slot {_RUNTIME_FLAGS_ADDRESS_8616:#x} collides with a GP "
        "register-state slot"
    )
